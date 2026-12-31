<?php

declare(strict_types=1);

namespace Pollora\OAuthServer\Controller;

use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientLimitReachedException;
use Pollora\OAuthServer\ClientMetadata;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Configuration;

/**
 * Dynamic client registration, per RFC 7591.
 *
 * The MCP specification of 2026-07-28 deprecates it in favour of client metadata
 * documents (see ClientDocumentRepository). It stays for the clients that do not
 * publish one yet.
 *
 * This endpoint is unauthenticated, which is what the specification intends and
 * what makes "paste a URL into Claude and press connect" work at all: the client
 * has no credentials yet, so it cannot present any.
 *
 * Registering a client grants nothing. It creates an identifier that can ask a
 * user for consent — and the consent screen, the capability check behind it and
 * PKCE are what actually decide whether anything happens. Sites that would still
 * rather not leave it open can turn it off and create clients by hand from the
 * settings screen.
 *
 * Being open, it is also bounded: a rate limit per address, and a ceiling on the
 * clients that register themselves (see ClientRepository), so that a loop of
 * requests cannot grow the option every OAuth request reads.
 */
final class RegistrationController
{
    /**
     * Registrations one address may attempt per window, by default.
     */
    private const int DEFAULT_RATE_LIMIT = 20;

    /**
     * Length of the rate limit window in seconds, by default.
     */
    private const int DEFAULT_RATE_WINDOW = HOUR_IN_SECONDS;

    /**
     * @param  Configuration  $config  What the host decided.
     * @param  ClientRepository  $clients  Client store.
     */
    public function __construct(
        private readonly Configuration $config,
        private readonly ClientRepository $clients,
    ) {}

    /**
     * Register a client and return its credentials.
     *
     * @param  \WP_REST_Request<array<string, mixed>>  $request  The registration request.
     * @return \WP_REST_Response The registration response, or an OAuth error.
     */
    public function handle(\WP_REST_Request $request): \WP_REST_Response
    {
        if (! ($this->config->registrationOpen)()) {
            return self::error(
                'access_denied',
                __('This site does not accept self-registration. An administrator must create the client.', 'pollora-oauth-server'),
                403,
            );
        }

        $retryAfter = $this->rateLimited();

        if ($retryAfter > 0) {
            $response = self::error(
                'temporarily_unavailable',
                __('Too many registrations from this address. Try again later.', 'pollora-oauth-server'),
                429,
            );
            $response->header('Retry-After', (string) $retryAfter);

            return $response;
        }

        /** @var array<string, mixed> $body */
        $body = $request->get_json_params() ?? [];

        $redirectUris = ClientMetadata::redirectUris($body);

        if ($redirectUris === []) {
            return self::error(
                'invalid_redirect_uri',
                __('At least one valid https redirect URI is required.', 'pollora-oauth-server'),
            );
        }

        $authMethod = $this->readAuthMethod($body);

        try {
            $created = $this->clients->create(
                name: ClientMetadata::name($body, __('Unnamed client', 'pollora-oauth-server')),
                redirectUris: $redirectUris,
                authMethod: $authMethod,
                selfRegistered: true,
                origin: self::address() === '' ? null : hash('sha256', self::address()),
            );
        } catch (ClientLimitReachedException) {
            return self::error(
                'temporarily_unavailable',
                __('This site cannot register more clients right now. Try again later, or ask an administrator to create one.', 'pollora-oauth-server'),
                503,
            );
        }

        $client = $created['client'];

        $response = [
            'client_id' => $client->id,
            'client_id_issued_at' => $client->createdAt,
            'client_name' => $client->name,
            'redirect_uris' => $client->redirectUris,
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => $client->authMethod,
        ];

        if ($created['secret'] !== '') {
            $response['client_secret'] = $created['secret'];
            // Zero means "does not expire". The secret is stored only as a hash,
            // so there is no rotation mechanism to promise a expiry against.
            $response['client_secret_expires_at'] = 0;
        }

        return self::json($response, 201);
    }

    /**
     * Count this attempt against the caller's address.
     *
     * The address is `REMOTE_ADDR`, the only one a client cannot choose: behind a
     * proxy, the site must restore the real one (as WordPress hosts do) for the
     * limit to tell visitors apart. The counter is a transient, so the limit is
     * approximate under concurrency, and an object-cache flush resets it.
     *
     * @return int Seconds to wait when the limit is exceeded, zero when the attempt may go on.
     */
    private function rateLimited(): int
    {
        $config = apply_filters($this->config->names->rateLimitFilter, ['limit' => self::DEFAULT_RATE_LIMIT, 'window' => self::DEFAULT_RATE_WINDOW]);
        $limit = is_array($config) && is_numeric($config['limit'] ?? null) ? (int) $config['limit'] : self::DEFAULT_RATE_LIMIT;
        $window = is_array($config) && is_numeric($config['window'] ?? null) ? max(1, (int) $config['window']) : self::DEFAULT_RATE_WINDOW;

        if ($limit <= 0) {
            return 0;
        }

        $key = $this->config->names->registrationPrefix.hash('sha256', self::address());
        $now = time();
        $stored = get_transient($key);
        $count = is_array($stored) ? (int) ($stored['count'] ?? 0) : 0;
        $resetAt = is_array($stored) ? (int) ($stored['reset_at'] ?? 0) : 0;

        if ($resetAt <= $now) {
            $count = 0;
            $resetAt = $now + $window;
        }

        if ($count >= $limit) {
            return max(1, $resetAt - $now);
        }

        set_transient($key, ['count' => $count + 1, 'reset_at' => $resetAt], max(1, $resetAt - $now));

        return 0;
    }

    /**
     * The caller's address. It only feeds a digest, it is never output or stored as is.
     *
     * @return string The address, or an empty string where there is none.
     */
    private static function address(): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        return isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
    }

    /**
     * Extract the requested token endpoint authentication method.
     *
     * @param  array<string, mixed>  $body  The registration request body.
     * @return string One of the supported methods.
     */
    private function readAuthMethod(array $body): string
    {
        $requested = $body['token_endpoint_auth_method'] ?? 'client_secret_post';

        $supported = ['client_secret_post', 'client_secret_basic', Client::AUTH_METHOD_NONE];

        return is_string($requested) && in_array($requested, $supported, true) ? $requested : 'client_secret_post';
    }

    /**
     * Build a JSON response that nothing will cache.
     *
     * @param  array<string, mixed>  $body  The response body.
     * @param  int<100, 599>  $status  HTTP status code.
     * @return \WP_REST_Response The response.
     */
    private static function json(array $body, int $status): \WP_REST_Response
    {
        $response = new \WP_REST_Response($body, $status);

        $response->header('Cache-Control', 'no-store');
        $response->header('Pragma', 'no-cache');

        return $response;
    }

    /**
     * Build an OAuth-shaped error response.
     *
     * @param  string  $code  The OAuth error code.
     * @param  string  $description  Human-readable explanation.
     * @param  int<100, 599>  $status  HTTP status code.
     * @return \WP_REST_Response The response.
     */
    private static function error(string $code, string $description, int $status = 400): \WP_REST_Response
    {
        return self::json(['error' => $code, 'error_description' => $description], $status);
    }
}
