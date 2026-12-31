<?php

declare(strict_types=1);

namespace Pollora\OAuthServer\Controller;

use Pollora\OAuthServer\AuthorizationCodeRepository;
use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\TokenRepository;

/**
 * The token endpoint: exchanges a code, or a refresh token, for an access token.
 *
 * Both grants converge on the same outcome, so both go through the same
 * issuance path. What differs is the proof required. The authorization code
 * grant proves possession of the PKCE verifier; the refresh grant proves
 * possession of a token that was previously issued, and consumes it in the
 * process so a stolen refresh token is good for at most one use before the
 * legitimate client's next refresh fails and the theft becomes visible.
 */
final class TokenController
{
    /**
     * Wrong client secrets one address may send for one client, per window.
     */
    private const int MAX_SECRET_FAILURES = 30;

    /**
     * Length of that window, in seconds.
     */
    private const int SECRET_FAILURE_WINDOW = 10 * MINUTE_IN_SECONDS;

    /**
     * @param  Configuration  $config  What the host decided.
     * @param  ClientRepository  $clients  Client store.
     * @param  AuthorizationCodeRepository  $codes  Authorization code store.
     * @param  TokenRepository  $tokens  Token store.
     */
    public function __construct(
        private readonly Configuration $config,
        private readonly ClientRepository $clients,
        private readonly AuthorizationCodeRepository $codes,
        private readonly TokenRepository $tokens,
    ) {}

    /**
     * Handle a token request.
     *
     * @param  \WP_REST_Request<array<string, mixed>>  $request  The token request.
     * @return \WP_REST_Response The token response, or an OAuth error.
     */
    public function handle(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $this->readParams($request);
        $client = $this->authenticate($request, $params);

        if (! $client instanceof Client) {
            return $client;
        }

        return match (self::param($params, 'grant_type')) {
            'authorization_code' => $this->exchangeCode($params, $client),
            'refresh_token' => $this->refresh($params, $client),
            default => self::error(
                'unsupported_grant_type',
                __('Supported grant types are authorization_code and refresh_token.', 'pollora-oauth-server'),
            ),
        };
    }

    /**
     * Handle a revocation request, per RFC 7009.
     *
     * @param  \WP_REST_Request<array<string, mixed>>  $request  The revocation request.
     * @return \WP_REST_Response An empty 200 once the client is authenticated, whatever became of the
     *                           token; an `invalid_client` error when it is not.
     */
    public function revoke(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $this->readParams($request);

        // RFC 7009 section 2.1: the client authenticates here as it does at the
        // token endpoint. Without it anyone holding a token, or guessing one,
        // could revoke it, and any client could revoke another's.
        $client = $this->authenticate($request, $params);

        if (! $client instanceof Client) {
            return $client;
        }

        // Only a token issued to this client is revoked. The answer is the same
        // for another client's token, so the endpoint cannot be used to find out
        // whose a token is.
        $this->tokens->revoke(self::param($params, 'token'), $client->id);

        // RFC 7009 section 2.2 requires 200 even for a token that was already
        // invalid or never existed. Distinguishing the cases would turn this
        // endpoint into an oracle for guessing valid tokens.
        return self::json([], 200);
    }

    /**
     * Exchange an authorization code for tokens.
     *
     * @param  array<string, mixed>  $params  The request parameters.
     * @param  Client  $client  The authenticated client.
     * @return \WP_REST_Response The token response, or an OAuth error.
     */
    private function exchangeCode(array $params, Client $client): \WP_REST_Response
    {
        $code = self::param($params, 'code');
        // The lineage of what a code grants is named after the code, so that presenting it again
        // finds those tokens, and everything refreshed from them.
        $family = hash('sha256', 'code:'.$code);
        $record = $this->codes->consume($code, $client->id);

        if ($record === null) {
            $this->tokens->revokeFamily($family, $client->id);

            return self::error(
                'invalid_grant',
                __('The authorization code is unknown, expired, already used, or was issued to a different client.', 'pollora-oauth-server'),
            );
        }

        if (! hash_equals($record['client_id'], $client->id)) {
            return self::error(
                'invalid_grant',
                __('The authorization code was issued to a different client.', 'pollora-oauth-server'),
            );
        }

        // RFC 6749 section 4.1.3: when a redirect URI was used to obtain the
        // code, the same one must be presented here.
        if (! hash_equals($record['redirect_uri'], self::param($params, 'redirect_uri'))) {
            return self::error(
                'invalid_grant',
                __('The redirect URI does not match the one used to obtain this code.', 'pollora-oauth-server'),
            );
        }

        if (! Pkce::verify(self::param($params, 'code_verifier'), $record['code_challenge'])) {
            return self::error(
                'invalid_grant',
                __('The PKCE code verifier does not match the challenge.', 'pollora-oauth-server'),
            );
        }

        return $this->issue($record['user_id'], $client->id, $record['scopes'], $family);
    }

    /**
     * Exchange a refresh token for a new pair.
     *
     * @param  array<string, mixed>  $params  The request parameters.
     * @param  Client  $client  The authenticated client.
     * @return \WP_REST_Response The token response, or an OAuth error.
     */
    private function refresh(array $params, Client $client): \WP_REST_Response
    {
        $record = $this->tokens->consumeRefreshToken(self::param($params, 'refresh_token'), $client->id);

        if ($record === null) {
            return self::error(
                'invalid_grant',
                __('The refresh token is unknown, expired, already used, or was issued to a different client.', 'pollora-oauth-server'),
            );
        }

        if (! hash_equals($record['client_id'], $client->id)) {
            return self::error(
                'invalid_grant',
                __('The refresh token was issued to a different client.', 'pollora-oauth-server'),
            );
        }

        return $this->issue($record['user_id'], $client->id, $record['scopes'], $record['family']);
    }

    /**
     * Issue tokens, having checked that the user is still entitled to them.
     *
     * The capability is re-checked on every refresh, not just at consent. A user
     * demoted or deleted a fortnight ago must not keep a working connector for
     * the remaining fortnight of their refresh token's life.
     *
     * @param  int  $userId  The user the tokens act for.
     * @param  string  $clientId  The client the tokens are issued to.
     * @param  list<string>  $scopes  The granted scopes.
     * @param  string|null  $family  The lineage of the refresh token being replaced, if any.
     * @return \WP_REST_Response The token response, or an OAuth error.
     */
    private function issue(int $userId, string $clientId, array $scopes, ?string $family = null): \WP_REST_Response
    {
        if (! user_can($userId, ($this->config->capability)())) {
            return self::error(
                'invalid_grant',
                __('The user this grant belongs to no longer has permission to use this connector.', 'pollora-oauth-server'),
            );
        }

        // Before the tokens exist, so that a client holding one can never be
        // purged as unconnected. Every grant comes through here.
        if (! $this->clients->markConnected($clientId)) {
            return self::error(
                'invalid_grant',
                __('The authorization could not be completed. Authorize the application again.', 'pollora-oauth-server'),
            );
        }

        $issued = $this->tokens->issue($userId, $clientId, $scopes, $family);

        return self::json([
            'access_token' => $issued['access_token'],
            'token_type' => 'Bearer',
            'expires_in' => $issued['expires_in'],
            'refresh_token' => $issued['refresh_token'],
            'scope' => $issued['scope'],
        ], 200);
    }

    /**
     * Read the request body, accepting either form encoding or JSON.
     *
     * The specification mandates `application/x-www-form-urlencoded`, and most
     * clients comply, but enough send JSON that refusing it only produces
     * support requests.
     *
     * @param  \WP_REST_Request<array<string, mixed>>  $request  The request.
     * @return array<string, mixed> The parameters.
     */
    private function readParams(\WP_REST_Request $request): array
    {
        $json = $request->get_json_params();

        if (is_array($json) && $json !== []) {
            return $json;
        }

        return $request->get_body_params() ?: $request->get_params();
    }

    /**
     * Read one request parameter as a string.
     *
     * A parameter a client sent as an array or an object is not a string, and
     * casting it would raise a PHP warning on an endpoint reachable without
     * credentials. It is treated as absent, as the authorization endpoint does,
     * which no valid value can be mistaken for.
     *
     * @param  array<string, mixed>  $params  The request parameters.
     * @param  string  $name  The parameter name.
     * @return string The value, or an empty string when it is missing or not a scalar.
     */
    private static function param(array $params, string $name): string
    {
        $value = $params[$name] ?? '';

        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * Authenticate the client making a request to the token or revocation endpoint.
     *
     * @param  \WP_REST_Request<array<string, mixed>>  $request  The request.
     * @param  array<string, mixed>  $params  The parsed parameters.
     * @return Client|\WP_REST_Response The client, or the error when it is unknown, its secret is
     *                                  wrong, or too many wrong secrets have been sent for it.
     */
    private function authenticate(\WP_REST_Request $request, array $params): Client|\WP_REST_Response
    {
        [$clientId, $clientSecret] = $this->readCredentials($request, $params);

        $client = $this->clients->find($clientId);

        if (! $client instanceof Client) {
            return self::clientAuthenticationFailed();
        }

        // A public client has no secret to guess.
        if (! $client->isConfidential()) {
            return $client;
        }

        // Counted by address and client together: behind a proxy every visitor has the same
        // address, and one of them must not be able to shut every client out.
        // The address only feeds a hash, it is never output or stored as is.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $address = isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
        $key = $this->config->names->registrationPrefix.'auth_'.hash('sha256', $address.'|'.$client->id);
        $now = time();
        $stored = get_transient($key);
        $resetAt = is_array($stored) ? (int) ($stored['reset_at'] ?? 0) : 0;
        $failures = is_array($stored) && $resetAt > $now ? (int) ($stored['count'] ?? 0) : 0;
        $resetAt = $resetAt > $now ? $resetAt : $now + self::SECRET_FAILURE_WINDOW;

        if ($failures >= self::MAX_SECRET_FAILURES) {
            $response = self::error('temporarily_unavailable', __('Too many failed attempts for this application. Try again later.', 'pollora-oauth-server'), 429);
            $response->header('Retry-After', (string) ($resetAt - $now));

            return $response;
        }

        if ($client->verifySecret($clientSecret)) {
            return $client;
        }

        set_transient($key, ['count' => $failures + 1, 'reset_at' => $resetAt], $resetAt - $now);

        return self::clientAuthenticationFailed();
    }

    /**
     * The error for a client that could not be authenticated.
     *
     * One message for "no such client" and for "wrong secret": telling them
     * apart lets an attacker enumerate valid client identifiers.
     *
     * @return \WP_REST_Response The `invalid_client` error.
     */
    private static function clientAuthenticationFailed(): \WP_REST_Response
    {
        return self::error('invalid_client', __('Client authentication failed.', 'pollora-oauth-server'), 401);
    }

    /**
     * Extract the client credentials, from the body or from HTTP Basic auth.
     *
     * @param  \WP_REST_Request<array<string, mixed>>  $request  The request.
     * @param  array<string, mixed>  $params  The parsed body parameters.
     * @return array{0: string, 1: string} The client identifier and secret.
     */
    private function readCredentials(\WP_REST_Request $request, array $params): array
    {
        $id = self::param($params, 'client_id');
        $secret = self::param($params, 'client_secret');

        if ($id !== '') {
            return [$id, $secret];
        }

        $header = (string) $request->get_header('authorization');

        if (stripos($header, 'Basic ') !== 0) {
            return [$id, $secret];
        }

        $decoded = base64_decode(substr($header, 6), true);

        if ($decoded === false || ! str_contains($decoded, ':')) {
            return [$id, $secret];
        }

        // RFC 6749 section 2.3.1 requires both halves to be form-urlencoded
        // before being joined, so both have to be decoded after splitting.
        [$rawId, $rawSecret] = explode(':', $decoded, 2);

        return [urldecode($rawId), urldecode($rawSecret)];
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
        $response = self::json(['error' => $code, 'error_description' => $description], $status);

        if ($status === 401) {
            $response->header('WWW-Authenticate', 'Basic realm="OAuth"');
        }

        return $response;
    }
}
