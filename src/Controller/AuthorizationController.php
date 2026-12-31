<?php

declare(strict_types=1);

namespace Pollora\OAuthServer\Controller;

use Pollora\OAuthServer\AuthorizationCodeRepository;
use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientDocumentRepository;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\ConsentScreen;
use Pollora\OAuthServer\Endpoints;
use Pollora\OAuthServer\Http\HttpResponse;
use Pollora\OAuthServer\InvalidClientDocumentException;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\Scope;

/**
 * The authorization endpoint: where a user decides whether a client may act for them.
 *
 * Handles both halves of the interaction. A GET renders the consent screen; the
 * form posts back here, and the POST issues the code.
 *
 * Error handling splits along one line, which is the only subtle thing in this
 * class. Until the client identifier and redirect URI have both been verified
 * against the register, there is no address we are willing to send anything to,
 * so failures are shown to the user. Once they have been verified, failures go
 * back to the client as `error` parameters on the redirect, per RFC 6749
 * section 4.1.2.1 — otherwise the client sits waiting for a callback that never
 * arrives, and the user is looking at a page the client will never see.
 */
final class AuthorizationController
{
    /**
     * Request parameters carried through the consent form and back.
     *
     * @var list<string>
     */
    private const array CARRIED_PARAMS = [
        'client_id',
        'redirect_uri',
        'response_type',
        'code_challenge',
        'code_challenge_method',
        'scope',
        'state',
    ];

    /**
     * @param  Configuration  $config  What the host decided.
     * @param  ClientRepository  $clients  Client store.
     * @param  AuthorizationCodeRepository  $codes  Authorization code store.
     * @param  ConsentScreen  $screen  Renderer for the pages shown to the user.
     * @param  Endpoints  $endpoints  Where this server lives.
     * @param  ClientDocumentRepository  $documents  The clients identified by a URL.
     */
    public function __construct(
        private readonly Configuration $config,
        private readonly ClientRepository $clients,
        private readonly AuthorizationCodeRepository $codes,
        private readonly ConsentScreen $screen,
        private readonly Endpoints $endpoints,
        private readonly ClientDocumentRepository $documents = new ClientDocumentRepository,
    ) {}

    /**
     * Handle an authorization request.
     *
     * @return HttpResponse The page to render or the redirect to follow.
     */
    public function handle(): HttpResponse
    {
        // Consent is given by a person in their browser, never on the strength of
        // an access token: a read grant would otherwise approve a write one.
        if (Scope::current() !== null) {
            return $this->refused();
        }

        $isPost = strtoupper(sanitize_text_field(wp_unslash((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')))) === 'POST';

        // phpcs:disable WordPress.Security.NonceVerification -- The GET branch
        // only reads parameters to render a form; the POST branch verifies the
        // nonce below, before anything is issued. Neither sniff can see that
        // far. The raw array goes straight to readParams(), which reads only a
        // fixed list of names, unslashes and trims each one, and hands them on
        // to the checks above: the client must be registered, the redirect URI
        // must match exactly, and the response type and PKCE method must be the
        // supported ones.
        $source = $isPost ? $_POST : $_GET;
        // phpcs:enable WordPress.Security.NonceVerification

        $params = $this->readParams($source);

        $client = ClientDocumentRepository::handles($params['client_id'])
            ? $this->describedClient($params)
            : $this->clients->find($params['client_id']);

        if ($client instanceof HttpResponse) {
            return $client;
        }

        // Unverified client: nothing may be redirected anywhere.
        if (! $client instanceof Client) {
            return $this->screen->failure(
                __('Unknown application', 'pollora-oauth-server'),
                __('The application that sent you here is not registered on this site. Nothing has been granted.', 'pollora-oauth-server'),
            );
        }

        // Unverified redirect URI: likewise. Redirecting to an address that is
        // not on the client's register is how an authorization code ends up in
        // somebody else's hands.
        if (! $client->allowsRedirectUri($params['redirect_uri'])) {
            return $this->screen->failure(
                __('Invalid redirect address', 'pollora-oauth-server'),
                __('The address the application asked to be returned to is not one it registered. Nothing has been granted.', 'pollora-oauth-server'),
            );
        }

        // Anyone can register a client, so nothing is sent to its address for a
        // visitor or an account that may not connect applications: it would make
        // this site a redirector to any address.
        if (! is_user_logged_in()) {
            return $this->login($params);
        }

        if (! current_user_can(($this->config->capability)())) {
            return $this->refused();
        }

        // From here on errors can be reported to the client the way the
        // specification expects.

        if ($params['response_type'] !== 'code') {
            return $this->deny($params, 'unsupported_response_type', 'Only the authorization code flow is supported.');
        }

        if (! Pkce::isSupported($params['code_challenge'], $params['code_challenge_method'])) {
            return $this->deny(
                $params,
                'invalid_request',
                'A PKCE code_challenge with code_challenge_method=S256 is required.',
            );
        }

        $extra = $this->config->extraScopes();
        $scopes = Scope::parse($params['scope'], $extra);

        if (! $isPost) {
            return $this->screen->approval($client, $scopes, $params, $extra);
        }

        // The nonce is what stops a third-party page from silently submitting
        // this form on a logged-in user's behalf. It is checked before the
        // decision is read, so a forged approval never reaches the issuing path.
        $nonce = isset($_POST['_wpnonce']) ? sanitize_text_field(wp_unslash((string) $_POST['_wpnonce'])) : '';

        if (! wp_verify_nonce($nonce, $this->config->names->nonceAction)) {
            return $this->screen->failure(
                __('Expired request', 'pollora-oauth-server'),
                __('This authorisation request has expired or was not started here. Return to the application and try connecting again.', 'pollora-oauth-server'),
                403,
            );
        }

        $decision = isset($_POST['oauth_decision'])
            ? sanitize_key(wp_unslash((string) $_POST['oauth_decision']))
            : 'deny';

        if ($decision !== 'approve') {
            return $this->deny($params, 'access_denied', 'The user declined the request.');
        }

        // The token endpoint knows only the clients of the register, and never
        // fetches anything.
        if (ClientDocumentRepository::handles($client->id) && ! $this->clients->remember($client)) {
            return $this->deny($params, 'temporarily_unavailable', 'The request could not be recorded. Try again.');
        }

        $code = $this->codes->issue(
            userId: get_current_user_id(),
            clientId: $client->id,
            redirectUri: $params['redirect_uri'],
            codeChallenge: $params['code_challenge'],
            scopes: $scopes,
        );

        return HttpResponse::redirect($this->callback($params, [
            'code' => $code,
            'state' => $params['state'],
        ]));
    }

    /**
     * The page shown to someone who may not connect applications.
     */
    private function refused(): HttpResponse
    {
        return $this->screen->failure(
            __('Not allowed', 'pollora-oauth-server'),
            __('Your account does not have permission to connect applications to this site. Nothing has been granted.', 'pollora-oauth-server'),
            403,
        );
    }

    /**
     * Find a client identified by the URL of its metadata document.
     *
     * The document is fetched only for a signed-in user who may approve it.
     * Without that, anyone could use this site to send requests to addresses of
     * their choosing. Nothing is redirected to the client from here: until its
     * document is read, no address of its is known.
     *
     * @param  array<string, string>  $params  The authorization request parameters.
     * @return Client|HttpResponse|null The client, the page or redirect to answer with
     *                                  instead, or null when there is no such client.
     */
    private function describedClient(array $params): Client|HttpResponse|null
    {
        if (! ($this->config->clientDocumentsOpen)()) {
            return null;
        }

        if (! is_user_logged_in()) {
            return $this->login($params);
        }

        if (! current_user_can(($this->config->capability)())) {
            return $this->refused();
        }

        try {
            return $this->documents->get($params['client_id']);
        } catch (InvalidClientDocumentException) {
            // The reason is not shown: it would tell what the server can reach.
            return $this->screen->failure(
                __('Unverified application', 'pollora-oauth-server'),
                __('This site could not verify the application that sent you here from the address it gave. Nothing has been granted.', 'pollora-oauth-server'),
            );
        }
    }

    /**
     * Send the user to sign in, and back here afterwards.
     *
     * Every parameter comes back intact: `scope` holds a space, so they have to
     * be encoded on the way through as well.
     *
     * @param  array<string, string>  $params  The authorization request parameters.
     * @return HttpResponse The redirect to the login page.
     */
    private function login(array $params): HttpResponse
    {
        return HttpResponse::redirect(
            wp_login_url(self::withQuery($this->endpoints->authorize(), $params)),
        );
    }

    /**
     * Read and normalise the authorization request parameters.
     *
     * @param  array<string, mixed>  $source  The request superglobal to read from.
     * @return array<string, string> The carried parameters, every key present.
     */
    private function readParams(array $source): array
    {
        $params = [];

        foreach (self::CARRIED_PARAMS as $name) {
            $value = isset($source[$name]) ? wp_unslash($source[$name]) : '';

            $params[$name] = is_scalar($value) ? trim((string) $value) : '';
        }

        return $params;
    }

    /**
     * Report a failure to the client, as redirect parameters.
     *
     * @param  array<string, string>  $params  The authorization request parameters.
     * @param  string  $error  The OAuth error code.
     * @param  string  $description  Human-readable explanation, for the client's logs.
     * @return HttpResponse The redirect.
     */
    private function deny(array $params, string $error, string $description): HttpResponse
    {
        return HttpResponse::redirect($this->callback($params, [
            'error' => $error,
            'error_description' => $description,
            'state' => $params['state'],
        ]));
    }

    /**
     * Build the redirect back to the client.
     *
     * `state` is echoed back only when the client sent one; adding an empty one
     * would make a client that checks for its absence fail.
     *
     * @param  array<string, string>  $params  The authorization request parameters.
     * @param  array<string, string>  $arguments  Parameters to append to the redirect URI.
     * @return string The absolute callback URL.
     */
    private function callback(array $params, array $arguments): string
    {
        return self::withQuery($params['redirect_uri'], array_filter(
            $arguments,
            static fn (string $value): bool => $value !== '',
        ));
    }

    /**
     * Append query parameters to a URL, encoding the values.
     *
     * `add_query_arg()` cannot be trusted to do this. It runs `urlencode_deep()`
     * over the URL's *existing* query string and only then merges in the new
     * arguments, which are handed to `build_query()` — and that calls
     * `_http_build_query()` with encoding switched off. Values passed in are
     * therefore emitted verbatim.
     *
     * That matters twice over here. An unencoded `error_description` puts raw
     * spaces in a `Location` header, which RFC 9110 does not permit. Worse, the
     * `state` value is chosen by the client and echoed back: one containing
     * `&code=…` would graft an extra parameter onto the redirect, and a client
     * whose parser takes the last occurrence would read the attacker's code
     * instead of ours.
     *
     * @param  string  $url  Base URL, which may already carry a query string.
     * @param  array<string, string>  $params  Parameters to append.
     * @return string The URL with the parameters appended.
     */
    private static function withQuery(string $url, array $params): string
    {
        return add_query_arg(array_map(rawurlencode(...), $params), $url);
    }
}
