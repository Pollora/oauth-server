<?php

declare(strict_types=1);

namespace Pollora\OAuthServer\Controller;

use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\Endpoints;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\Scope;

/**
 * Serves the two metadata documents a client reads before it can connect.
 *
 * A remote MCP client is given one URL — the MCP endpoint — and has to work
 * everything else out from there. It calls the endpoint, gets a 401 naming the
 * protected resource document, reads that to find the authorization server, and
 * reads the server's own document to find where to register and where to send
 * the user. Every field below is part of that chain; getting one wrong strands
 * the client at that step with nothing useful to report.
 */
final class DiscoveryController
{
    /**
     * How a client may authenticate at the token and revocation endpoints.
     */
    private const array CLIENT_AUTH_METHODS = ['client_secret_post', 'client_secret_basic', 'none'];

    /**
     * @param  Configuration  $config  What the host decided.
     */
    public function __construct(private readonly Configuration $config, private readonly Endpoints $endpoints) {}

    /**
     * The protected resource metadata document, per RFC 9728.
     *
     * Names the MCP endpoint being protected and points at the authorization
     * server that guards it.
     *
     * @return \WP_REST_Response The metadata document.
     */
    public function protectedResource(): \WP_REST_Response
    {
        return self::respond([
            'resource' => ($this->config->resourceUrl)(),
            'authorization_servers' => [$this->endpoints->issuer()],
            'bearer_methods_supported' => ['header'],
            'scopes_supported' => Scope::supported($this->config->extraScopes()),
            'resource_documentation' => $this->endpoints->issuer(),
        ]);
    }

    /**
     * The authorization server metadata document, per RFC 8414.
     *
     * @return \WP_REST_Response The metadata document.
     */
    public function authorizationServer(): \WP_REST_Response
    {
        $metadata = [
            'issuer' => $this->endpoints->issuer(),
            'authorization_endpoint' => $this->endpoints->authorize(),
            'token_endpoint' => $this->endpoints->token(),
            'revocation_endpoint' => $this->endpoints->revoke(),
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            // S256 only. Advertising `plain` as well would let a client choose
            // the variant in which the challenge and the verifier are the same
            // string, which is no protection at all.
            'code_challenge_methods_supported' => [Pkce::METHOD],
            'token_endpoint_auth_methods_supported' => self::CLIENT_AUTH_METHODS,
            // The revocation endpoint authenticates the client the same way
            // (RFC 7009 section 2.1); RFC 8414 would otherwise assume Basic only.
            'revocation_endpoint_auth_methods_supported' => self::CLIENT_AUTH_METHODS,
            'scopes_supported' => Scope::supported($this->config->extraScopes()),
        ];

        if (($this->config->clientDocumentsOpen)()) {
            $metadata['client_id_metadata_document_supported'] = true;
        }

        // Only advertised when open: a client that reads this field and finds an
        // endpoint will use it, and will report a bare 403 as a broken server
        // rather than as a deliberate policy.
        if (($this->config->registrationOpen)()) {
            $metadata['registration_endpoint'] = $this->endpoints->register();
        }

        return self::respond($metadata);
    }

    /**
     * Wrap a metadata document in a response that nothing will cache.
     *
     * These documents change when the site's URL or configuration changes, and a
     * client that holds a stale copy fails in ways that are very hard to see
     * from the outside.
     *
     * @param  array<string, mixed>  $metadata  The document.
     * @return \WP_REST_Response The response.
     */
    private static function respond(array $metadata): \WP_REST_Response
    {
        $response = new \WP_REST_Response($metadata, 200);

        $response->header('Cache-Control', 'no-store');
        // These are read cross-origin by browser-based clients.
        $response->header('Access-Control-Allow-Origin', '*');

        return $response;
    }
}
