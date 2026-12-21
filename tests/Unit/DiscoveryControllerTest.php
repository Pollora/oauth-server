<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\Controller\DiscoveryController;
use Pollora\OAuthServer\Scope;

beforeEach(function (): void {
    Functions\when('untrailingslashit')->alias(static fn (string $s): string => rtrim($s, '/\\'));
});

describe('the authorization server metadata', function (): void {
    it('says how a client authenticates at the revocation endpoint, as at the token endpoint', function (): void {
        $metadata = (new DiscoveryController(oauthConfiguration(), oauthEndpoints()))->authorizationServer()->get_data();

        expect($metadata['revocation_endpoint_auth_methods_supported'])
            ->toBe($metadata['token_endpoint_auth_methods_supported'])
            ->toContain('client_secret_post', 'client_secret_basic', 'none');
    });
});

describe('the protected resource metadata (RFC 9728)', function (): void {
    beforeEach(function (): void {
        $this->response = (new DiscoveryController(oauthConfiguration(), oauthEndpoints()))->protectedResource();
        $this->metadata = $this->response->get_data();
    });

    it('names the protected resource and the issuer as its authorization server', function (): void {
        expect($this->metadata['resource'])->toBe('https://example.test/wp-json/mcp/connector')
            ->and($this->metadata['authorization_servers'])->toBe([oauthEndpoints()->issuer()]);
    });

    it('asks the host for the resource each time, so a setting changed since boot is followed', function (): void {
        $url = 'https://example.test/wp-json/mcp/connector';
        $config = oauthConfiguration(['resource' => static function () use (&$url): string {
            return $url;
        }]);
        $controller = new DiscoveryController($config, oauthEndpoints($config));

        $url = 'https://example.test/wp-json/mcp/my-site';

        expect($controller->protectedResource()->get_data()['resource'])->toBe('https://example.test/wp-json/mcp/my-site');
    });

    it('accepts bearer tokens in the Authorization header only', function (): void {
        expect($this->metadata['bearer_methods_supported'])->toBe(['header']);
    });

    it('lists the supported scopes', function (): void {
        expect($this->metadata['scopes_supported'])->toBe(Scope::supported());
    });

    it('is served as 200, uncacheable and readable cross-origin', function (): void {
        expect($this->response->get_status())->toBe(200)
            ->and($this->response->get_headers())
            ->toHaveKey('Cache-Control', 'no-store')
            ->toHaveKey('Access-Control-Allow-Origin', '*');
    });
});

describe('the authorization server metadata (RFC 8414)', function (): void {
    beforeEach(function (): void {
        $this->response = (new DiscoveryController(oauthConfiguration(), oauthEndpoints()))->authorizationServer();
        $this->metadata = $this->response->get_data();
    });

    it('carries every field the RFC requires and the flow needs', function (): void {
        expect($this->metadata)->toHaveKeys([
            'issuer',
            'authorization_endpoint',
            'token_endpoint',
            'revocation_endpoint',
            'response_types_supported',
            'grant_types_supported',
            'code_challenge_methods_supported',
            'token_endpoint_auth_methods_supported',
            'scopes_supported',
        ]);
    });

    it('points at the same addresses the endpoints actually live at', function (): void {
        expect($this->metadata['issuer'])->toBe(oauthEndpoints()->issuer())
            ->and($this->metadata['authorization_endpoint'])->toBe(oauthEndpoints()->authorize())
            ->and($this->metadata['token_endpoint'])->toBe(oauthEndpoints()->token())
            ->and($this->metadata['revocation_endpoint'])->toBe(oauthEndpoints()->revoke());
    });

    it('uses the issuer that the protected resource document names, character for character', function (): void {
        $resource = (new DiscoveryController(oauthConfiguration(), oauthEndpoints()))->protectedResource()->get_data();

        expect($this->metadata['issuer'])->toBe($resource['authorization_servers'][0])
            ->and($this->metadata['issuer'])->not->toEndWith('/');
    });

    it('supports the authorization code flow with refresh tokens, and nothing else', function (): void {
        expect($this->metadata['response_types_supported'])->toBe(['code'])
            ->and($this->metadata['grant_types_supported'])->toBe(['authorization_code', 'refresh_token']);
    });

    it('advertises PKCE S256 only, never plain', function (): void {
        expect($this->metadata['code_challenge_methods_supported'])->toBe(['S256']);
    });

    it('is served as 200, uncacheable and readable cross-origin', function (): void {
        expect($this->response->get_status())->toBe(200)
            ->and($this->response->get_headers())
            ->toHaveKey('Cache-Control', 'no-store')
            ->toHaveKey('Access-Control-Allow-Origin', '*');
    });

    it('advertises the registration endpoint when dynamic registration is open', function (): void {
        $metadata = (new DiscoveryController(oauthConfiguration(['open' => true]), oauthEndpoints()))
            ->authorizationServer()->get_data();

        expect($metadata['registration_endpoint'])->toBe(oauthEndpoints()->register());
    });

    it('announces client metadata documents only where they are accepted', function (): void {
        $metadata = static fn (bool $open): array => (new DiscoveryController(oauthConfiguration(['open' => $open]), oauthEndpoints()))
            ->authorizationServer()->get_data();

        expect($metadata(true)['client_id_metadata_document_supported'])->toBeTrue()
            ->and($metadata(false))->not->toHaveKey('client_id_metadata_document_supported');
    });

    it('leaves the registration endpoint out when dynamic registration is closed', function (): void {
        $metadata = (new DiscoveryController(oauthConfiguration(['open' => false]), oauthEndpoints()))
            ->authorizationServer()->get_data();

        expect($metadata)->not->toHaveKey('registration_endpoint');
    });
});
