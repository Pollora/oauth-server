<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\Endpoints;

beforeEach(function (): void {
    Functions\when('untrailingslashit')->alias(static fn (string $s): string => rtrim($s, '/\\'));
});

describe('the OAuth endpoint addresses', function (): void {
    it('puts the two metadata documents and the authorization endpoint on the site root', function (): void {
        expect(oauthEndpoints()->protectedResourceMetadata())->toBe('https://example.test/.well-known/oauth-protected-resource')
            ->and(oauthEndpoints()->serverMetadata())->toBe('https://example.test/.well-known/oauth-authorization-server')
            ->and(oauthEndpoints()->authorize())->toBe('https://example.test/oauth/authorize');
    });

    it('puts the machine-facing endpoints in the REST API, under the plugin namespace', function (): void {
        expect(oauthEndpoints()->token())->toBe('https://example.test/wp-json/oauth/v1/token')
            ->and(oauthEndpoints()->register())->toBe('https://example.test/wp-json/oauth/v1/register')
            ->and(oauthEndpoints()->revoke())->toBe('https://example.test/wp-json/oauth/v1/revoke');
    });

    it('builds every address from the constants the router matches on', function (): void {
        expect(oauthEndpoints()->protectedResourceMetadata())->toEndWith('/'.Endpoints::PROTECTED_RESOURCE_PATH)
            ->and(oauthEndpoints()->serverMetadata())->toEndWith('/'.Endpoints::SERVER_METADATA_PATH)
            ->and(oauthEndpoints()->authorize())->toEndWith('/'.Endpoints::AUTHORIZE_PATH)
            ->and(oauthEndpoints()->token())->toContain('oauth/v1'.'/token');
    });

    it('keeps the well-known paths free of a leading slash, as the router compares them', function (): void {
        expect(Endpoints::PROTECTED_RESOURCE_PATH)->not->toStartWith('/')
            ->and(Endpoints::SERVER_METADATA_PATH)->not->toStartWith('/')
            ->and(Endpoints::AUTHORIZE_PATH)->not->toStartWith('/');
    });
});

describe('the issuer', function (): void {
    it('is the home URL without its trailing slash', function (): void {
        Functions\when('home_url')->justReturn('https://example.test/');

        expect(oauthEndpoints()->issuer())->toBe('https://example.test');
    });

    it('keeps the subdirectory of an installation that lives in one', function (): void {
        Functions\when('home_url')->justReturn('https://example.test/blog/');

        expect(oauthEndpoints()->issuer())->toBe('https://example.test/blog');
    });
});
