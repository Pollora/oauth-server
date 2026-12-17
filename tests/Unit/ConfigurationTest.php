<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\InvalidConfigurationException;
use Pollora\OAuthServer\Names;
use Pollora\OAuthServer\OAuthServer;
use Pollora\OAuthServer\TokenRepository;

describe('the configuration a host passes', function (): void {
    it('refuses a REST namespace that is empty or wrapped in slashes', function (string $namespace): void {
        expect(fn () => new Configuration($namespace, fn () => '', 'mcp', [], fn () => 'read', fn () => true))
            ->toThrow(InvalidConfigurationException::class);
    })->with(['empty' => [''], 'leading slash' => ['/my/v1'], 'trailing slash' => ['my/v1/']]);

    it('refuses an empty resource route', function (): void {
        expect(fn () => new Configuration('my/v1', fn () => '', '', [], fn () => 'read', fn () => true))
            ->toThrow(InvalidConfigurationException::class);
    });

    it('keeps the routes a token may reach as a plain list', function (): void {
        $config = new Configuration('my/v1', fn () => '', 'mcp', [3 => 'mcp', 7 => 'wp-abilities'], fn () => 'read', fn () => true);

        expect($config->tokenRoutes)->toBe(['mcp', 'wp-abilities']);
    });

    it('refuses an empty name', function (): void {
        expect(fn () => new Names(cronHook: ''))->toThrow(InvalidConfigurationException::class, 'cronHook');
    });

    it('defaults every name to its own prefix, so two hosts never share a store by accident', function (): void {
        $names = new Names;

        expect(array_unique(get_object_vars($names)))->toHaveCount(count(get_object_vars($names)))
            ->and($names->clientsOption)->toStartWith('pollora_oauth_');
    });
});

describe('the server', function (): void {
    it('hands the stores to the host, built on the names it configured', function (): void {
        Functions\when('wp_generate_uuid4')->justReturn('client-1');
        Functions\when('wp_generate_password')->justReturn('secret');
        Functions\when('wp_hash_password')->alias(static fn (string $p): string => 'hashed:'.$p);

        $server = new OAuthServer(oauthConfiguration(['names' => new Names(clientsOption: 'host_clients')]));
        $server->clients()->create('App', ['https://app.example/cb']);

        expect($this->optionValues)->toHaveKey('host_clients')
            ->and($server->tokens())->toBeInstanceOf(TokenRepository::class)
            ->and($server->endpoints()->authorize())->toBe('https://example.test/oauth/authorize');
    });

    it('loads the translations of the locale in use, from its own languages directory', function (): void {
        $loaded = [];
        Functions\when('determine_locale')->justReturn('fr_FR');
        Functions\when('load_textdomain')->alias(static function (string $domain, string $file) use (&$loaded): bool {
            $loaded = [$domain, $file];

            return true;
        });

        (new OAuthServer(oauthConfiguration()))->loadTranslations();

        expect($loaded[0])->toBe('pollora-oauth-server')
            ->and($loaded[1])->toEndWith('/languages/pollora-oauth-server-fr_FR.mo')
            ->and(is_file($loaded[1]))->toBeTrue();
    });

    it('keeps every store under the names the host chose, however the stores reach one another', function (): void {
        Functions\when('wp_generate_uuid4')->justReturn('client-1');
        Functions\when('wp_generate_password')->alias(static fn (int $length): string => str_repeat('a', $length));
        Functions\when('wp_hash_password')->alias(static fn (string $p): string => 'hashed:'.$p);

        $server = new OAuthServer(oauthConfiguration(['names' => new Names(
            clientsOption: 'host_clients',
            accessTokensOption: 'host_access',
            refreshTokensOption: 'host_refresh',
            lockPrefix: 'host_lock_',
        )]));

        $client = $server->clients()->create('App', ['https://app.example/cb'])['client'];
        $server->tokens()->issue(7, $client->id, ['read']);

        expect($this->optionValues['host_access'])->toHaveCount(1);

        // Deleting a client revokes its tokens: the client store must look for them where the host keeps them.
        $server->clients()->delete($client->id);

        expect($this->optionValues['host_access'])->toBe([])
            ->and($this->optionValues['host_refresh'])->toBe([])
            ->and(array_filter(array_keys($this->optionValues), static fn (string $name): bool => str_starts_with($name, 'pollora_oauth_')))->toBe([]);
    });
});
