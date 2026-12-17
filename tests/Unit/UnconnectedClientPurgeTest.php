<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\AuthorizationCodeRepository;
use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientLimitReachedException;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Controller\TokenController;
use Pollora\OAuthServer\ExpiredGrantCollector;
use Pollora\OAuthServer\Names;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\Support\OptionLock;
use Pollora\OAuthServer\TokenRepository;

require_once __DIR__.'/../Fixtures/oauth-request.php';

/**
 * Register a public client through the self-registration path.
 */
function oauthRegisterPublicClient(): Client
{
    return (new ClientRepository)->create('Self', ['https://app.example/cb'], Client::AUTH_METHOD_NONE, selfRegistered: true)['client'];
}

/**
 * Redeem a fresh authorization code for a client at the token endpoint.
 */
function oauthConnect(string $clientId, ?ClientRepository $clients = null, ?string $verifier = null): WP_REST_Response
{
    $pkce = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    $codes = new AuthorizationCodeRepository;
    $code = $codes->issue(7, $clientId, 'https://app.example/cb', Pkce::challengeFor($pkce), ['read']);

    return (new TokenController(oauthConfiguration(), $clients ?? new ClientRepository, $codes, new TokenRepository))
        ->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'client_id' => $clientId,
            'code' => $code,
            'redirect_uri' => 'https://app.example/cb',
            'code_verifier' => $verifier ?? $pkce,
        ]));
}

/**
 * Make every stored client look a month old.
 *
 * @param  array<string, mixed>  $stored  The client option.
 * @return array<string, mixed> The same records, registered thirty days ago.
 */
function oauthAged(array $stored): array
{
    return array_map(static fn (array $record): array => ['created_at' => time() - 30 * 86400] + $record, $stored);
}

/**
 * A record as stored before unconnected registrations were marked.
 *
 * @return array<string, mixed>
 */
function oauthLegacyRecord(string $id): array
{
    return (new Client($id, '', 'Legacy', [], 'none', 1, true))->toArray();
}

beforeEach(function (): void {
    $tokens = 0;
    Functions\when('wp_generate_password')->alias(static function (int $length = 12) use (&$tokens): string {
        return substr(str_pad('t'.++$tokens, $length, 'x'), 0, $length);
    });
    $ids = 0;
    Functions\when('wp_generate_uuid4')->alias(static function () use (&$ids): string {
        return 'client-'.++$ids;
    });
    Functions\when('user_can')->justReturn(true);

    $this->cap = function (int $max): void {
        Functions\when('apply_filters')->alias(static fn (string $hook, mixed $value): mixed => $hook === 'pollora_oauth_max_registered_clients' ? $max : $value);
    };
    $this->age = function (): void {
        $this->optionValues['pollora_oauth_clients'] = oauthAged($this->optionValues['pollora_oauth_clients']);
    };
});

describe('a client that has been issued a token', function (): void {
    it('survives the sweep once it has gone idle and its tokens have expired', function (): void {
        $client = oauthRegisterPublicClient();
        expect(oauthConnect($client->id)->get_status())->toBe(200);

        foreach (['pollora_oauth_access_tokens', 'pollora_oauth_refresh_tokens'] as $option) {
            $this->optionValues[$option] = array_map(
                static fn (array $record): array => ['expires_at' => time() - 5] + $record,
                $this->optionValues[$option],
            );
        }
        ($this->age)();

        (new ExpiredGrantCollector(new Names, new TokenRepository, new ClientRepository))->sweep();

        expect((new ClientRepository)->find($client->id))->not->toBeNull()
            ->and($this->optionValues['pollora_oauth_refresh_tokens'])->toBe([]);
    });

    it('survives the sweep once its tokens have been revoked', function (): void {
        $client = oauthRegisterPublicClient();
        oauthConnect($client->id);
        (new TokenRepository)->revokeClient($client->id);
        ($this->age)();

        expect((new ClientRepository)->purgeStale())->toBe(0)
            ->and((new ClientRepository)->find($client->id))->not->toBeNull();
    });

    it('is not evicted at the ceiling, and the registration is refused instead', function (): void {
        ($this->cap)(1);
        $client = oauthRegisterPublicClient();
        oauthConnect($client->id);
        (new TokenRepository)->revokeClient($client->id);

        expect(fn () => oauthRegisterPublicClient())->toThrow(ClientLimitReachedException::class)
            ->and(array_keys($this->optionValues['pollora_oauth_clients']))->toBe([$client->id]);
    });

    it('is only marked as connected by a grant that actually yields tokens', function (): void {
        $client = oauthRegisterPublicClient();

        expect(oauthConnect($client->id, verifier: str_repeat('a', 43))->get_status())->toBe(400);
        ($this->age)();

        expect((new ClientRepository)->purgeStale())->toBe(1);
    });
});

describe('a record stored before unconnected registrations were marked', function (): void {
    it('is kept by the sweep, which still removes a marked one', function (): void {
        $marked = oauthRegisterPublicClient();
        ($this->age)();
        $this->optionValues['pollora_oauth_clients']['legacy'] = oauthLegacyRecord('legacy');

        expect((new ClientRepository)->purgeStale())->toBe(1)
            ->and(array_keys($this->optionValues['pollora_oauth_clients']))->toBe(['legacy'])
            ->and((new ClientRepository)->find($marked->id))->toBeNull();
    });

    it('counts towards the ceiling but is never evicted', function (): void {
        ($this->cap)(2);
        $this->setOption('pollora_oauth_clients', ['a' => oauthLegacyRecord('a'), 'b' => oauthLegacyRecord('b')]);

        expect(fn () => oauthRegisterPublicClient())->toThrow(ClientLimitReachedException::class)
            ->and(array_keys($this->optionValues['pollora_oauth_clients']))->toBe(['a', 'b']);

        (new ClientRepository)->delete('a');

        expect(oauthRegisterPublicClient()->selfRegistered)->toBeTrue()
            ->and($this->optionValues['pollora_oauth_clients'])->toHaveCount(2);
    });

    it('leaves the unconnected ones alone too when evicting them would not make enough room', function (): void {
        ($this->cap)(3);
        $pending = oauthRegisterPublicClient();
        $this->optionValues['pollora_oauth_clients'] += ['a' => oauthLegacyRecord('a'), 'b' => oauthLegacyRecord('b'), 'c' => oauthLegacyRecord('c')];

        expect(fn () => oauthRegisterPublicClient())->toThrow(ClientLimitReachedException::class)
            ->and((new ClientRepository)->find($pending->id))->not->toBeNull()
            ->and($this->optionValues['pollora_oauth_clients'])->toHaveCount(4);
    });
});

describe('the client store being busy or changed', function (): void {
    it('issues no token while the connection cannot be recorded', function (): void {
        $client = oauthRegisterPublicClient();
        (new OptionLock)->acquire('clients');

        $response = oauthConnect($client->id, new ClientRepository(lock: new OptionLock(10, 0)));

        expect($response->get_status())->toBe(400)
            ->and($response->get_data()['error'])->toBe('invalid_grant')
            ->and($this->optionValues)->not->toHaveKey('pollora_oauth_access_tokens');
    });

    it('cannot record the connection of a client that is gone', function (): void {
        $client = oauthRegisterPublicClient();
        $repo = new ClientRepository;
        $repo->delete($client->id);

        expect($repo->markConnected($client->id))->toBeFalse()
            ->and($this->optionValues['pollora_oauth_clients'])->toBe([]);
    });

    it('does not bring back a client removed while the connection was being recorded', function (): void {
        $client = oauthRegisterPublicClient();
        // Runs once the lock is held, before the map is read again: the client was just deleted.
        Functions\when('wp_cache_delete')->alias(function (string $key): bool {
            if ($key === 'pollora_oauth_clients') {
                update_option('pollora_oauth_clients', []);
            }

            return true;
        });

        expect((new ClientRepository)->markConnected($client->id))->toBeFalse()
            ->and(get_option('pollora_oauth_clients'))->toBe([]);
    });

    it('keeps a client that connects while the sweep is waiting for the lock', function (): void {
        $client = oauthRegisterPublicClient();
        ($this->age)();
        Functions\when('wp_cache_delete')->alias(function (string $key) use ($client): bool {
            if ($key === 'pollora_oauth_clients') {
                $stored = get_option('pollora_oauth_clients');
                unset($stored[$client->id]['awaiting_first_token']);
                update_option('pollora_oauth_clients', $stored);
            }

            return true;
        });

        expect((new ClientRepository)->purgeStale())->toBe(0)
            ->and(get_option('pollora_oauth_clients'))->toHaveKey($client->id);
    });

    it('records a connection without writing again once it is known', function (): void {
        $client = oauthRegisterPublicClient();
        $repo = new ClientRepository;

        expect($repo->markConnected($client->id))->toBeTrue();

        (new OptionLock)->acquire('clients');

        expect((new ClientRepository(lock: new OptionLock(10, 0)))->markConnected($client->id))->toBeTrue();
    });

    it('skips the sweep rather than write without the lock', function (): void {
        oauthRegisterPublicClient();
        ($this->age)();
        (new OptionLock)->acquire('clients');

        expect((new ClientRepository(lock: new OptionLock(10, 0)))->purgeStale())->toBe(0)
            ->and($this->optionValues['pollora_oauth_clients'])->toHaveCount(1);
    });
});
