<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\ExpiredGrantCollector;
use Pollora\OAuthServer\Names;
use Pollora\OAuthServer\TokenRepository;

beforeEach(function (): void {
    $counter = 0;
    Functions\when('wp_generate_password')->alias(
        static function (int $length = 12) use (&$counter): string {
            return substr(str_pad('t'.++$counter, $length, 'x'), 0, $length);
        },
    );
});

describe('the grant collector', function (): void {
    it('sweeps the self-registered clients that never connected, with the expired tokens', function (): void {
        $old = time() - 8 * 86400;
        $this->setOption('pollora_oauth_clients', [
            'idle' => (new Client('idle', '', 'Idle', [], 'none', $old, true))->toArray() + ['awaiting_first_token' => true],
            'used' => (new Client('used', '', 'Used', [], 'none', $old, true))->toArray(),
        ]);
        (new TokenRepository)->issue(7, 'used', ['read']);

        (new ExpiredGrantCollector(new Names, new TokenRepository, new ClientRepository))->sweep();

        expect(array_keys($this->optionValues['pollora_oauth_clients']))->toBe(['used']);
    });

    it('registers its hooks, including both user-deletion hooks', function (): void {
        $hooks = [];
        Functions\when('add_action')->alias(function (string $hook) use (&$hooks): bool {
            $hooks[] = $hook;

            return true;
        });

        (new ExpiredGrantCollector(new Names, new TokenRepository, new ClientRepository))->register();

        expect($hooks)->toBe(['init', 'pollora_oauth_purge_expired_grants', 'delete_user', 'wpmu_delete_user']);
    });

    it('schedules a daily sweep only when none is pending', function (): void {
        Functions\when('wp_next_scheduled')->justReturn(false);
        Functions\expect('wp_schedule_event')->once()->with(Mockery::type('int'), 'daily', 'pollora_oauth_purge_expired_grants');

        (new ExpiredGrantCollector(new Names, new TokenRepository, new ClientRepository))->scheduleSweep();
    });

    it('does not schedule a second sweep', function (): void {
        Functions\when('wp_next_scheduled')->justReturn(1234567890);
        Functions\expect('wp_schedule_event')->never();

        (new ExpiredGrantCollector(new Names, new TokenRepository, new ClientRepository))->scheduleSweep();
    });

    it('revokes a deleted user\'s tokens at once, while they are still within their validity', function (): void {
        $tokens = new TokenRepository;
        $gone = $tokens->issue(7, 'client-1', ['read']);
        $kept = $tokens->issue(8, 'client-1', ['read']);

        (new ExpiredGrantCollector(new Names, new TokenRepository, new ClientRepository))->revokeForUser(7);

        expect($tokens->findAccessToken($gone['access_token']))->toBeNull()
            ->and($tokens->findAccessToken($kept['access_token']))->not->toBeNull();
    });

    it('sweeps expired records', function (): void {
        $tokens = new TokenRepository;
        $issued = $tokens->issue(7, 'client-1', ['read']);
        $stored = get_option('pollora_oauth_access_tokens');
        foreach ($stored as $hash => $record) {
            $stored[$hash]['expires_at'] = time() - 5;
        }
        update_option('pollora_oauth_access_tokens', $stored);

        (new ExpiredGrantCollector(new Names, new TokenRepository, new ClientRepository))->sweep();

        expect($this->optionValues['pollora_oauth_access_tokens'])->toBe([])
            ->and($tokens->findAccessToken($issued['access_token']))->toBeNull();
    });
});
