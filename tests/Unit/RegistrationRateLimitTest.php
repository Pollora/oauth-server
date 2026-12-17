<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Controller\RegistrationController;

require_once __DIR__.'/../Fixtures/oauth-request.php';

const RATE_FILTER = 'pollora_oauth_registration_rate_limit';

beforeEach(function (): void {
    $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
    Functions\when('wp_generate_uuid4')->justReturn('client-1');
    Functions\when('wp_hash_password')->alias(static fn (string $p): string => 'hashed:'.$p);
    Functions\when('wp_generate_password')->justReturn(str_repeat('p', 48));

    // Every transient written, with the time to live it was given.
    $this->ttls = [];
    Functions\when('set_transient')->alias(function (string $name, mixed $value, int $ttl) {
        $this->transientValues[$name] = $value;
        $this->ttls[$name] = $ttl;

        return true;
    });

    $this->filter = static fn (mixed $config) => Functions\when('apply_filters')->alias(
        static fn (string $hook, mixed $value): mixed => $hook === RATE_FILTER ? $config : $value,
    );
    $this->attempt = function (): WP_REST_Response {
        return (new RegistrationController(oauthConfiguration(), new ClientRepository))
            ->handle(oauthTokenRequest([], [], ['redirect_uris' => ['https://app.example/cb']]));
    };
    $this->key = static fn (string $address): string => 'pollora_oauth_reg_rate_'.hash('sha256', $address);
});

afterEach(function (): void {
    unset($_SERVER['REMOTE_ADDR']);
});

describe('the registration rate limit', function (): void {
    it('allows twenty attempts an hour from one address when the site says nothing', function (): void {
        $statuses = [];

        for ($i = 0; $i < 21; $i++) {
            $statuses[] = ($this->attempt)()->get_status();
        }

        $stored = $this->transientValues[($this->key)('203.0.113.9')];

        expect(array_slice($statuses, 0, 20))->each->toBe(201)
            ->and($statuses[20])->toBe(429)
            ->and($stored['count'])->toBe(20)
            ->and($stored['reset_at'])->toBeBetween(time() + 3598, time() + 3600);
    });

    it('keeps the count under the hash of the address, and the time to live to the end of the window', function (): void {
        ($this->filter)(['limit' => 5, 'window' => 600]);

        ($this->attempt)();

        $key = ($this->key)('203.0.113.9');

        expect($this->transientValues)->toHaveKey($key)
            ->and($this->transientValues[$key]['count'])->toBe(1)
            ->and($this->ttls[$key])->toBeBetween(598, 600);
    });

    it('counts an address without a REMOTE_ADDR under the hash of the empty string', function (): void {
        unset($_SERVER['REMOTE_ADDR']);
        ($this->filter)(['limit' => 5, 'window' => 600]);

        ($this->attempt)();

        expect($this->transientValues)->toHaveKey(($this->key)(''));
    });

    it('reads a limit and a window that are numeric strings', function (): void {
        ($this->filter)(['limit' => '1', 'window' => '600']);

        ($this->attempt)();
        $second = ($this->attempt)();

        expect($second->get_status())->toBe(429)
            ->and((int) $second->get_headers()['Retry-After'])->toBeBetween(598, 600);
    });

    it('falls back to the defaults when the filter returns something unusable', function (mixed $config): void {
        ($this->filter)($config);

        $stored = null;
        ($this->attempt)();
        $stored = $this->transientValues[($this->key)('203.0.113.9')];

        expect($stored['count'])->toBe(1)
            ->and($stored['reset_at'])->toBeBetween(time() + 3598, time() + 3600);
    })->with([
        'not an array' => ['nope'],
        'a limit that is not a number' => [['limit' => 'many', 'window' => 'long']],
        'nothing in it' => [[]],
    ]);

    it('takes a window of zero or less as one second, never as no window', function (): void {
        ($this->filter)(['limit' => 5, 'window' => 0]);

        ($this->attempt)();

        expect($this->ttls[($this->key)('203.0.113.9')])->toBe(1);
    });

    it('starts a new window once the old one is over', function (): void {
        ($this->filter)(['limit' => 1, 'window' => 600]);
        $this->transientValues[($this->key)('203.0.113.9')] = ['count' => 1, 'reset_at' => time() - 1];

        $status = ($this->attempt)()->get_status();
        $stored = $this->transientValues[($this->key)('203.0.113.9')];

        expect($status)->toBe(201)
            ->and($stored['count'])->toBe(1)
            ->and($stored['reset_at'])->toBeBetween(time() + 598, time() + 600);
    });

    it('refuses while the window runs and the limit is reached, without counting the refusal', function (): void {
        ($this->filter)(['limit' => 2, 'window' => 600]);
        $reset = time() + 300;
        $this->transientValues[($this->key)('203.0.113.9')] = ['count' => 2, 'reset_at' => $reset];

        $response = ($this->attempt)();

        expect($response->get_status())->toBe(429)
            ->and((int) $response->get_headers()['Retry-After'])->toBeBetween(298, 300)
            ->and($this->transientValues[($this->key)('203.0.113.9')])->toBe(['count' => 2, 'reset_at' => $reset])
            ->and($this->ttls)->toBe([]);
    });

    it('lets an attempt through while the count is below the limit, and counts it', function (): void {
        ($this->filter)(['limit' => 3, 'window' => 600]);
        $reset = time() + 300;
        $this->transientValues[($this->key)('203.0.113.9')] = ['count' => 2, 'reset_at' => $reset];

        $status = ($this->attempt)()->get_status();

        expect($status)->toBe(201)
            ->and($this->transientValues[($this->key)('203.0.113.9')])->toBe(['count' => 3, 'reset_at' => $reset]);
    });

    it('asks the client to wait at least one second', function (): void {
        ($this->filter)(['limit' => 1, 'window' => 600]);
        $this->transientValues[($this->key)('203.0.113.9')] = ['count' => 1, 'reset_at' => time() + 1];

        expect((int) ($this->attempt)()->get_headers()['Retry-After'])->toBeGreaterThanOrEqual(1);
    });

    it('reads a damaged counter as no counter', function (mixed $stored): void {
        ($this->filter)(['limit' => 1, 'window' => 600]);
        $this->transientValues[($this->key)('203.0.113.9')] = $stored;

        expect(($this->attempt)()->get_status())->toBe(201);
    })->with([
        'a string' => ['broken'],
        'a count and no end' => [['count' => 9]],
        'an end in the past' => [['count' => 9, 'reset_at' => 1]],
    ]);
});
