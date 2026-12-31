<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\AuthorizationCodeRepository;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Controller\TokenController;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\Support\OptionLock;
use Pollora\OAuthServer\TokenRepository;

require_once __DIR__.'/../Fixtures/oauth-request.php';

beforeEach(function (): void {
    $counter = 0;
    Functions\when('wp_generate_password')->alias(static function (int $length = 12) use (&$counter): string {
        return substr(str_pad('t'.++$counter, $length, 'x'), 0, $length);
    });
    Functions\when('wp_generate_uuid4')->justReturn('client-1');
    Functions\when('wp_hash_password')->alias(static fn (string $p): string => 'hashed:'.$p);
    Functions\when('wp_check_password')->alias(static fn (string $p, string $h): bool => $h === 'hashed:'.$p);
    Functions\when('user_can')->justReturn(true);

    $clients = new ClientRepository;
    $this->tokens = new TokenRepository;
    $this->codes = new AuthorizationCodeRepository;
    $this->controller = new TokenController(oauthConfiguration(), $clients, $this->codes, $this->tokens);
    $this->secret = $clients->create('App', ['https://app.example/cb'])['secret'];
    $this->ask = fn (array $params): WP_REST_Response => $this->controller->handle(oauthTokenRequest($params + ['client_id' => 'client-1', 'client_secret' => $this->secret]));
});

it('revokes what a code granted, refreshed tokens included, when the code is presented again', function (): void {
    $verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    $code = $this->codes->issue(7, 'client-1', 'https://app.example/cb', Pkce::challengeFor($verifier), ['read']);
    $exchange = ['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => 'https://app.example/cb', 'code_verifier' => $verifier];
    $first = ($this->ask)($exchange)->get_data();
    $second = ($this->ask)(['grant_type' => 'refresh_token', 'refresh_token' => $first['refresh_token']])->get_data();
    $other = $this->tokens->issue(7, 'client-1', ['read']);

    expect($this->tokens->findAccessToken($second['access_token']))->not->toBeNull();

    expect(($this->ask)($exchange)->get_data()['error'])->toBe('invalid_grant')
        ->and($this->tokens->findAccessToken($first['access_token']))->toBeNull()
        ->and($this->tokens->findAccessToken($second['access_token']))->toBeNull()
        ->and($this->tokens->consumeRefreshToken($second['refresh_token']))->toBeNull()
        ->and($this->tokens->findAccessToken($other['access_token']))->not->toBeNull();
});

it('leaves a lineage alone when another client presents its code', function (): void {
    $issued = $this->tokens->issue(7, 'client-1', ['read'], 'family');

    $this->tokens->revokeFamily('family', 'client-2');

    expect($this->tokens->findAccessToken($issued['access_token']))->not->toBeNull();
});

it('stops answering one address that keeps sending wrong secrets for a client, and only it', function (): void {
    $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
    $wrong = ['grant_type' => 'refresh_token', 'client_secret' => 'wrong'];

    for ($i = 0; $i < 30; $i++) {
        expect(($this->ask)($wrong)->get_status())->toBe(401);
    }

    $blocked = ($this->ask)(['grant_type' => 'refresh_token']);

    expect($blocked->get_status())->toBe(429)
        ->and($blocked->get_headers())->toHaveKey('Retry-After');

    $_SERVER['REMOTE_ADDR'] = '198.51.100.1';

    expect(($this->ask)($wrong)->get_status())->toBe(401);

    unset($_SERVER['REMOTE_ADDR']);
});

it('waits for an abandoned lock to expire before writing a revocation', function (): void {
    $repository = new TokenRepository(lock: new OptionLock(1, 100));
    $issued = $repository->issue(7, 'client-1', ['read']);
    (new OptionLock)->acquire('pollora_oauth_access_tokens');

    $repository->revoke($issued['access_token']);

    // Taken over once stale, then released: written past, the abandoned row would still be there.
    expect((new OptionLock(10, 0))->acquire('pollora_oauth_access_tokens'))->toBeTrue()
        ->and($repository->findAccessToken($issued['access_token']))->toBeNull();
});
