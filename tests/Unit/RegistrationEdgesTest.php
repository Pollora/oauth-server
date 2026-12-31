<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\ClientLimitReachedException;
use Pollora\OAuthServer\ClientMetadata;
use Pollora\OAuthServer\ClientRepository;

it('keeps the usable URIs that follow an unusable one', function (mixed $bad): void {
    expect(ClientMetadata::redirectUris(['redirect_uris' => [$bad, 'https://app.test/cb']]))->toBe(['https://app.test/cb']);
})->with([
    'not a string' => [['https://a.test']],
    'no scheme' => '//app.test/cb',
    'no host' => 'https:///',
    'space' => 'https://app.test/c b',
    'fragment' => 'https://app.test/cb#f',
    'password alone' => 'https://:pw@app.test/cb',
    'plain http' => 'http://app.test/cb',
]);

it('takes a half bracketed or a bracketed name for no loopback', function (string $host): void {
    expect(ClientMetadata::isLoopbackHost($host))->toBeFalse();
})->with(['[::1', '::1]', '[localhost]', 'x[::1]']);

it('makes room with the oldest waiting client, whatever the order they are stored in', function (): void {
    Functions\when('apply_filters')->alias(static fn (string $hook, mixed $value): mixed => $hook === 'pollora_oauth_max_registered_clients' ? 3 : $value);
    Functions\when('wp_generate_uuid4')->justReturn('new');
    $waiting = static fn (?int $at): array => ['self_registered' => true, 'awaiting_first_token' => true] + ($at === null ? [] : ['created_at' => $at]);
    $this->optionValues['pollora_oauth_clients'] = ['late' => $waiting(300), 'undated' => $waiting(null), 'early' => $waiting(100)];

    (new ClientRepository)->create('New', ['https://n.test/cb'], 'none', true);

    expect(array_keys($this->optionValues['pollora_oauth_clients']))->toBe(['late', 'early', 'new']);
});

it('counts a connected client against the ceiling without ever removing it', function (): void {
    Functions\when('apply_filters')->alias(static fn (string $hook, mixed $value): mixed => $hook === 'pollora_oauth_max_registered_clients' ? 1 : $value);
    Functions\when('wp_generate_uuid4')->justReturn('new');
    $this->optionValues['pollora_oauth_clients'] = ['used' => ['self_registered' => true, 'created_at' => 1]];

    expect(fn () => (new ClientRepository)->create('New', ['https://n.test/cb'], 'none', true))->toThrow(ClientLimitReachedException::class);
});

it('never purges a client that did not register itself, whatever else its record says', function (): void {
    $this->optionValues['pollora_oauth_clients'] = [
        'by hand' => ['awaiting_first_token' => true, 'created_at' => 1],
        'marked false' => ['self_registered' => false, 'awaiting_first_token' => true, 'created_at' => 1],
    ];

    expect((new ClientRepository)->purgeStale())->toBe(0);
});
