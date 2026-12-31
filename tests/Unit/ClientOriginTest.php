<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\ClientRepository;

beforeEach(function (): void {
    $counter = 0;
    Functions\when('wp_generate_uuid4')->alias(static function () use (&$counter): string {
        return 'client-'.++$counter;
    });
});

it('replaces the oldest waiting client of an address past its share, and nobody else\'s', function (): void {
    $repository = new ClientRepository;
    $register = fn (?string $origin) => $repository->create('App', ['https://a.example/cb'], 'none', true, $origin)['client']->id;
    $other = $register('other');
    $first = $register('mine');
    $connected = $register('mine');
    $repository->markConnected($connected);
    $rest = array_map(static fn (): string => $register('mine'), range(1, 10));

    expect($repository->find($first))->toBeNull()
        ->and($repository->find($other))->not->toBeNull()
        ->and($repository->find($connected))->not->toBeNull()
        ->and(array_filter($rest, fn (string $id): bool => $repository->find($id) !== null))->toHaveCount(10)
        ->and($this->optionValues['pollora_oauth_clients'][$connected])->not->toHaveKey('registered_from');
});
