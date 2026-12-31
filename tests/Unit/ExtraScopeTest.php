<?php

declare(strict_types=1);

use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\Scope;

afterEach(function (): void {
    Scope::setCurrent(null);
});

function configurationDeclaring(array $scopes): Configuration
{
    return new Configuration(
        restNamespace: 'oauth/v1',
        resourceUrl: static fn (): string => 'https://example.test/mcp',
        resourceRoute: 'mcp',
        tokenRoutes: ['mcp'],
        capability: static fn (): string => 'edit_posts',
        registrationOpen: static fn (): bool => true,
        scopes: static fn (): array => $scopes,
    );
}

it('keeps only a namespaced scope that says what it grants', function (): void {
    $config = configurationDeclaring(['jobs:run' => 'Run jobs.', 'write' => 'Read only, honest.', 'jobs:mute' => ' ', 'Jobs:Run' => 'No.', 0 => 'No.']);

    expect($config->extraScopes())->toBe(['jobs:run' => 'Run jobs.'])
        ->and(oauthConfiguration()->extraScopes())->toBe([]);
});

it('grants a declared scope only to who asks for it', function (): void {
    $extra = ['jobs:run' => 'Run jobs.'];

    expect(Scope::parse('read write', $extra))->toBe(['read', 'write'])
        ->and(Scope::parse('jobs:run', $extra))->toBe(['jobs:run', 'read'])
        ->and(Scope::parse('jobs:run'))->toBe(['read'])
        ->and(Scope::supported($extra))->toBe(['read', 'write', 'jobs:run'])
        ->and(Scope::describe('jobs:run', $extra))->toBe('Run jobs.');
});

it('holds a token to a declared scope, and a session to none', function (): void {
    expect(Scope::currentAllows('jobs:run'))->toBeTrue();

    Scope::setCurrent(['read', 'write']);
    expect(Scope::currentAllows('jobs:run'))->toBeFalse();

    Scope::setCurrent(['read', 'jobs:run']);
    expect(Scope::currentAllows('jobs:run'))->toBeTrue()
        ->and(Scope::currentAllowsWrite())->toBeFalse();
});
