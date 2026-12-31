<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientMetadata;
use Pollora\OAuthServer\ConsentScreen;
use Pollora\OAuthServer\Names;

it('registers no redirect URI carrying spaces, controls, a backslash or user information', function (string $uri): void {
    expect(ClientMetadata::redirectUris(['redirect_uris' => [$uri]]))->toBe([]);
})->with([
    'new line' => "https://app.test/cb\r\nSet-Cookie: a=1",
    'space' => 'https://app.test/c b',
    'tab' => "https://app.test/\tcb",
    'delete' => "https://app.test/cb\x7f",
    'backslash' => 'https://app.test\\@evil.test/cb',
    'direction override' => "https://app.test/\u{202E}cb",
    'user' => 'https://app.test@evil.test/cb',
    'user and password' => 'https://user:pw@app.test/cb',
]);

it('takes direction marks and controls out of a client name, and keeps joiners', function (): void {
    expect(ClientMetadata::name(['client_name' => "Cla\u{202E}ude\u{200B}"], 'x'))->toBe('Claude')
        ->and(ClientMetadata::name(['client_name' => "\u{202E}\u{2066}"], 'Unnamed'))->toBe('Unnamed')
        ->and(ClientMetadata::cleanName("a\u{200D}b"))->toBe("a\u{200D}b");
});

it('says on the consent screen that a self-registered client is unverified, and where access goes', function (): void {
    Functions\when('wp_get_current_user')->justReturn((object) ['display_name' => 'Ada', 'user_login' => 'ada']);
    Functions\when('get_locale')->justReturn('en_US');
    Functions\when('get_bloginfo')->justReturn('Site');
    Functions\when('wp_nonce_field')->justReturn('');
    $screen = new ConsentScreen(new Names, oauthEndpoints());
    $params = ['redirect_uri' => 'https://elsewhere.test/cb'];

    $own = $screen->approval(new Client('c1', '', "Cla\u{202E}ude", [], 'none', 0, true), ['read'], $params)->body;
    $hand = $screen->approval(new Client('c2', '', 'App', [], 'none', 0, false), ['read'], $params)->body;

    expect($own)->toContain('registered itself')->toContain('<strong>elsewhere.test</strong>')->toContain('<strong>Claude</strong>')
        ->and($hand)->not->toContain('registered itself');
});
