<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\AuthorizationCodeRepository;
use Pollora\OAuthServer\ClientDocumentRepository;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\ConsentScreen;
use Pollora\OAuthServer\Controller\AuthorizationController;
use Pollora\OAuthServer\Controller\TokenController;
use Pollora\OAuthServer\Names;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\Support\OptionLock;
use Pollora\OAuthServer\TokenRepository;

require_once __DIR__.'/../Fixtures/oauth-request.php';

const OAUTH_CLI_CLIENT = 'https://cli.example/oauth/client.json';
const OAUTH_CLI_REDIRECT = 'http://localhost:53124/callback';
const OAUTH_CLI_VERIFIER = 'vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv';

/**
 * From the authorization request to the token, for a client that never registered.
 */
beforeEach(function (): void {
    $_GET = [];
    $_POST = [];
    $_SERVER['REQUEST_METHOD'] = 'GET';

    $this->loggedIn = true;
    $this->canConnect = true;
    $this->fetches = 0;

    Functions\when('wp_generate_uuid4')->justReturn('client-1');
    Functions\when('get_locale')->justReturn('en_US');
    Functions\when('is_user_logged_in')->alias(fn (): bool => $this->loggedIn);
    Functions\when('current_user_can')->alias(fn (): bool => $this->canConnect);
    Functions\when('user_can')->justReturn(true);
    Functions\when('get_current_user_id')->justReturn(7);
    Functions\when('wp_get_current_user')->justReturn(new WP_User(['ID' => 7, 'display_name' => 'Ada', 'user_login' => 'ada']));
    Functions\when('wp_nonce_field')->justReturn('');
    Functions\when('wp_verify_nonce')->justReturn(true);
    Functions\when('wp_login_url')->alias(static fn (string $redirect = ''): string => 'https://example.test/wp-login.php?redirect_to='.rawurlencode($redirect));
    Functions\when('add_query_arg')->alias(static function (array $args, string $url): string {
        $pairs = [];
        foreach ($args as $key => $value) {
            $pairs[] = $key.'='.$value;
        }

        return $url.(str_contains($url, '?') ? '&' : '?').implode('&', $pairs);
    });

    oauthStubHttp(function (string $url): array {
        $this->fetches++;

        return oauthDocumentResponse((string) json_encode([
            'client_id' => $url,
            'client_name' => 'Example <CLI>',
            'redirect_uris' => ['http://localhost/callback', 'https://cli.example/cb'],
        ]));
    });

    $this->clients = new ClientRepository;
    $this->codes = new AuthorizationCodeRepository;
    $this->tokens = new TokenRepository;
    $this->addresses = ['93.184.215.14'];

    $this->authorize = fn (array $config = [], ?ClientRepository $clients = null) => (new AuthorizationController(
        oauthConfiguration($config),
        $clients ?? $this->clients,
        $this->codes,
        new ConsentScreen(new Names, oauthEndpoints()),
        oauthEndpoints(),
        new ClientDocumentRepository(new Names, fn (): array => $this->addresses),
    ))->handle();

    $this->request = static fn (array $overrides = []): array => $overrides + [
        'client_id' => OAUTH_CLI_CLIENT,
        'redirect_uri' => OAUTH_CLI_REDIRECT,
        'response_type' => 'code',
        'code_challenge' => Pkce::challengeFor(OAUTH_CLI_VERIFIER),
        'code_challenge_method' => 'S256',
        'scope' => 'read',
        'state' => 'xyz',
    ];

    $this->approve = function (array $overrides = [], ?ClientRepository $clients = null) {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = ($this->request)($overrides) + ['oauth_decision' => 'approve', '_wpnonce' => 'n'];

        return ($this->authorize)([], $clients);
    };
});

afterEach(function (): void {
    $_GET = [];
    $_POST = [];
    unset($_SERVER['REQUEST_METHOD']);
});

describe('before anything is fetched', function (): void {
    it('sends an anonymous visitor to log in, with the request intact', function (): void {
        $this->loggedIn = false;
        $_GET = ($this->request)();

        $location = ($this->authorize)()->headers['Location'];

        expect($location)->toStartWith('https://example.test/wp-login.php')
            ->and(rawurldecode(rawurldecode($location)))->toContain('client_id='.OAUTH_CLI_CLIENT)
            ->and($this->fetches)->toBe(0);
    });

    it('stops a user who may not connect applications, without redirecting to an unverified address', function (): void {
        $this->canConnect = false;
        $_GET = ($this->request)();

        $response = ($this->authorize)();

        expect($response->status)->toBe(403)
            ->and($response->headers)->not->toHaveKey('Location')
            ->and($this->fetches)->toBe(0);
    });

    it('does not know such clients when the site does not accept them', function (): void {
        ($this->approve)();
        $this->fetches = 0;
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_GET = ($this->request)();

        $response = ($this->authorize)(['open' => false]);

        expect($response->status)->toBe(400)
            ->and($response->body)->toContain('Unknown application')
            ->and($this->fetches)->toBe(0);
    });
});

describe('the consent screen', function (): void {
    it('shows the host that vouches for the client, its name escaped, and a warning when it runs locally', function (): void {
        $_GET = ($this->request)();

        $response = ($this->authorize)();

        expect($response->status)->toBe(200)
            ->and($response->body)->toContain('Example')
            ->and($response->body)->not->toContain('<CLI>')
            ->and($response->body)->toContain('<strong>cli.example</strong>')
            ->and($response->body)->toContain('its identity cannot be proved')
            ->and($this->clients->all())->toBe([]);
    });

    it('does not warn about a client that is returned to its own site', function (): void {
        $_GET = ($this->request)(['redirect_uri' => 'https://cli.example/cb']);

        $body = ($this->authorize)()->body;

        expect($body)->toContain('<strong>cli.example</strong>')
            ->and($body)->not->toContain('its identity cannot be proved');
    });

    it('refuses a redirect URI the document does not list', function (string $uri): void {
        $_GET = ($this->request)(['redirect_uri' => $uri]);

        $response = ($this->authorize)();

        expect($response->status)->toBe(400)
            ->and($response->headers)->not->toHaveKey('Location');
    })->with(['https://evil.example/cb', 'http://localhost:53124/other', 'https://cli.example:8443/cb']);

    it('shows an error page, without the reason, when the document cannot be trusted', function (): void {
        $this->addresses = ['10.0.0.5'];
        $_GET = ($this->request)();

        $response = ($this->authorize)();

        expect($response->status)->toBe(400)
            ->and($response->headers)->not->toHaveKey('Location')
            ->and($response->body)->toContain('Unverified application')
            ->and($response->body)->not->toContain('not public');
    });
});

describe('an approved client', function (): void {
    beforeEach(function (): void {
        $this->token = fn (array $params) => (new TokenController(oauthConfiguration(), $this->clients, $this->codes, $this->tokens))
            ->handle(oauthTokenRequest($params + ['client_id' => OAUTH_CLI_CLIENT]));

        $this->connect = function () {
            parse_str((string) parse_url(($this->approve)()->headers['Location'], PHP_URL_QUERY), $query);

            return ($this->token)([
                'grant_type' => 'authorization_code',
                'code' => $query['code'],
                'redirect_uri' => OAUTH_CLI_REDIRECT,
                'code_verifier' => OAUTH_CLI_VERIFIER,
            ]);
        };
    });

    it('gets a token, then refreshes it, with a single fetch and none at the token endpoint', function (): void {
        $issued = ($this->connect)();
        $refreshed = ($this->token)(['grant_type' => 'refresh_token', 'refresh_token' => $issued->get_data()['refresh_token']]);

        expect($issued->get_status())->toBe(200)
            ->and($refreshed->get_status())->toBe(200)
            ->and($this->fetches)->toBe(1);
    });

    it('appears in the list of clients, and stays once connected', function (): void {
        ($this->connect)();

        expect($this->clients->all())->toHaveCount(1)
            ->and($this->clients->all()[0]->id)->toBe(OAUTH_CLI_CLIENT)
            ->and($this->clients->purgeStale(-10))->toBe(0);
    });

    it('is purged like the others when it never asks for its token', function (): void {
        ($this->approve)();

        expect($this->clients->purgeStale(-10))->toBe(1);
    });

    it('loses its access when an administrator removes it', function (): void {
        $issued = ($this->connect)();
        $this->clients->delete(OAUTH_CLI_CLIENT);

        $refreshed = ($this->token)(['grant_type' => 'refresh_token', 'refresh_token' => $issued->get_data()['refresh_token']]);

        expect($refreshed->get_status())->toBe(401)
            ->and($refreshed->get_data()['error'])->toBe('invalid_client');
    });

    it('is recorded once, keeping its first date and its connection when approved again', function (): void {
        ($this->connect)();
        $this->optionValues['pollora_oauth_clients'][OAUTH_CLI_CLIENT]['created_at'] = 1000;
        $this->optionValues['pollora_oauth_clients'][OAUTH_CLI_CLIENT]['name'] = 'Old name';

        ($this->approve)();

        expect($this->clients->all())->toHaveCount(1)
            ->and($this->clients->all()[0]->createdAt)->toBe(1000)
            ->and($this->clients->all()[0]->name)->not->toBe('Old name')
            ->and($this->clients->purgeStale(-10))->toBe(0);
    });

    it('gets no code when it could not be recorded', function (): void {
        // Another request holds the lock.
        (new OptionLock(10, 0))->acquire('clients');

        $response = ($this->approve)([], new ClientRepository(lock: new OptionLock(10, 0)));

        expect($response->headers['Location'])->toStartWith(OAUTH_CLI_REDIRECT)
            ->and($response->headers['Location'])->toContain('error=temporarily_unavailable')
            ->and($response->headers['Location'])->not->toContain('code=');
    });
});

describe('the configuration', function (): void {
    it('follows the rule for registration unless told otherwise', function (bool $registration, ?bool $documents, bool $open): void {
        $config = new Configuration(
            'my/v1',
            fn (): string => '',
            'mcp',
            [],
            fn (): string => 'read',
            fn (): bool => $registration,
            clientDocumentsOpen: $documents === null ? null : fn (): bool => $documents,
        );

        expect(($config->clientDocumentsOpen)())->toBe($open);
    })->with([
        [true, null, true],
        [false, null, false],
        [false, true, true],
        [true, false, false],
    ]);
});
