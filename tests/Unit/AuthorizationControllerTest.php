<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\AuthorizationCodeRepository;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\ConsentScreen;
use Pollora\OAuthServer\Controller\AuthorizationController;
use Pollora\OAuthServer\Http\HttpResponse;
use Pollora\OAuthServer\Names;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\Scope;

const OAUTH_AUTH_REDIRECT = 'https://app.example/cb';

/**
 * Query string of a redirect, decoded.
 *
 * @return array<string, string>
 */
function oauthQueryOf(HttpResponse $response): array
{
    parse_str((string) parse_url($response->headers['Location'], PHP_URL_QUERY), $query);

    /** @var array<string, string> $query */
    return $query;
}

beforeEach(function (): void {
    $_GET = [];
    $_POST = [];
    $_SERVER['REQUEST_METHOD'] = 'GET';

    $this->loggedIn = true;
    $this->canConnect = true;
    $this->nonceValid = true;

    Functions\when('wp_generate_uuid4')->justReturn('client-1');
    Functions\when('wp_hash_password')->alias(static fn (string $p): string => 'hashed:'.$p);
    Functions\when('get_locale')->justReturn('en_US');
    Functions\when('is_user_logged_in')->alias(fn (): bool => $this->loggedIn);
    Functions\when('current_user_can')->alias(fn (): bool => $this->canConnect);
    Functions\when('get_current_user_id')->justReturn(7);
    Functions\when('wp_get_current_user')->justReturn(new WP_User(['ID' => 7, 'display_name' => 'Ada', 'user_login' => 'ada']));
    Functions\when('wp_nonce_field')->justReturn('<input type="hidden" name="_wpnonce" value="n">');
    Functions\when('wp_verify_nonce')->alias(fn (): bool => $this->nonceValid);
    Functions\when('wp_login_url')->alias(static fn (string $redirect = ''): string => 'https://example.test/wp-login.php?redirect_to='.rawurlencode($redirect));
    // Faithful to core: values are appended verbatim, which is why the controller encodes them itself.
    Functions\when('add_query_arg')->alias(static function (array $args, string $url): string {
        $pairs = [];
        foreach ($args as $key => $value) {
            $pairs[] = $key.'='.$value;
        }

        return $url.(str_contains($url, '?') ? '&' : '?').implode('&', $pairs);
    });

    $this->codes = new AuthorizationCodeRepository;
    $this->controller = new AuthorizationController(
        oauthConfiguration(),
        new ClientRepository,
        $this->codes,
        new ConsentScreen(new Names, oauthEndpoints()),
        oauthEndpoints(),
    );

    (new ClientRepository)->create('Claude <script>', [OAUTH_AUTH_REDIRECT]);

    $this->challenge = Pkce::challengeFor(str_repeat('v', 64));
    $this->request = fn (array $overrides = []): array => $overrides + [
        'client_id' => 'client-1',
        'redirect_uri' => OAUTH_AUTH_REDIRECT,
        'response_type' => 'code',
        'code_challenge' => $this->challenge,
        'code_challenge_method' => 'S256',
        'scope' => 'read write',
        'state' => 'xyz',
    ];
});

afterEach(function (): void {
    $_GET = [];
    $_POST = [];
    unset($_SERVER['REQUEST_METHOD']);
});

describe('requests that must never be redirected', function (): void {
    it('shows an error page for an unknown client', function (): void {
        $_GET = ($this->request)(['client_id' => 'nobody']);

        $response = $this->controller->handle();

        expect($response->status)->toBe(400)
            ->and($response->headers)->not->toHaveKey('Location');
    });

    it('shows an error page when the redirect URI is not exactly a registered one', function (string $uri): void {
        $_GET = ($this->request)(['redirect_uri' => $uri]);

        $response = $this->controller->handle();

        expect($response->status)->toBe(400)
            ->and($response->headers)->not->toHaveKey('Location');
    })->with([
        'another host' => ['https://evil.example/cb'],
        'a path prefix' => [OAUTH_AUTH_REDIRECT.'/../evil'],
        'an added query' => [OAUTH_AUTH_REDIRECT.'?x=1'],
        'a trailing slash' => [OAUTH_AUTH_REDIRECT.'/'],
        'empty' => [''],
    ]);

    it('does the same on the POST that would issue the code', function (): void {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = ($this->request)(['redirect_uri' => 'https://evil.example/cb']) + ['oauth_decision' => 'approve', '_wpnonce' => 'n'];

        $response = $this->controller->handle();

        expect($response->headers)->not->toHaveKey('Location')
            ->and($this->transientValues)->toBe([]);
    });

    it('treats array-valued parameters as absent rather than fatal', function (): void {
        $_GET = ($this->request)(['client_id' => ['client-1'], 'redirect_uri' => [OAUTH_AUTH_REDIRECT]]);

        expect($this->controller->handle()->status)->toBe(400);
    });
});

describe('requests reported back to the verified client', function (): void {
    it('refuses a response type other than code', function (string $type): void {
        $_GET = ($this->request)(['response_type' => $type]);

        $query = oauthQueryOf($this->controller->handle());

        expect($query)->toMatchArray(['error' => 'unsupported_response_type', 'state' => 'xyz']);
    })->with(['token' => ['token'], 'empty' => ['']]);

    it('refuses PKCE that is missing, plain or too short', function (array $override): void {
        $_GET = ($this->request)($override);

        $response = $this->controller->handle();

        expect($response->status)->toBe(302)
            ->and($response->headers['Location'])->toStartWith(OAUTH_AUTH_REDIRECT)
            ->and(oauthQueryOf($response)['error'])->toBe('invalid_request');
    })->with([
        'no challenge' => [['code_challenge' => '']],
        'plain method' => [['code_challenge_method' => 'plain']],
        'no method' => [['code_challenge_method' => '']],
        'a short challenge' => [['code_challenge' => 'short']],
    ]);

    it('omits state when the client sent none', function (): void {
        $_GET = ($this->request)(['response_type' => 'token', 'state' => '']);

        expect(oauthQueryOf($this->controller->handle()))->not->toHaveKey('state');
    });

    it('sends an anonymous visitor to log in, then back with the request intact', function (): void {
        $this->loggedIn = false;
        $_GET = ($this->request)();

        $location = $this->controller->handle()->headers['Location'];

        expect($location)->toStartWith('https://example.test/wp-login.php?redirect_to=')
            ->and(rawurldecode($location))->toContain('client_id=client-1')
            ->and(rawurldecode($location))->toContain('scope=read%20write');
    });

    it('denies a user without the required capability', function (): void {
        $this->canConnect = false;
        $_GET = ($this->request)();

        $response = $this->controller->handle();

        // A page, not a redirect: any account could otherwise be sent to the address of a client anyone registered.
        expect($response->status)->toBe(403)
            ->and($response->headers)->not->toHaveKey('Location');
    });

    it('sends a visitor to sign in before it says anything to the client', function (): void {
        $this->loggedIn = false;
        $_GET = ($this->request)(['response_type' => 'token']);

        expect($this->controller->handle()->headers['Location'])->not->toStartWith(OAUTH_AUTH_REDIRECT);
    });

    it('consents to nothing on a request that carries an access token', function (string $method): void {
        $_SERVER['REQUEST_METHOD'] = $method;
        Scope::setCurrent(['read']);
        $_GET = ($this->request)();
        $_POST = ($this->request)() + ['oauth_decision' => 'approve', '_wpnonce' => 'n'];

        $response = $this->controller->handle();

        expect($response->status)->toBe(403)
            ->and($response->body)->not->toContain('oauth_decision')
            ->and($this->transientValues)->toBe([]);
    })->with(['GET', 'POST']);
});

describe('the consent screen', function (): void {
    it('is shown on GET, with the client name escaped, and issues nothing', function (): void {
        $_GET = ($this->request)();

        $response = $this->controller->handle();

        expect($response->status)->toBe(200)
            ->and($response->body)->toContain('Claude &lt;script&gt;')
            ->and($response->body)->not->toContain('Claude <script>')
            ->and($response->headers['X-Frame-Options'])->toBe('DENY')
            ->and($this->transientValues)->toBe([]);
    });
});

describe('approval', function (): void {
    beforeEach(function (): void {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $this->post = fn (array $overrides = []): array => ($this->request)($overrides) + ['oauth_decision' => 'approve', '_wpnonce' => 'n'];
    });

    it('issues a code bound to the user, client, redirect URI, challenge and scopes', function (): void {
        $_POST = ($this->post)();

        $response = $this->controller->handle();
        $query = oauthQueryOf($response);

        expect($response->status)->toBe(302)
            ->and($response->headers['Location'])->toStartWith(OAUTH_AUTH_REDIRECT.'?')
            ->and($query['state'])->toBe('xyz')
            ->and($this->codes->consume($query['code']))->toBe([
                'user_id' => 7,
                'client_id' => 'client-1',
                'redirect_uri' => OAUTH_AUTH_REDIRECT,
                'code_challenge' => $this->challenge,
                'scopes' => ['read', 'write'],
            ]);
    });

    it('grants read only when write was not asked for', function (): void {
        $_POST = ($this->post)(['scope' => 'read']);

        $query = oauthQueryOf($this->controller->handle());

        expect($this->codes->consume($query['code'])['scopes'])->toBe(['read']);
    });

    it('encodes a hostile state so it cannot graft a parameter onto the redirect', function (): void {
        $_POST = ($this->post)(['state' => 'a&code=attacker']);

        $response = $this->controller->handle();
        $query = oauthQueryOf($response);

        expect($query['state'])->toBe('a&code=attacker')
            ->and($query['code'])->not->toBe('attacker')
            ->and(substr_count($response->headers['Location'], 'code='))->toBe(1);
    });

    it('issues nothing without a valid nonce', function (): void {
        $this->nonceValid = false;
        $_POST = ($this->post)();

        $response = $this->controller->handle();

        expect($response->status)->toBe(403)
            ->and($response->headers)->not->toHaveKey('Location')
            ->and($this->transientValues)->toBe([]);
    });

    it('issues nothing when the user declines, or when no decision is sent', function (?string $decision): void {
        $_POST = ($this->post)();
        unset($_POST['oauth_decision']);

        if ($decision !== null) {
            $_POST['oauth_decision'] = $decision;
        }

        $query = oauthQueryOf($this->controller->handle());

        expect($query['error'])->toBe('access_denied')
            ->and($query)->not->toHaveKey('code')
            ->and($this->transientValues)->toBe([]);
    })->with([
        'denied' => ['deny'],
        'garbage' => ['APPROVE-ish'],
        'nothing' => [null],
    ]);

    it('issues nothing when the user lacks the capability, even with a valid nonce', function (): void {
        $this->canConnect = false;
        $_POST = ($this->post)();

        expect($this->controller->handle()->status)->toBe(403)
            ->and($this->transientValues)->toBe([]);
    });

    it('issues nothing when the PKCE challenge is not S256', function (): void {
        $_POST = ($this->post)(['code_challenge_method' => 'plain']);

        expect(oauthQueryOf($this->controller->handle()))->not->toHaveKey('code')
            ->and($this->transientValues)->toBe([]);
    });
});

describe('reading the request exactly', function (): void {
    beforeEach(function (): void {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $this->post = fn (array $overrides = []): array => ($this->request)($overrides) + ['oauth_decision' => 'approve', '_wpnonce' => 'n'];
    });

    it('reads a lower-case POST as a POST', function (): void {
        $_SERVER['REQUEST_METHOD'] = 'post';
        $_POST = ($this->post)();

        expect(oauthQueryOf($this->controller->handle()))->toHaveKey('code');
    });

    it('reads a missing method as a GET, which only renders the form', function (): void {
        unset($_SERVER['REQUEST_METHOD']);
        $_GET = ($this->request)();

        $response = $this->controller->handle();

        expect($response->status)->toBe(200)
            ->and($response->body)->toContain('oauth_decision');
    });

    it('trims every carried parameter, and reads a non-scalar one as empty', function (): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_GET = ($this->request)(['client_id' => '  client-1  ', 'state' => ['a'], 'scope' => " read\t"]);

        $response = $this->controller->handle();

        expect($response->status)->toBe(200)
            ->and($response->body)->toContain('name="state" value=""');
    });

    it('refuses a nonce that was not posted at all, without trusting an absent one', function (): void {
        $seen = null;
        Functions\when('wp_verify_nonce')->alias(static function (string $nonce) use (&$seen): bool {
            $seen = $nonce;

            return false;
        });
        $_POST = ($this->post)();
        unset($_POST['_wpnonce']);

        $response = $this->controller->handle();

        expect($response->status)->toBe(403)->and($seen)->toBe('');
    });

    it('trims nothing off the nonce it was given but strips markup', function (): void {
        $seen = null;
        Functions\when('wp_verify_nonce')->alias(static function (string $nonce) use (&$seen): bool {
            $seen = $nonce;

            return true;
        });
        $_POST = ($this->post)(['_wpnonce' => '<b>abc</b>']);

        $this->controller->handle();

        expect($seen)->toBe('abc');
    });

    it('words the refusals the way a client logs them', function (): void {
        $_POST = ($this->post)(['code_challenge_method' => 'plain']);
        $plain = oauthQueryOf($this->controller->handle());

        $_POST = ($this->post)(['response_type' => 'token']);
        $token = oauthQueryOf($this->controller->handle());

        expect($plain)->toBe(['error' => 'invalid_request', 'error_description' => 'A PKCE code_challenge with code_challenge_method=S256 is required.', 'state' => 'xyz'])
            ->and($token)->toBe(['error' => 'unsupported_response_type', 'error_description' => 'Only the authorization code flow is supported.', 'state' => 'xyz']);
    });
});
