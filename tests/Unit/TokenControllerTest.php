<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\AuthorizationCodeRepository;
use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientRepository;
use Pollora\OAuthServer\Controller\TokenController;
use Pollora\OAuthServer\Pkce;
use Pollora\OAuthServer\TokenRepository;

require_once __DIR__.'/../Fixtures/oauth-request.php';

const PKCE_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const OAUTH_REDIRECT = 'https://app.example/cb';

beforeEach(function (): void {
    $counter = 0;
    Functions\when('wp_generate_password')->alias(
        static function (int $length = 12) use (&$counter): string {
            return substr(str_pad('t'.++$counter, $length, 'x'), 0, $length);
        },
    );
    Functions\when('wp_generate_uuid4')->justReturn('client-1');
    Functions\when('wp_hash_password')->alias(static fn (string $p): string => 'hashed:'.$p);
    Functions\when('wp_check_password')->alias(static fn (string $p, string $h): bool => $h === 'hashed:'.$p);
    Functions\when('user_can')->justReturn(true);

    $this->clients = new ClientRepository;
    $this->codes = new AuthorizationCodeRepository;
    $this->tokens = new TokenRepository;
    $this->controller = new TokenController(oauthConfiguration(), $this->clients, $this->codes, $this->tokens);

    $created = $this->clients->create('App', [OAUTH_REDIRECT]);
    $this->client = $created['client'];
    $this->secret = $created['secret'];

    $this->issueCode = fn (string $clientId = 'client-1', string $redirect = OAUTH_REDIRECT): string => $this->codes->issue(
        7,
        $clientId,
        $redirect,
        Pkce::challengeFor(PKCE_VERIFIER),
        ['read', 'write'],
    );

    $this->exchange = fn (array $overrides = []): WP_REST_Response => $this->controller->handle(oauthTokenRequest($overrides + [
        'grant_type' => 'authorization_code',
        'client_id' => 'client-1',
        'client_secret' => $this->secret,
        'code' => ($this->issueCode)(),
        'redirect_uri' => OAUTH_REDIRECT,
        'code_verifier' => PKCE_VERIFIER,
    ]));
});

describe('the authorization code grant', function (): void {
    it('issues a token pair for a valid code, redirect URI and verifier', function (): void {
        $response = ($this->exchange)();
        $body = $response->get_data();

        expect($response->get_status())->toBe(200)
            ->and($body)->toMatchArray(['token_type' => 'Bearer', 'expires_in' => 3600, 'scope' => 'read write'])
            ->and($this->tokens->findAccessToken($body['access_token']))->toMatchArray(['user_id' => 7, 'client_id' => 'client-1'])
            ->and($response->get_headers())->toMatchArray(['Cache-Control' => 'no-store', 'Pragma' => 'no-cache']);
    });

    it('refuses to redeem the same code twice', function (): void {
        $code = ($this->issueCode)();

        expect(($this->exchange)(['code' => $code])->get_status())->toBe(200);

        $second = ($this->exchange)(['code' => $code]);

        expect($second->get_status())->toBe(400)
            ->and($second->get_data()['error'])->toBe('invalid_grant');
    });

    it('refuses an unknown or missing code', function (string $code): void {
        $response = ($this->exchange)(['code' => $code]);

        expect($response->get_status())->toBe(400)
            ->and($response->get_data()['error'])->toBe('invalid_grant');
    })->with(['unknown' => ['nope'], 'empty' => ['']]);

    it('refuses a code that was issued to another client', function (): void {
        Functions\when('wp_generate_uuid4')->justReturn('client-2');
        $this->clients->create('Other', [OAUTH_REDIRECT]);
        $stolen = ($this->issueCode)('client-2');

        $response = ($this->exchange)(['code' => $stolen]);

        expect($response->get_status())->toBe(400)
            ->and($response->get_data()['error'])->toBe('invalid_grant');
    });

    it('does not burn a code issued to another client, which its owner can still redeem', function (): void {
        $other = new AuthorizationCodeRepository;
        $code = $other->issue(7, 'client-2', OAUTH_REDIRECT, Pkce::challengeFor(PKCE_VERIFIER), ['read']);

        $attack = ($this->exchange)(['code' => $code]);

        expect($attack->get_data()['error'])->toBe('invalid_grant')
            ->and($other->consume($code, 'client-2'))->toMatchArray(['user_id' => 7, 'client_id' => 'client-2']);
    });

    it('refuses a redirect URI that differs from the one used to obtain the code', function (string $redirect): void {
        $response = ($this->exchange)(['redirect_uri' => $redirect]);

        expect($response->get_status())->toBe(400)
            ->and($response->get_data()['error'])->toBe('invalid_grant');
    })->with([
        'another host' => ['https://evil.example/cb'],
        'a trailing slash' => [OAUTH_REDIRECT.'/'],
        'omitted' => [''],
    ]);

    it('refuses a wrong PKCE verifier and spends the code anyway', function (): void {
        $code = ($this->issueCode)();

        $bad = ($this->exchange)(['code' => $code, 'code_verifier' => str_repeat('z', 43)]);
        $retry = ($this->exchange)(['code' => $code]);

        expect($bad->get_data()['error'])->toBe('invalid_grant')
            ->and($retry->get_data()['error'])->toBe('invalid_grant');
    });

    it('refuses a missing verifier', function (): void {
        expect(($this->exchange)(['code_verifier' => ''])->get_data()['error'])->toBe('invalid_grant');
    });

    it('refuses to issue tokens once the user has lost the required capability', function (): void {
        $checked = [];
        Functions\when('user_can')->alias(function (int $user, string $capability) use (&$checked): bool {
            $checked[] = [$user, $capability];

            return false;
        });

        $response = ($this->exchange)();

        expect($checked)->toBe([[7, 'edit_posts']])
            ->and($response->get_status())->toBe(400)
            ->and($response->get_data()['error'])->toBe('invalid_grant')
            ->and($this->optionValues)->not->toHaveKey('pollora_oauth_access_tokens');
    });
});

describe('client authentication', function (): void {
    it('refuses a wrong secret, an unknown client and a missing secret alike', function (array $override): void {
        $response = ($this->exchange)($override);

        expect($response->get_status())->toBe(401)
            ->and($response->get_data()['error'])->toBe('invalid_client')
            ->and($response->get_headers())->toHaveKey('WWW-Authenticate');
    })->with([
        'wrong secret' => [['client_secret' => 'wrong']],
        'no secret' => [['client_secret' => '']],
        'unknown client' => [['client_id' => 'nobody']],
        'no client at all' => [['client_id' => '']],
    ]);

    it('gives the same answer for an unknown client and a wrong secret', function (): void {
        $unknown = ($this->exchange)(['client_id' => 'nobody'])->get_data();
        $wrong = ($this->exchange)(['client_secret' => 'wrong'])->get_data();

        expect($unknown)->toBe($wrong);
    });

    it('accepts HTTP Basic credentials, urldecoding both halves', function (): void {
        $header = 'Basic '.base64_encode(rawurlencode('client-1').':'.rawurlencode($this->secret));

        $response = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'code' => ($this->issueCode)(),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ], ['authorization' => $header]));

        expect($response->get_status())->toBe(200);
    });

    it('refuses malformed Basic credentials', function (string $header): void {
        $response = $this->controller->handle(oauthTokenRequest(['grant_type' => 'authorization_code'], ['authorization' => $header]));

        expect($response->get_status())->toBe(401);
    })->with([
        'not base64' => ['Basic !!!'],
        'no colon' => ['Basic '.'Y2xpZW50LTE='],
        'another scheme' => ['Bearer abc'],
    ]);

    it('lets a public client authenticate with its identifier alone, relying on PKCE', function (): void {
        Functions\when('wp_generate_uuid4')->justReturn('public-1');
        $this->clients->create('Public', [OAUTH_REDIRECT], Client::AUTH_METHOD_NONE);

        $response = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'client_id' => 'public-1',
            'code' => ($this->issueCode)('public-1'),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ]));

        expect($response->get_status())->toBe(200);

        $bad = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'client_id' => 'public-1',
            'code' => ($this->issueCode)('public-1'),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => 'wrong-verifier-wrong-verifier-wrong-verifier',
        ]));

        expect($bad->get_status())->toBe(400);
    });

    it('reads JSON bodies as well as form bodies', function (): void {
        $response = $this->controller->handle(oauthTokenRequest([], [], [
            'grant_type' => 'authorization_code',
            'client_id' => 'client-1',
            'client_secret' => $this->secret,
            'code' => ($this->issueCode)(),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ]));

        expect($response->get_status())->toBe(200);
    });

    it('refuses an unsupported grant type', function (string $grant): void {
        $response = ($this->exchange)(['grant_type' => $grant]);

        expect($response->get_status())->toBe(400)
            ->and($response->get_data()['error'])->toBe('unsupported_grant_type');
    })->with(['password' => ['password'], 'client_credentials' => ['client_credentials'], 'empty' => ['']]);
});

describe('the refresh token grant', function (): void {
    beforeEach(function (): void {
        $this->refresh = fn (string $token, array $overrides = []): WP_REST_Response => $this->controller->handle(oauthTokenRequest($overrides + [
            'grant_type' => 'refresh_token',
            'client_id' => 'client-1',
            'client_secret' => $this->secret,
            'refresh_token' => $token,
        ]));
    });

    it('rotates the pair, keeping user and scope, and cannot be replayed', function (): void {
        $first = ($this->exchange)()->get_data();

        $second = ($this->refresh)($first['refresh_token']);
        $body = $second->get_data();

        expect($second->get_status())->toBe(200)
            ->and($body['refresh_token'])->not->toBe($first['refresh_token'])
            ->and($body['scope'])->toBe('read write')
            ->and($this->tokens->findAccessToken($body['access_token']))->toMatchArray(['user_id' => 7]);

        $replay = ($this->refresh)($first['refresh_token']);

        expect($replay->get_status())->toBe(400)
            ->and($replay->get_data()['error'])->toBe('invalid_grant');
    });

    it('revokes everything the grant produced when a spent refresh token comes back', function (): void {
        $first = ($this->exchange)()->get_data();
        $second = ($this->refresh)($first['refresh_token'])->get_data();
        $third = ($this->refresh)($second['refresh_token'])->get_data();

        expect($this->tokens->findAccessToken($third['access_token']))->not->toBeNull();

        $replay = ($this->refresh)($first['refresh_token']);

        expect($replay->get_data()['error'])->toBe('invalid_grant')
            ->and($this->tokens->findAccessToken($second['access_token']))->toBeNull()
            ->and($this->tokens->findAccessToken($third['access_token']))->toBeNull()
            ->and(($this->refresh)($third['refresh_token'])->get_data()['error'])->toBe('invalid_grant');
    });

    it('keeps a second grant of the same client out of it', function (): void {
        $first = ($this->exchange)()->get_data();
        $other = ($this->exchange)()->get_data();
        ($this->refresh)($first['refresh_token']);

        ($this->refresh)($first['refresh_token']);

        expect($this->tokens->findAccessToken($other['access_token']))->not->toBeNull()
            ->and(($this->refresh)($other['refresh_token'])->get_status())->toBe(200);
    });

    it('refuses an access token presented as a refresh token', function (): void {
        $first = ($this->exchange)()->get_data();

        expect(($this->refresh)($first['access_token'])->get_data()['error'])->toBe('invalid_grant');
    });

    it('refuses a refresh token that belongs to another client', function (): void {
        $issued = $this->tokens->issue(7, 'someone-else', ['read']);

        $response = ($this->refresh)($issued['refresh_token']);

        expect($response->get_status())->toBe(400)
            ->and($response->get_data()['error'])->toBe('invalid_grant');
    });

    it('does not spend a refresh token of another client, nor revoke its lineage', function (): void {
        $victim = $this->tokens->issue(7, 'someone-else', ['read']);

        ($this->refresh)($victim['refresh_token']);
        $spent = $this->tokens->consumeRefreshToken($victim['refresh_token'], 'someone-else');
        // Presenting the now spent token under another client's name is no replay of it.
        ($this->refresh)($victim['refresh_token']);

        expect($spent)->toMatchArray(['user_id' => 7, 'client_id' => 'someone-else'])
            ->and($this->tokens->findAccessToken($victim['access_token']))->not->toBeNull();
    });

    it('re-checks the capability, so a demoted user cannot keep refreshing', function (): void {
        $first = ($this->exchange)()->get_data();
        Functions\when('user_can')->justReturn(false);

        $response = ($this->refresh)($first['refresh_token']);

        expect($response->get_data()['error'])->toBe('invalid_grant');
    });

    it('refuses an expired refresh token', function (): void {
        $first = ($this->exchange)()->get_data();
        $stored = get_option('pollora_oauth_refresh_tokens');
        foreach ($stored as $hash => $record) {
            $stored[$hash]['expires_at'] = time() - 1;
        }
        update_option('pollora_oauth_refresh_tokens', $stored);

        expect(($this->refresh)($first['refresh_token'])->get_data()['error'])->toBe('invalid_grant');
    });
});

describe('revocation', function (): void {
    beforeEach(function (): void {
        $this->revokeAs = fn (string $token, array $credentials = [], array $headers = []): WP_REST_Response => $this->controller->revoke(
            oauthTokenRequest(['token' => $token] + $credentials, $headers),
        );
        $this->credentials = fn (): array => ['client_id' => 'client-1', 'client_secret' => $this->secret];
    });

    it('revokes an access token for the client it was issued to', function (): void {
        $issued = $this->tokens->issue(7, 'client-1', ['read']);

        $response = ($this->revokeAs)($issued['access_token'], ($this->credentials)());

        expect($response->get_status())->toBe(200)
            ->and($this->tokens->findAccessToken($issued['access_token']))->toBeNull();
    });

    it('revokes a refresh token too', function (): void {
        $issued = $this->tokens->issue(7, 'client-1', ['read']);

        ($this->revokeAs)($issued['refresh_token'], ($this->credentials)());

        expect($this->tokens->consumeRefreshToken($issued['refresh_token']))->toBeNull();
    });

    it('takes the credentials from an HTTP Basic header as well', function (): void {
        $issued = $this->tokens->issue(7, 'client-1', ['read']);
        $header = 'Basic '.base64_encode('client-1:'.$this->secret);

        $response = ($this->revokeAs)($issued['access_token'], [], ['authorization' => $header]);

        expect($response->get_status())->toBe(200)
            ->and($this->tokens->findAccessToken($issued['access_token']))->toBeNull();
    });

    it('lets a public client revoke its own token with its identifier alone', function (): void {
        Functions\when('wp_generate_uuid4')->justReturn('public-1');
        $this->clients->create('Native', ['http://127.0.0.1:8080/cb'], Client::AUTH_METHOD_NONE);
        $issued = $this->tokens->issue(7, 'public-1', ['read']);

        $response = ($this->revokeAs)($issued['access_token'], ['client_id' => 'public-1']);

        expect($response->get_status())->toBe(200)
            ->and($this->tokens->findAccessToken($issued['access_token']))->toBeNull();
    });

    it('refuses a request that does not authenticate, and revokes nothing', function (array $credentials): void {
        $issued = $this->tokens->issue(7, 'client-1', ['read']);

        $response = ($this->revokeAs)($issued['access_token'], $credentials);

        expect($response->get_status())->toBe(401)
            ->and($response->get_data()['error'])->toBe('invalid_client')
            ->and($this->tokens->findAccessToken($issued['access_token']))->not->toBeNull();
    })->with([
        'no credentials at all' => [[]],
        'a wrong secret' => [['client_id' => 'client-1', 'client_secret' => 'wrong']],
        'no secret' => [['client_id' => 'client-1']],
        'an unknown client' => [['client_id' => 'nobody', 'client_secret' => 'whatever']],
    ]);

    it('leaves another client\'s token alone, and answers the same', function (): void {
        $other = $this->tokens->issue(7, 'client-2', ['read']);

        $response = ($this->revokeAs)($other['access_token'], ($this->credentials)());

        expect($response->get_status())->toBe(200)
            ->and($response->get_data())->toBe([])
            ->and($this->tokens->findAccessToken($other['access_token']))->not->toBeNull()
            ->and($this->tokens->consumeRefreshToken($other['refresh_token']))->not->toBeNull();
    });

    it('answers 200 for an unknown token once the client is authenticated, so it is no oracle', function (): void {
        expect(($this->revokeAs)('nope', ($this->credentials)())->get_status())->toBe(200)
            ->and(($this->revokeAs)('', ($this->credentials)())->get_status())->toBe(200);
    });
});

describe('a parameter that is not a scalar', function (): void {
    it('is treated as absent, without a warning', function (string $name, string $error): void {
        $response = ($this->exchange)([$name => ['nested']]);

        expect($response->get_data()['error'])->toBe($error);
    })->with([
        'client_id' => ['client_id', 'invalid_client'],
        'client_secret' => ['client_secret', 'invalid_client'],
        'grant_type' => ['grant_type', 'unsupported_grant_type'],
        'code' => ['code', 'invalid_grant'],
        'redirect_uri' => ['redirect_uri', 'invalid_grant'],
        'code_verifier' => ['code_verifier', 'invalid_grant'],
    ]);

    it('is treated as an absent refresh token', function (): void {
        $response = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'refresh_token',
            'client_id' => 'client-1',
            'client_secret' => $this->secret,
            'refresh_token' => ['nested'],
        ]));

        expect($response->get_data()['error'])->toBe('invalid_grant');
    });

    it('revokes nothing when the token to revoke is not a scalar, and still answers 200', function (): void {
        $issued = $this->tokens->issue(7, 'client-1', ['read']);

        $response = $this->controller->revoke(oauthTokenRequest([
            'token' => [$issued['access_token']],
            'client_id' => 'client-1',
            'client_secret' => $this->secret,
        ]));

        expect($response->get_status())->toBe(200)
            ->and($this->tokens->findAccessToken($issued['access_token']))->not->toBeNull();
    });

});

/**
 * A request whose body parameters and merged parameters differ, as they do when
 * a client puts something in the query string as well.
 *
 * @param  array<string, mixed>  $body
 * @param  array<string, mixed>  $merged
 * @param  array<string, string>  $headers
 */
function tokencontrollerSplitRequest(array $body, array $merged, array $headers = []): WP_REST_Request
{
    return new class($body, $merged, $headers) extends WP_REST_Request
    {
        /**
         * @param  array<string, mixed>  $body
         * @param  array<string, mixed>  $merged
         * @param  array<string, string>  $headers
         */
        public function __construct(private array $body, array $merged, array $headers)
        {
            parent::__construct($merged, $headers);
        }

        public function get_json_params(): ?array
        {
            return null;
        }

        public function get_body_params(): array
        {
            return $this->body;
        }
    };
}

describe('reading the request', function (): void {
    it('prefers the form body, and falls back to all parameters when the body has none', function (): void {
        $good = [
            'grant_type' => 'authorization_code',
            'client_id' => 'client-1',
            'client_secret' => $this->secret,
            'code' => ($this->issueCode)(),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ];

        $fromBody = $this->controller->handle(tokencontrollerSplitRequest($good, ['grant_type' => 'nonsense']));
        $fromQuery = $this->controller->handle(tokencontrollerSplitRequest([], ['grant_type' => 'nonsense', 'client_id' => 'client-1', 'client_secret' => $this->secret]));

        expect($fromBody->get_status())->toBe(200)
            ->and($fromQuery->get_data()['error'])->toBe('unsupported_grant_type');
    });

    it('splits Basic credentials at the first colon only, so a secret may contain one', function (): void {
        Functions\when('wp_generate_uuid4')->justReturn('client-2');
        Functions\when('wp_generate_password')->alias(static fn (int $length = 12): string => substr(str_pad('sec:ret', $length, 'x'), 0, $length));
        $created = $this->clients->create('Colon', [OAUTH_REDIRECT]);
        $header = 'Basic '.base64_encode('client-2:'.$created['secret']);

        $response = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'code' => ($this->issueCode)('client-2'),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ], ['authorization' => $header]));

        expect($created['secret'])->toContain(':')
            ->and($response->get_status())->toBe(200);
    });

    it('refuses Basic credentials that are only loosely base64', function (): void {
        $encoded = base64_encode('client-1:'.$this->secret);
        $header = 'Basic '.substr($encoded, 0, 6).'!'.substr($encoded, 6);

        $response = $this->controller->handle(oauthTokenRequest(['grant_type' => 'authorization_code'], ['authorization' => $header]));

        expect($response->get_status())->toBe(401);
    });

    it('takes the scheme in any case and reads from the seventh character on', function (): void {
        $header = 'bAsIc '.base64_encode('client-1:'.$this->secret);

        $response = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'code' => ($this->issueCode)(),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ], ['authorization' => $header]));

        expect($response->get_status())->toBe(200);
    });

    it('lets a client identifier in the body win over Basic credentials', function (): void {
        $header = 'Basic '.base64_encode('someone-else:wrong');

        $response = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'client_id' => 'client-1',
            'client_secret' => $this->secret,
            'code' => ($this->issueCode)(),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ], ['authorization' => $header]));

        expect($response->get_status())->toBe(200);
    });

    it('treats a client identifier sent as a list as absent, so Basic credentials apply', function (): void {
        $header = 'Basic '.base64_encode('client-1:'.$this->secret);

        $response = $this->controller->handle(oauthTokenRequest([
            'grant_type' => 'authorization_code',
            'client_id' => ['client-1'],
            'code' => ($this->issueCode)(),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ], ['authorization' => $header]));

        expect($response->get_status())->toBe(200);
    });

    it('reads a numeric client identifier as the string it names', function (): void {
        Functions\when('wp_generate_uuid4')->justReturn('12');
        $created = $this->clients->create('Numeric', [OAUTH_REDIRECT]);

        $response = $this->controller->handle(oauthTokenRequest([], [], [
            'grant_type' => 'authorization_code',
            'client_id' => 12,
            'client_secret' => $created['secret'],
            'code' => ($this->issueCode)('12'),
            'redirect_uri' => OAUTH_REDIRECT,
            'code_verifier' => PKCE_VERIFIER,
        ]));

        expect($response->get_status())->toBe(200);
    });

    it('challenges a failed client authentication with the Basic realm', function (): void {
        $response = ($this->exchange)(['client_secret' => 'wrong']);

        expect($response->get_status())->toBe(401)
            ->and($response->get_headers())->toBe([
                'Cache-Control' => 'no-store',
                'Pragma' => 'no-cache',
                'WWW-Authenticate' => 'Basic realm="OAuth"',
            ])
            ->and($response->get_data())->toBe(['error' => 'invalid_client', 'error_description' => 'Client authentication failed.']);
    });
});
