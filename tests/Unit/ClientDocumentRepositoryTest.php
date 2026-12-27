<?php

declare(strict_types=1);

use Brain\Monkey\Actions;
use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use Pollora\OAuthServer\Client;
use Pollora\OAuthServer\ClientDocumentRepository;
use Pollora\OAuthServer\InvalidClientDocumentException;
use Pollora\OAuthServer\Names;

const OAUTH_DOCUMENT_URL = 'https://app.example/oauth/client.json';

beforeEach(function (): void {
    $this->addresses = ['93.184.215.14'];
    $this->fetched = [];
    $this->ttl = null;
    $this->document = [
        'client_id' => OAUTH_DOCUMENT_URL,
        'client_name' => 'Example client',
        'redirect_uris' => ['http://localhost/callback', 'https://app.example/cb'],
        'token_endpoint_auth_method' => 'none',
    ];
    $this->response = fn (): array => oauthDocumentResponse((string) json_encode($this->document));

    oauthStubHttp(function (string $url, array $args): mixed {
        $this->fetched[] = [$url, $args];

        return ($this->response)();
    });

    Functions\when('set_transient')->alias(function (string $name, mixed $value, int $ttl): bool {
        $this->transientValues[$name] = $value;
        $this->ttl = $ttl;

        return true;
    });

    $this->documents = new ClientDocumentRepository(new Names, fn (string $host): array => $this->addresses);
});

describe('a valid document', function (): void {
    it('describes a public client', function (): void {
        $client = $this->documents->get(OAUTH_DOCUMENT_URL);

        expect($client->id)->toBe(OAUTH_DOCUMENT_URL)
            ->and($client->name)->toBe('Example client')
            ->and($client->redirectUris)->toBe(['http://localhost/callback', 'https://app.example/cb'])
            ->and($client->authMethod)->toBe(Client::AUTH_METHOD_NONE)
            ->and($client->secretHash)->toBe('')
            ->and($client->selfRegistered)->toBeTrue();
    });

    it('may leave out its authentication method, since only one is possible', function (): void {
        unset($this->document['token_endpoint_auth_method']);

        expect($this->documents->get(OAUTH_DOCUMENT_URL)->authMethod)->toBe('none');
    });

    it('is named after its host when it gives no name', function (): void {
        unset($this->document['client_name']);

        expect($this->documents->get(OAUTH_DOCUMENT_URL)->name)->toBe('app.example');
    });

    it('may be served under a more specific JSON type', function (string $type): void {
        $this->response = fn (): array => oauthDocumentResponse((string) json_encode($this->document), type: $type);

        expect($this->documents->get(OAUTH_DOCUMENT_URL)->id)->toBe(OAUTH_DOCUMENT_URL);
    })->with(['application/json; charset=utf-8', 'application/client-metadata+json', 'Application/JSON']);

    it('is asked for without following redirects, in little time and in few bytes', function (): void {
        $this->documents->get(OAUTH_DOCUMENT_URL);

        [$url, $args] = $this->fetched[0];

        expect($url)->toBe(OAUTH_DOCUMENT_URL)
            ->and($args['redirection'])->toBe(0)
            ->and($args['sslverify'])->toBeTrue()
            ->and($args['timeout'])->toBe(5)
            ->and($args['limit_response_size'])->toBe(5121)
            ->and($args['headers'])->toBe(['Accept' => 'application/json', 'Accept-Encoding' => 'identity']);
    });

    it('accepts a document of exactly the largest size', function (): void {
        $body = (string) json_encode($this->document);
        $this->response = static fn (): array => oauthDocumentResponse(str_pad($body, 5120));

        expect($this->documents->get(OAUTH_DOCUMENT_URL)->id)->toBe(OAUTH_DOCUMENT_URL);
    });
});

describe('an address that is never fetched', function (): void {
    it('refuses an identifier that is not a plain https URL on a domain name', function (string $url): void {
        expect(fn () => $this->documents->get($url))->toThrow(InvalidClientDocumentException::class)
            ->and($this->fetched)->toBe([]);
    })->with([
        'http' => ['http://app.example/client.json'],
        'another scheme' => ['file:///etc/passwd'],
        'no path' => ['https://app.example'],
        'a query' => ['https://app.example/client.json?v=1'],
        'a fragment' => ['https://app.example/client.json#x'],
        'credentials' => ['https://user:pass@app.example/client.json'],
        'a host hidden behind credentials' => ['https://app.example@127.0.0.1/client.json'],
        'a dot segment' => ['https://app.example/a/../client.json'],
        'a single dot segment' => ['https://app.example/./client.json'],
        'an encoded dot segment' => ['https://app.example/a/%2e%2e/client.json'],
        'a backslash' => ['https://app.example\\@evil.example/client.json'],
        'a line break' => ["https://app.example/client.json\n"],
        'an IPv4 address' => ['https://93.184.215.14/client.json'],
        'an IPv6 address' => ['https://[::1]/client.json'],
        'a decimal address' => ['https://2130706433/client.json'],
        'a hexadecimal address' => ['https://0x7f.0x0.0x0.0x1/client.json'],
        'a name without a domain' => ['https://localhost/client.json'],
        'a trailing dot' => ['https://app.example./client.json'],
        'an upper-case host' => ['https://APP.example/client.json'],
        'a host outside ASCII' => ['https://аpp.example/client.json'],
        'too long' => ['https://app.example/'.str_repeat('a', 2048)],
    ]);

    it('refuses a host with an address that is not public', function (array $addresses): void {
        $this->addresses = $addresses;

        expect(fn () => $this->documents->get(OAUTH_DOCUMENT_URL))->toThrow(InvalidClientDocumentException::class, 'not public')
            ->and($this->fetched)->toBe([]);
    })->with([
        'loopback' => [['127.0.0.1']],
        'private, class A' => [['10.0.0.5']],
        'private, class B' => [['172.16.0.1']],
        'private, class C' => [['192.168.1.1']],
        'cloud metadata' => [['169.254.169.254']],
        'carrier-grade NAT' => [['100.64.0.1']],
        'unspecified' => [['0.0.0.0']],
        'one private among public ones' => [['93.184.215.14', '10.0.0.5']],
    ]);

    it('refuses a host without an address', function (): void {
        $this->addresses = [];

        expect(fn () => $this->documents->get(OAUTH_DOCUMENT_URL))->toThrow(InvalidClientDocumentException::class, 'no address')
            ->and($this->fetched)->toBe([]);
    });

    it('refuses a host the site does not allow, even when the document is cached', function (): void {
        $this->documents->get(OAUTH_DOCUMENT_URL);

        Filters\expectApplied('pollora_oauth_client_host_allowed')->with(true, 'app.example', OAUTH_DOCUMENT_URL)->andReturn(false);

        expect(fn () => $this->documents->get(OAUTH_DOCUMENT_URL))->toThrow(InvalidClientDocumentException::class, 'not allowed');
    });
});

describe('the connection', function (): void {
    it('goes to the addresses that were checked, whatever the name resolves to next', function (): void {
        $pin = null;
        Actions\expectAdded('http_api_curl')->once()->whenHappen(static function (Closure $callback) use (&$pin): void {
            $pin = $callback;
        });
        oauthStubHttp(function () use (&$pin): array {
            // Port 1 answers nobody: the error tells which address was tried.
            $handle = curl_init('https://app.example:8443/oauth/client.json');
            $pin($handle);
            curl_setopt_array($handle, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT_MS => 200, CURLOPT_PROXY => '']);
            curl_exec($handle);
            $this->error = curl_errno($handle);

            return oauthDocumentResponse((string) json_encode(['client_id' => 'https://app.example:8443/oauth/client.json'] + $this->document));
        });

        $this->documents->get('https://app.example:8443/oauth/client.json');

        // Not "could not resolve host" (6): the name, which does not exist, was never looked up.
        expect($this->error)->not->toBe(CURLE_COULDNT_RESOLVE_HOST)
            ->and(has_action('http_api_curl'))->toBeFalse();
    });
});

describe('an answer that is not trusted', function (): void {
    it('refuses a response that is not a small JSON document', function (Closure $response, string $reason): void {
        $this->response = $response;

        expect(fn () => $this->documents->get(OAUTH_DOCUMENT_URL))->toThrow(InvalidClientDocumentException::class, $reason)
            ->and($this->transientValues)->toBe([]);
    })->with([
        'a timeout' => [fn (): WP_Error => new WP_Error('http_request_failed', 'Operation timed out'), 'Operation timed out'],
        'a redirect' => [fn (): array => oauthDocumentResponse('', 302), 'status 200'],
        'not found' => [fn (): array => oauthDocumentResponse('{}', 404), 'status 200'],
        'an HTML page' => [fn (): array => oauthDocumentResponse('{}', type: 'text/html'), 'as JSON'],
        'no type' => [fn (): array => oauthDocumentResponse('{}', type: ''), 'as JSON'],
        'a lookalike type' => [fn (): array => oauthDocumentResponse('{}', type: 'application/jsonp'), 'as JSON'],
        'too large' => [fn (): array => oauthDocumentResponse(str_repeat(' ', 5121)), 'too large'],
        'malformed' => [fn (): array => oauthDocumentResponse('{"client_id":'), 'its own address'],
        'not an object' => [fn (): array => oauthDocumentResponse('"'.OAUTH_DOCUMENT_URL.'"'), 'its own address'],
    ]);

    it('refuses a document that does not describe a client we can serve', function (array $change, string $reason): void {
        $this->document = $change + $this->document;

        expect(fn () => $this->documents->get(OAUTH_DOCUMENT_URL))->toThrow(InvalidClientDocumentException::class, $reason)
            ->and($this->transientValues)->toBe([]);
    })->with([
        'the identifier of another client' => [['client_id' => 'https://claude.example/client.json'], 'its own address'],
        'an identifier that differs by its case' => [['client_id' => 'https://app.example/oauth/Client.json'], 'its own address'],
        'a secret' => [['client_secret' => 's3cret'], 'secret'],
        'the expiry of a secret' => [['client_secret_expires_at' => 0], 'secret'],
        'a shared secret method' => [['token_endpoint_auth_method' => 'client_secret_post'], 'public clients'],
        'a method we do not support' => [['token_endpoint_auth_method' => 'private_key_jwt'], 'public clients'],
        'no redirect URI' => [['redirect_uris' => []], 'redirect URI'],
        'unusable redirect URIs' => [['redirect_uris' => ['http://app.example/cb', 'app://cb', 'https://app.example/cb#x', 3]], 'redirect URI'],
    ]);
});

describe('the cache', function (): void {
    it('answers the next request without fetching again', function (): void {
        $first = $this->documents->get(OAUTH_DOCUMENT_URL);
        $second = $this->documents->get(OAUTH_DOCUMENT_URL);

        expect($second)->toEqual($first)
            ->and($this->fetched)->toHaveCount(1);
    });

    it('keeps two documents apart', function (): void {
        $this->documents->get(OAUTH_DOCUMENT_URL);
        $this->document['client_id'] = 'https://app.example/oauth/other.json';

        expect($this->documents->get('https://app.example/oauth/other.json')->id)->toBe('https://app.example/oauth/other.json');
    });

    it('follows the headers of the document, within bounds', function (string|array $header, int $ttl): void {
        $this->response = fn (): array => oauthDocumentResponse((string) json_encode($this->document), cacheControl: $header);

        $this->documents->get(OAUTH_DOCUMENT_URL);

        expect($this->ttl)->toBe($ttl);
    })->with([
        'nothing said' => ['', 3600],
        'within bounds' => ['public, max-age=7200', 7200],
        'quoted' => ['max-age="7200"', 7200],
        'too short' => ['max-age=0', 300],
        'too long' => ['max-age=31536000', 86400],
        'not to be stored' => ['no-store, max-age=7200', 300],
        'to be checked each time' => ['no-cache', 300],
        'only for shared caches' => ['s-maxage=7200', 3600],
        'sent twice' => [['public', 'max-age=7200'], 7200],
    ]);
});

describe('telling identifiers apart', function (): void {
    it('claims https URLs only', function (string $id, bool $handled): void {
        expect(ClientDocumentRepository::handles($id))->toBe($handled);
    })->with([
        [OAUTH_DOCUMENT_URL, true],
        ['http://app.example/client.json', false],
        ['9f1c7c1e-8a55-4b0a-9f43-0d6f2f1c2b3a', false],
        ['', false],
    ]);
});

describe('a site behind a proxy', function (): void {
    beforeEach(function (): void {
        WP_HTTP_Proxy::$enabled = true;
    });

    afterEach(function (): void {
        WP_HTTP_Proxy::$enabled = false;
        WP_HTTP_Proxy::$direct = [];
    });

    it('fetches nothing, since the proxy would resolve the name itself', function (): void {
        expect(fn () => $this->documents->get(OAUTH_DOCUMENT_URL))->toThrow(InvalidClientDocumentException::class, 'proxy')
            ->and($this->fetched)->toBe([]);
    });

    it('fetches an address the proxy is bypassed for', function (): void {
        WP_HTTP_Proxy::$direct = [OAUTH_DOCUMENT_URL];

        expect($this->documents->get(OAUTH_DOCUMENT_URL)->id)->toBe(OAUTH_DOCUMENT_URL);
    });
});
