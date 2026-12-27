<?php

declare(strict_types=1);

namespace Pollora\OAuthServer;

use Closure;

/**
 * Finds the clients that identify themselves with a URL
 * (OAuth Client ID Metadata Documents, draft-ietf-oauth-client-id-metadata-document).
 *
 * The identifier is the address of a JSON document in which the client gives its name and its
 * redirect URIs. Nothing is registered beforehand: control of the address is what proves who the
 * client is.
 *
 * Fetching an address a stranger chose is how a server is made to talk to its own network. So the
 * address must be an https URL on a public domain name, the name is resolved here and the
 * connection is made to the very addresses that were checked, redirects are not followed, and the
 * answer is small and quick or it is dropped. Callers add the last guard: only a signed-in user who
 * may approve a client can cause a fetch.
 */
final class ClientDocumentRepository
{
    /**
     * Largest document accepted, in bytes: the maximum the draft recommends (section 6.6).
     */
    private const int MAX_BYTES = 5 * 1024;

    /**
     * Seconds the client's site has to answer. A person is waiting for the page.
     */
    private const int TIMEOUT = 5;

    /**
     * Longest identifier accepted. It is stored with every token.
     */
    private const int MAX_URL_LENGTH = 2048;

    /**
     * Shortest time a document is kept, whatever its headers say, in seconds.
     *
     * Long enough for the document a user reads on the consent screen to be the
     * one in force when they approve.
     */
    private const int MIN_TTL = 5 * MINUTE_IN_SECONDS;

    /**
     * How long a document is kept when its headers say nothing, in seconds.
     */
    private const int DEFAULT_TTL = HOUR_IN_SECONDS;

    /**
     * Longest time a document is kept, in seconds: a withdrawn redirect URI must not live on for weeks.
     */
    private const int MAX_TTL = DAY_IN_SECONDS;

    /**
     * An https URL on a lowercase domain name, with a path and neither credentials, query nor fragment.
     *
     * The last label must start with a letter, which rules out every way of writing an IP address.
     * A query is only discouraged by the draft, but one document must have one identifier.
     */
    private const string URL_PATTERN = '~^https://((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?)(?::(\d{1,5}))?(/[^\s?#\\\\]*)\z~';

    /** @var Closure(string): list<string> */
    private readonly Closure $resolveHost;

    /**
     * @param  Names  $names  Where documents are cached, and which filter decides on hosts.
     * @param  (Closure(string): list<string>)|null  $resolveHost  Gives the IPv4 addresses of a host name; the system resolver by default.
     */
    public function __construct(private readonly Names $names = new Names, ?Closure $resolveHost = null)
    {
        $this->resolveHost = $resolveHost ?? static fn (string $host): array => gethostbynamel($host) ?: [];
    }

    /**
     * Whether a client identifier claims to be the address of a document.
     *
     * Registered clients have a UUID, so the two kinds cannot be confused.
     *
     * @param  string  $clientId  The client identifier.
     * @return bool True when the client is described by a document, valid or not.
     */
    public static function handles(string $clientId): bool
    {
        return str_starts_with($clientId, 'https://');
    }

    /**
     * The client a document describes, from the cache or from the client's own site.
     *
     * @param  string  $clientId  The address of the document.
     * @return Client A public client, which is not stored.
     *
     * @throws InvalidClientDocumentException When the address, the answer or the document is not acceptable.
     */
    public function get(string $clientId): Client
    {
        [$host, $port] = self::parse($clientId);

        // Asked before the cache is read, so that refusing a host takes effect at once.
        if (apply_filters($this->names->clientHostFilter, true, $host, $clientId) !== true) {
            throw new InvalidClientDocumentException(sprintf('The host %s is not allowed.', $host));
        }

        $key = $this->names->documentPrefix.hash('sha256', $clientId);
        $cached = get_transient($key);

        if (is_array($cached)) {
            return Client::fromArray($cached);
        }

        [$body, $ttl] = $this->fetch($clientId, $host, $port);
        $client = self::read($clientId, $host, $body);

        // Reached only by a valid document: errors are never cached (section 4.4).
        set_transient($key, $client->toArray(), $ttl);

        return $client;
    }

    /**
     * Split an identifier into what is needed to reach it, refusing anything unusual.
     *
     * @param  string  $clientId  The address of the document.
     * @return array{0: string, 1: int} The host and the port.
     *
     * @throws InvalidClientDocumentException When it is not an acceptable address.
     */
    private static function parse(string $clientId): array
    {
        if (strlen($clientId) > self::MAX_URL_LENGTH || preg_match(self::URL_PATTERN, $clientId, $matches) !== 1) {
            throw new InvalidClientDocumentException('The client identifier is not an acceptable URL.');
        }

        // Section 3 forbids dot segments, which would give one document several identifiers.
        foreach (explode('/', rawurldecode($matches[3])) as $segment) {
            if ($segment === '.' || $segment === '..') {
                throw new InvalidClientDocumentException('The client identifier contains a dot segment.');
            }
        }

        return [$matches[1], $matches[2] === '' ? 443 : (int) $matches[2]];
    }

    /**
     * Fetch a document.
     *
     * @param  string  $url  The address, already parsed.
     * @param  string  $host  Its host.
     * @param  int  $port  Its port.
     * @return array{0: string, 1: int} The body and how long it may be kept, in seconds.
     *
     * @throws InvalidClientDocumentException When nothing acceptable came back.
     */
    private function fetch(string $url, string $host, int $port): array
    {
        $this->assertConnectionCanBePinned($url);

        $addresses = $this->publicAddresses($host);

        // Connect to the addresses just checked. Left to itself, the HTTP client would resolve the
        // name again, and a hostile DNS server could answer 127.0.0.1 the second time.
        $pin = static function (mixed $handle) use ($host, $port, $addresses): void {
            if ($handle instanceof \CurlHandle) {
                curl_setopt($handle, CURLOPT_RESOLVE, [sprintf('%s:%d:%s', $host, $port, implode(',', $addresses))]);
                // cURL also reads HTTPS_PROXY and ALL_PROXY, which WordPress knows nothing of. An empty
                // string turns that off: a proxy would resolve the name itself.
                curl_setopt($handle, CURLOPT_PROXY, '');
            }
        };

        add_action('http_api_curl', $pin);

        try {
            $response = wp_safe_remote_get($url, [
                'timeout' => self::TIMEOUT,
                'redirection' => 0,
                'sslverify' => true,
                // One more byte than accepted, to tell a document that fits from one that was cut.
                'limit_response_size' => self::MAX_BYTES + 1,
                'headers' => ['Accept' => 'application/json', 'Accept-Encoding' => 'identity'],
            ]);
        } finally {
            remove_action('http_api_curl', $pin);
        }

        if (is_wp_error($response)) {
            throw new InvalidClientDocumentException('The document could not be fetched: '.$response->get_error_message());
        }

        if (wp_remote_retrieve_response_code($response) !== 200) {
            throw new InvalidClientDocumentException('The document was not served with status 200.');
        }

        $type = self::header($response, 'content-type');

        if (preg_match('~^application/(?:[a-z0-9.-]+\+)?json\s*(?:;|\z)~i', $type) !== 1) {
            throw new InvalidClientDocumentException('The document was not served as JSON.');
        }

        $body = wp_remote_retrieve_body($response);

        if (strlen($body) > self::MAX_BYTES) {
            throw new InvalidClientDocumentException('The document is too large.');
        }

        return [$body, self::lifetime(self::header($response, 'cache-control'))];
    }

    /**
     * Refuse to fetch where the connection could not be held to the addresses that were checked.
     *
     * Both cases would be silent: the request goes out, and whoever answers the name the second
     * time decides where it arrives.
     *
     * @param  string  $url  The address about to be fetched.
     *
     * @throws InvalidClientDocumentException When WordPress would not connect the way it is told to.
     */
    private function assertConnectionCanBePinned(string $url): void
    {
        // A plugin that bundles this package runs where Composer checked nothing. Without cURL, or
        // with one that cannot do TLS, WordPress falls back on PHP streams, which ignore the pin.
        $curl = function_exists('curl_exec') ? curl_version() : false;

        if ($curl === false || ($curl['features'] & CURL_VERSION_SSL) === 0) {
            throw new InvalidClientDocumentException('cURL with TLS is needed to fetch a document safely.');
        }

        // A proxy resolves the name itself.
        if (class_exists(\WP_HTTP_Proxy::class)) {
            $proxy = new \WP_HTTP_Proxy;

            if ($proxy->is_enabled() && $proxy->send_through_proxy($url)) {
                throw new InvalidClientDocumentException('A document cannot be fetched safely through an HTTP proxy.');
            }
        }
    }

    /**
     * The addresses of a host, provided that every one of them is public.
     *
     * One private address among public ones is refused as a whole: it is not a
     * mistake a real site makes.
     *
     * @param  string  $host  The host name.
     * @return non-empty-list<string> IPv4 addresses.
     *
     * @throws InvalidClientDocumentException When the host has no address, or one inside a network.
     */
    private function publicAddresses(string $host): array
    {
        $addresses = ($this->resolveHost)($host);

        if ($addresses === []) {
            throw new InvalidClientDocumentException(sprintf('The host %s has no address.', $host));
        }

        foreach ($addresses as $address) {
            if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE) === false) {
                throw new InvalidClientDocumentException(sprintf('The host %s has an address that is not public.', $host));
            }
        }

        return $addresses;
    }

    /**
     * Read a client from its document.
     *
     * @param  string  $clientId  The address the document came from.
     * @param  string  $host  Its host, the name of a client that gives none.
     * @param  string  $body  The document.
     * @return Client The client.
     *
     * @throws InvalidClientDocumentException When the document does not describe a client this server can serve.
     */
    private static function read(string $clientId, string $host, string $body): Client
    {
        $document = json_decode($body, true);

        // Without this, anyone could host a copy of a well-known client's document.
        if (! is_array($document) || ($document['client_id'] ?? null) !== $clientId) {
            throw new InvalidClientDocumentException('The document does not carry its own address as client_id.');
        }

        // Section 4.1: a secret written in a public document is not one.
        if (isset($document['client_secret']) || isset($document['client_secret_expires_at'])) {
            throw new InvalidClientDocumentException('The document must not hold a client secret.');
        }

        // Shared secrets being ruled out, a client that says nothing can only be a public one. One that
        // announces keys is refused rather than served without the check it asks for.
        if (($document['token_endpoint_auth_method'] ?? Client::AUTH_METHOD_NONE) !== Client::AUTH_METHOD_NONE) {
            throw new InvalidClientDocumentException('Only public clients (token_endpoint_auth_method "none") are supported.');
        }

        $redirectUris = ClientMetadata::redirectUris($document);

        if ($redirectUris === []) {
            throw new InvalidClientDocumentException('The document lists no usable redirect URI.');
        }

        return new Client(
            id: $clientId,
            secretHash: '',
            name: ClientMetadata::name($document, $host),
            redirectUris: $redirectUris,
            authMethod: Client::AUTH_METHOD_NONE,
            createdAt: time(),
            selfRegistered: true,
        );
    }

    /**
     * How long a document may be kept, from its Cache-Control header, within our own bounds.
     *
     * @param  string  $cacheControl  The header, or an empty string.
     * @return int Seconds.
     */
    private static function lifetime(string $cacheControl): int
    {
        if (preg_match('/\bno-(?:store|cache)\b/i', $cacheControl) === 1) {
            return self::MIN_TTL;
        }

        if (preg_match('/(?<![\w-])max-age="?(\d{1,9})/i', $cacheControl, $matches) !== 1) {
            return self::DEFAULT_TTL;
        }

        return min(self::MAX_TTL, max(self::MIN_TTL, (int) $matches[1]));
    }

    /**
     * One response header as a string. A header sent several times is joined, as HTTP defines.
     *
     * @param  array<string, mixed>  $response  The response.
     * @param  string  $name  The header.
     * @return string Its value, or an empty string.
     */
    private static function header(array $response, string $name): string
    {
        $value = wp_remote_retrieve_header($response, $name);

        return is_array($value) ? implode(', ', $value) : $value;
    }
}
