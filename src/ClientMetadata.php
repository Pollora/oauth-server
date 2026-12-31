<?php

declare(strict_types=1);

namespace Pollora\OAuthServer;

/**
 * Reads the metadata a client states about itself (RFC 7591), whichever way it arrives: posted to
 * the registration endpoint, or fetched from the document its identifier points to.
 *
 * Whatever is read here was written by a stranger. A value that is not usable is left out, never
 * repaired.
 */
final class ClientMetadata
{
    /**
     * Longest client name accepted.
     *
     * The name is rendered on the consent screen, where an over-long or
     * multi-line value would be used to push the actual permissions being
     * granted out of view.
     */
    private const int MAX_NAME_LENGTH = 100;

    /**
     * Most redirect URIs accepted for one client.
     */
    private const int MAX_REDIRECT_URIS = 10;

    /**
     * Extract and validate the redirect URIs.
     *
     * Only absolute https URLs are accepted, with one exception: loopback http
     * addresses, which RFC 8252 section 7.3 blesses for native applications that
     * listen on a local port and cannot obtain a certificate.
     *
     * @param  array<array-key, mixed>  $metadata  The client metadata.
     * @return list<string> The accepted redirect URIs.
     */
    public static function redirectUris(array $metadata): array
    {
        // A URI is a string. Anything else, such as a nested array a client sent by
        // mistake or on purpose, is not one, and casting it would only raise a
        // PHP warning on an endpoint that needs no authentication.
        $candidates = array_slice(
            array_values(array_filter((array) ($metadata['redirect_uris'] ?? []), is_string(...))),
            0,
            self::MAX_REDIRECT_URIS,
        );

        $accepted = [];

        foreach ($candidates as $uri) {
            // Spaces, control characters and backslashes are not part of a URI, and browsers and
            // servers do not agree on what they mean.
            if (preg_match('/[\x00-\x20\x7f\\\\]/', $uri) === 1 || self::cleanName($uri) !== $uri) {
                continue;
            }

            $parts = wp_parse_url($uri);

            if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
                continue;
            }

            // A fragment on a redirect URI is forbidden by RFC 6749 section 3.1.2,
            // and is also how a code gets appended somewhere it will not be read.
            if (isset($parts['fragment'])) {
                continue;
            }

            // `https://known.example@attacker.example/` reads as one host and leads to the other.
            if (isset($parts['user']) || isset($parts['pass'])) {
                continue;
            }

            if ($parts['scheme'] === 'https' || ($parts['scheme'] === 'http' && self::isLoopbackHost($parts['host']))) {
                $accepted[] = $uri;
            }
        }

        return array_values(array_unique($accepted));
    }

    /**
     * Extract the client name, falling back to something recognisable.
     *
     * @param  array<array-key, mixed>  $metadata  The client metadata.
     * @param  string  $fallback  What to call a client that gives no usable name.
     * @return string The client name.
     */
    public static function name(array $metadata, string $fallback): string
    {
        $raw = $metadata['client_name'] ?? '';
        $name = self::cleanName(sanitize_text_field(is_scalar($raw) ? (string) $raw : ''));
        $name = trim(mb_substr($name, 0, self::MAX_NAME_LENGTH));

        return $name !== '' ? $name : $fallback;
    }

    /**
     * A name without the characters that show nothing but change how the rest reads:
     * controls, direction marks and overrides, zero-width spaces.
     *
     * The joiners some scripts and emoji need (U+200C, U+200D) are kept.
     *
     * @param  string  $name  A name a stranger chose.
     * @return string The name, or an empty string when it is not valid UTF-8.
     */
    public static function cleanName(string $name): string
    {
        return (string) preg_replace('/[\p{Cc}\x{061C}\x{200B}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]/u', '', $name);
    }

    /**
     * Whether a URL host is a loopback address.
     *
     * An IPv6 host comes out of the URL parser with its brackets (`[::1]`), so
     * it is compared as an address rather than as a string: that also accepts
     * the long form of the loopback, and refuses a bracketed name that is not
     * an address, such as `[localhost]`.
     *
     * @param  string  $host  The host part of a redirect URI.
     * @return bool True for 127.0.0.1, localhost and the IPv6 loopback.
     */
    public static function isLoopbackHost(string $host): bool
    {
        if (in_array($host, ['127.0.0.1', 'localhost'], true)) {
            return true;
        }

        if (! str_starts_with($host, '[') || ! str_ends_with($host, ']')) {
            return false;
        }

        $address = substr($host, 1, -1);

        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return false;
        }

        return inet_pton($address) === inet_pton('::1');
    }
}
