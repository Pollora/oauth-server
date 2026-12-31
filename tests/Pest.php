<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\Endpoints;
use Pollora\OAuthServer\Names;
use Pollora\OAuthServer\Tests\TestCase;

uses(TestCase::class)->in('Unit');

/**
 * Every PHP file under a directory, recursively.
 *
 * Several of the structural tests walk the source tree rather than loading it —
 * the point is to assert on files that were never meant to be executed outside
 * WordPress.
 *
 * @return list<string> Absolute paths.
 */
function oauthSourceFiles(string $directory): array
{
    if (! is_dir($directory)) {
        return [];
    }

    $files = [];
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory));

    foreach ($iterator as $file) {
        if ($file->getExtension() === 'php') {
            $files[] = $file->getPathname();
        }
    }

    sort($files);

    return $files;
}

/**
 * Compare rendered output with the reference stored under tests/Fixtures/golden.
 *
 * Markup is a pile of string concatenations: only the whole output pins every
 * fragment, its order and its escaping. Regenerate a reference on purpose with
 * `UPDATE_GOLDEN=1` and read the diff before committing it.
 */
function oauthAssertGolden(string $name, string $actual): void
{
    $path = __DIR__.'/Fixtures/golden/'.$name.'.html';

    if (getenv('UPDATE_GOLDEN') === '1') {
        if (! is_dir(dirname($path))) {
            mkdir(dirname($path), 0777, true);
        }

        file_put_contents($path, $actual);
    }

    expect(is_file($path))->toBeTrue('Missing reference '.$name);
    expect($actual)->toBe((string) file_get_contents($path));
}

/**
 * The configuration of a host that serves its resource under `mcp`, with the defaults of a new site.
 *
 * @param  array{capability?: string, open?: bool, names?: Names, resource?: Closure}  $with  What a test changes.
 */
function oauthConfiguration(array $with = []): Configuration
{
    return new Configuration(
        restNamespace: 'oauth/v1',
        resourceUrl: $with['resource'] ?? static fn (): string => 'https://example.test/wp-json/mcp/connector',
        resourceRoute: 'mcp',
        tokenRoutes: ['mcp', 'wp-abilities'],
        capability: static fn (): string => $with['capability'] ?? 'edit_posts',
        registrationOpen: static fn (): bool => $with['open'] ?? true,
        names: $with['names'] ?? new Names,
        scopes: $with['scopes'] ?? null,
    );
}

function oauthEndpoints(?Configuration $config = null): Endpoints
{
    return new Endpoints($config ?? oauthConfiguration());
}

/**
 * Replace the HTTP client with a function that receives the URL and the arguments.
 *
 * @param  Closure(string, array<string, mixed>): mixed  $answer
 */
function oauthStubHttp(Closure $answer): void
{
    Functions\when('wp_safe_remote_get')->alias($answer);
    Functions\when('is_wp_error')->alias(static fn (mixed $thing): bool => $thing instanceof WP_Error);
    Functions\when('wp_remote_retrieve_response_code')->alias(static fn (array $response): int => $response['response']['code']);
    Functions\when('wp_remote_retrieve_body')->alias(static fn (array $response): string => $response['body']);
    Functions\when('wp_remote_retrieve_header')->alias(static fn (array $response, string $name): string|array => $response['headers'][$name] ?? '');
}

/**
 * What the HTTP client returns for a document.
 *
 * @param  string|list<string>  $cacheControl
 * @return array{headers: array<string, string|list<string>>, body: string, response: array{code: int}}
 */
function oauthDocumentResponse(string $body, int $status = 200, string $type = 'application/json', string|array $cacheControl = ''): array
{
    return [
        'headers' => ['content-type' => $type, 'cache-control' => $cacheControl],
        'body' => $body,
        'response' => ['code' => $status],
    ];
}
