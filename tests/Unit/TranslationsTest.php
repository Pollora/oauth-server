<?php

declare(strict_types=1);

$root = dirname(__DIR__, 2);

/**
 * @return list<string> The msgids of a catalogue, the header excluded.
 */
function oauthMsgids(string $source): array
{
    preg_match_all('/^msgid "(.*)"$/m', $source, $matches);

    return array_values(array_filter($matches[1], static fn (string $id): bool => $id !== ''));
}

describe('the shipped translations', function () use ($root): void {
    it('declares the same strings as the template, in every language', function () use ($root): void {
        $template = oauthMsgids((string) file_get_contents($root.'/languages/pollora-oauth-server.pot'));
        $catalogues = glob($root.'/languages/pollora-oauth-server-*.po') ?: [];

        expect($catalogues)->not->toBeEmpty();

        foreach ($catalogues as $catalogue) {
            expect(oauthMsgids((string) file_get_contents($catalogue)))->toBe($template, basename($catalogue));
        }
    });

    it('translates every string, and ships the compiled catalogue next to the source', function () use ($root): void {
        foreach (glob($root.'/languages/pollora-oauth-server-*.po') ?: [] as $catalogue) {
            expect((string) file_get_contents($catalogue))->not->toMatch('/^msgstr ""\n(?!")/m', basename($catalogue))
                ->and(is_file(substr($catalogue, 0, -3).'.mo'))->toBeTrue(basename($catalogue));
        }
    });

    it('uses only its own text domain', function () use ($root): void {
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root.'/src', FilesystemIterator::SKIP_DOTS)) as $file) {
            preg_match_all("/\b__\((?:[^()]|\([^()]*\))*?,\s*'([^']+)'\)/s", (string) file_get_contents($file->getPathname()), $domains);

            expect(array_unique($domains[1]))->each->toBe('pollora-oauth-server');
        }
    });
});
