<?php

declare(strict_types=1);

/*
 * Version arbitration: with several copies of this package on one site (plugins that
 * each bundle their own, plus the one a Composer project installs), the newest serves
 * every class, whatever the order the plugins load in.
 *
 * Each copy runs this file and offers its version; the first one also sets up the
 * resolver. Composer runs a `files` entry once per package whatever the number of
 * copies, so a plugin that bundles the package requires this file itself:
 *
 *     require_once __DIR__ . '/vendor/pollora/oauth-server/bootstrap.php';
 *
 * No named function or class here: a second copy would redeclare it. The two globals
 * are a protocol between copies of different versions, so their shape must not change.
 */

// Keyed by path: a copy that arrives twice counts once. A test ties the number to the CHANGELOG.
$GLOBALS['pollora_oauth_server_copies'][__DIR__.'/src/'] = '0.1.0';

if (! isset($GLOBALS['pollora_oauth_server_resolver'])) {
    $GLOBALS['pollora_oauth_server_resolver'] = static function (): void {
        $copies = $GLOBALS['pollora_oauth_server_copies'];
        uasort($copies, 'version_compare');
        $newest = array_key_last($copies);

        // A class already loaded settles the matter: switching now would mix two versions.
        foreach ([...get_declared_classes(), ...get_declared_interfaces()] as $declared) {
            if (! str_starts_with($declared, 'Pollora\\OAuthServer\\')) {
                continue;
            }

            $file = (string) (new ReflectionClass($declared))->getFileName();
            // A copy too old to have registered counts as 0.
            $loaded = '0';

            foreach ($copies as $path => $version) {
                if (str_starts_with($file, realpath($path).'/')) {
                    $loaded = $version;
                }
            }

            if (version_compare($copies[$newest], $loaded, '>') && defined('WP_DEBUG') && WP_DEBUG) {
                error_log(sprintf(
                    'pollora/oauth-server %s is bundled on this site, but classes were already loaded from %s before plugins_loaded.',
                    $copies[$newest],
                    dirname($file),
                ));
            }

            return;
        }

        // Load the whole winning copy now. Leaving it to autoloading would depend on the order of the
        // loaders, which others change after this point (WP-CLI moves a project's loader back first).
        $load = static function (string $class) use ($newest): void {
            if (! str_starts_with($class, 'Pollora\\OAuthServer\\')) {
                return;
            }

            $file = $newest.str_replace('\\', '/', substr($class, strlen('Pollora\\OAuthServer\\'))).'.php';

            if (is_file($file)) {
                require_once $file;
            }
        };

        spl_autoload_register($load, true, true);

        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($newest, FilesystemIterator::SKIP_DOTS)) as $file) {
            $class = 'Pollora\\OAuthServer\\'.str_replace('/', '\\', substr($file->getPathname(), strlen($newest), -4));

            // Autoloading here pulls in whatever a class depends on, from the same copy, first.
            class_exists($class) || interface_exists($class) || trait_exists($class);
        }

        spl_autoload_unregister($load);
    };

    if (function_exists('add_action')) {
        add_action('plugins_loaded', $GLOBALS['pollora_oauth_server_resolver'], PHP_INT_MIN);
    } else {
        // Composer autoloaders of Bedrock and Pollora run before WordPress: it picks this up when it starts.
        $GLOBALS['wp_filter']['plugins_loaded'][PHP_INT_MIN]['pollora_oauth_server'] = [
            'function' => $GLOBALS['pollora_oauth_server_resolver'],
            'accepted_args' => 0,
        ];
    }
}
