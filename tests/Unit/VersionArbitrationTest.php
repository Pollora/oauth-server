<?php

declare(strict_types=1);

/*
 * Each scenario runs in its own PHP process: arbitration is about which class gets
 * declared first, which a test process that already loaded the package cannot show.
 */

beforeEach(function () {
    $this->root = sys_get_temp_dir().'/oauth-server-'.bin2hex(random_bytes(6));
});

afterEach(function () {
    exec('rm -rf '.escapeshellarg($this->root));
});

/** A copy of the package reduced to one class that says which version it is. */
function copyOfVersion(string $root, string $version): string
{
    $dir = $root.'/'.$version;
    mkdir($dir.'/src', 0777, true);
    file_put_contents($dir.'/src/Marker.php', "<?php namespace Pollora\\OAuthServer; final class Marker { public const VERSION = '{$version}'; }");
    file_put_contents($dir.'/bootstrap.php', preg_replace(
        "/= '\\d+\\.\\d+\\.\\d+';/",
        "= '{$version}';",
        (string) file_get_contents(dirname(__DIR__, 2).'/bootstrap.php'),
    ));

    return $dir;
}

/** What a plugin's own Composer autoloader does: prepend a loader for its copy. */
function composerLoader(string $dir): string
{
    return "spl_autoload_register(function (\$c) { if (\$c === 'Pollora\\\\OAuthServer\\\\Marker') require '{$dir}/src/Marker.php'; }, true, true);";
}

function runScenario(string $root, string $script): string
{
    file_put_contents($root.'/scenario.php', '<?php '.$script);

    return trim((string) shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg($root.'/scenario.php').' 2>&1'));
}

const WORDPRESS = 'function add_action($hook, $callback, $priority = 10) { $GLOBALS["hooks"][$hook][] = $callback; }';
const PLUGINS_LOADED = 'foreach ($GLOBALS["hooks"]["plugins_loaded"] as $callback) { $callback(); }';
const ANSWER = 'echo Pollora\OAuthServer\Marker::VERSION;';

it('serves the newest copy whatever the load order', function (array $order) {
    $script = WORDPRESS;

    foreach ($order as $version) {
        $dir = copyOfVersion($this->root, $version);
        $script .= composerLoader($dir)."require '{$dir}/bootstrap.php';";
    }

    expect(runScenario($this->root, $script.PLUGINS_LOADED.ANSWER))->toBe('1.10.0');
})->with([
    'newest first' => [['1.10.0', '1.9.0']],
    'newest last' => [['1.9.0', '1.10.0']],
]);

it('beats a copy too old to take part, even when it loads last', function () {
    $new = copyOfVersion($this->root, '1.1.0');
    $old = copyOfVersion($this->root, '1.0.4');

    $script = WORDPRESS.composerLoader($new)."require '{$new}/bootstrap.php';".composerLoader($old);

    expect(runScenario($this->root, $script.PLUGINS_LOADED.ANSWER))->toBe('1.1.0');
});

it('cannot be overruled by a loader that moves in front afterwards', function () {
    $new = copyOfVersion($this->root, '1.2.0');
    $old = copyOfVersion($this->root, '1.1.0');

    $script = WORDPRESS."require '{$new}/bootstrap.php';".PLUGINS_LOADED.composerLoader($old);

    expect(runScenario($this->root, $script.ANSWER))->toBe('1.2.0');
});

it('loads every class of the winning copy, whatever depends on what', function () {
    $dir = copyOfVersion($this->root, '1.1.0');
    mkdir($dir.'/src/Deep');
    file_put_contents($dir.'/src/Deep/First.php', '<?php namespace Pollora\\OAuthServer\\Deep; final class First implements Second {}');
    file_put_contents($dir.'/src/Deep/Second.php', '<?php namespace Pollora\\OAuthServer\\Deep; interface Second {}');

    $script = WORDPRESS."require '{$dir}/bootstrap.php';".PLUGINS_LOADED
        .'echo class_exists("Pollora\\OAuthServer\\Deep\\First", false) ? "loaded" : "missing";';

    expect(runScenario($this->root, $script))->toBe('loaded');
});

it('hooks into a WordPress that has not started yet', function () {
    $dir = copyOfVersion($this->root, '1.1.0');

    $script = "require '{$dir}/bootstrap.php';"
        .'$hook = $GLOBALS["wp_filter"]["plugins_loaded"][PHP_INT_MIN]["pollora_oauth_server"]; $hook["function"]();';

    expect(runScenario($this->root, $script.ANSWER))->toBe('1.1.0');
});

it('keeps the copy classes were already loaded from, and says so under WP_DEBUG', function () {
    $old = copyOfVersion($this->root, '1.1.0');
    $new = copyOfVersion($this->root, '1.2.0');

    $script = "define('WP_DEBUG', true); ini_set('error_log', '{$this->root}/log');".WORDPRESS
        ."require '{$old}/src/Marker.php'; require '{$old}/bootstrap.php'; require '{$new}/bootstrap.php';";

    expect(runScenario($this->root, $script.PLUGINS_LOADED.ANSWER))->toBe('1.1.0')
        ->and(file_get_contents($this->root.'/log'))->toContain('pollora/oauth-server 1.2.0');
});

it('stays quiet when the loaded copy is as new as any other', function () {
    $first = copyOfVersion($this->root, '1.1.0');
    $second = copyOfVersion($this->root.'/other', '1.1.0');

    $script = "define('WP_DEBUG', true); ini_set('error_log', '{$this->root}/log');".WORDPRESS
        ."require '{$first}/src/Marker.php'; require '{$first}/bootstrap.php'; require '{$second}/bootstrap.php';";

    expect(runScenario($this->root, $script.PLUGINS_LOADED.ANSWER))->toBe('1.1.0')
        ->and(file_exists($this->root.'/log'))->toBeFalse();
});

// The winning copy is loaded in full on every request: a parent from outside would be a fatal there.
it('depends on nothing that may be missing when it is loaded', function () {
    $src = dirname(__DIR__, 2).'/src/';
    $outside = [];

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($src, FilesystemIterator::SKIP_DOTS)) as $file) {
        $name = 'Pollora\\OAuthServer\\'.str_replace('/', '\\', substr($file->getPathname(), strlen($src), -4));

        if (! class_exists($name) && ! interface_exists($name)) {
            $outside[] = $name.' cannot be loaded';

            continue;
        }

        $class = new ReflectionClass($name);
        $parents = [...class_implements($class->name), ...class_parents($class->name), ...class_uses($class->name)];

        foreach ($parents as $parent) {
            if (! str_starts_with($parent, 'Pollora\\OAuthServer\\') && ! (new ReflectionClass($parent))->isInternal()) {
                $outside[] = $class->name.' needs '.$parent;
            }
        }
    }

    expect($outside)->toBe([]);
});

it('offers the version the changelog announces', function () {
    preg_match('/^## \[(\d+\.\d+\.\d+)\]/m', (string) file_get_contents(dirname(__DIR__, 2).'/CHANGELOG.md'), $release);

    expect((string) file_get_contents(dirname(__DIR__, 2).'/bootstrap.php'))->toContain("= '".($release[1] ?? 'no release in the CHANGELOG')."';");
});
