<?php

// Render the shipped Volt partial through the CE IndexController and its real form helpers.
declare(strict_types=1);

use OPNsense\Autoload\Loader;
use OPNsense\MullvadRotator\IndexController;

function view_html_safe($text)
{
    return htmlspecialchars($text ?? '', ENT_QUOTES);
}

$core = getenv('OPNSENSE_CORE') . '/src/opnsense/mvc/app';
$plugin = __DIR__ . '/../src/opnsense/mvc/app';
require_once $core . '/library/OPNsense/Autoload/Loader.php';
$settings = require $core . '/config/config.php';
$dir = sys_get_temp_dir() . '/mv-ui-' . bin2hex(random_bytes(12));
if (!mkdir($dir, 0700)) {
    throw new RuntimeException('Cache');
}
register_shutdown_function(static function () use ($dir) {
    foreach (glob($dir . '/*') as $path) {
        unlink($path);
    }
    rmdir($dir);
});
$settings->update('application.cacheDir', $dir);
$settings->update('application.tempDir', $dir);
$settings->update('globals.simulate_mode', true);
(new Loader([$core . '/controllers', $plugin . '/controllers', $core . '/library', $core . '/models']))->register();
$page = new IndexController();
$scripts = (new ReflectionMethod($page, 'templateJSIncludes'))->invoke($page);
$expected = [];
foreach (['common', 'mullvad', 'setup', 'catalog', 'routing', 'index'] as $name) {
    $digest = substr(hash_file('sha256', "$plugin/../../www/js/mullvadrotator/$name.js"), 0, 16);
    $expected[] = "/ui/js/mullvadrotator/$name.js?mvr=$digest";
}
if (array_slice($scripts, -count($expected)) !== $expected) {
    throw new RuntimeException('Plugin script order or cache key mismatch');
}
$page->view->setViewsDir([$core . '/views/', $plugin . '/views/']);
$page->view->lang = new class {
    public function _(string $text): string
    {
        return $text;
    }
};
$page->indexAction();
ob_start();
$page->view->partial('OPNsense/MullvadRotator/index');
$html = ob_get_clean();
foreach (['mv_profile_form', 'mv_server', 'mv_peer', 'mv_gateway4', 'mv_uplinks', 'mv_catalog', 'mv_routing'] as $id) {
    if (substr_count($html, 'id="' . $id . '"') !== 1) {
        throw new RuntimeException('Missing or duplicated control ' . $id);
    }
}
if (!str_contains($html, 'window.mvStart') || str_contains($html, '{{ partial(')) {
    throw new RuntimeException('Volt rendering');
}
echo in_array("--html", $argv, true) ? $html : "Native GUI form rendered\n";
