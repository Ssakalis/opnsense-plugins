<?php

declare(strict_types=1);

use OPNsense\Autoload\Loader;

require __DIR__ . '/../src/opnsense/scripts/MullvadRotator/model.php';

$app = getenv('OPNSENSE_CORE') . '/src/opnsense/mvc/app';
require_once $app . '/library/OPNsense/Autoload/Loader.php';
$settings = require $app . '/config/config.php';
$dir = sys_get_temp_dir() . '/mv-model-' . bin2hex(random_bytes(12));
mkdir($dir, 0700);
register_shutdown_function(static function () use ($dir) {
    foreach (glob($dir . '/*') as $path) {
        if (is_dir($path)) {
            foreach (glob($path . '/*') as $backup) {
                unlink($backup);
            }
            rmdir($path);
        } else {
            unlink($path);
        }
    }
    rmdir($dir);
});
$settings->update('application.configDir', $dir);
$settings->update('application.cacheDir', $dir);
$settings->update('application.tempDir', $dir);
$settings->update('globals.simulate_mode', true);
(new Loader([$app . '/models', $app . '/library', __DIR__ . '/../src/opnsense/mvc/app/models']))->register();
file_put_contents($dir . '/config.xml', '<opnsense><OPNsense/></opnsense>');
$model = new \OPNsense\MullvadRotator\Rotator();
expect($model->runMigrations());
expect(!$model->runMigrations());
\OPNsense\Core\Config::getInstance()->save();
$profile = [
    'id' => '10101010-0000-4000-8000-000000000001',
    'name' => 'Mullvad Büro',
    'server' => '10101010-0000-4000-8000-000000000002',
    'peer' => '10101010-0000-4000-8000-000000000003',
    'days' => [1, 2],
    'watchdog' => false
];
$req = [
    'op' => 'put', 'id' => $profile['id'], 'rev' => '', 'next_rev' => bin2hex(random_bytes(16)),
    'draft' => $profile, 'active' => null, 'paused' => true
];
function expect(bool $ok): void
{
    if (!$ok) {
        throw new RuntimeException('check failed');
    }
}
expect(profiles($req)['ok']);
expect(profiles($req)['error'] === 'revision_changed');
$rows = profiles(['op' => 'list'])['profiles'];
expect(count($rows) === 1 && $rows[0]['draft'] === $profile && $rows[0]['paused']);
$req['rev'] = $req['next_rev'];
$req['next_rev'] = bin2hex(random_bytes(16));
$req['active'] = $profile;
$req['paused'] = false;
expect(profiles($req)['ok']);
expect(profiles(['op' => 'list'])['profiles'][0]['active'] === $profile);
$req['rev'] = $req['next_rev'];
$req['op'] = 'remove';
expect(profiles($req)['ok']);
expect(profiles(['op' => 'list'])['profiles'] === []);
echo "OK\n";
