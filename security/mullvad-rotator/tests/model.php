<?php

declare(strict_types=1);

use OPNsense\Autoload\Loader;

require __DIR__ . '/../src/opnsense/scripts/MullvadRotator/model.php';
require_once __DIR__ . '/../src/opnsense/scripts/MullvadRotator/native.php';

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
$config = \OPNsense\Core\Config::getInstance();
$config->save();
expect(profiles(['op' => 'list'])['timezone'] === 'UTC');
$config->object()->system->timezone = 'Europe/Berlin';
$config->save();
$profile = [
    'id' => '10101010-0000-4000-8000-000000000001',
    'name' => 'Mullvad Büro',
    'server' => '10101010-0000-4000-8000-000000000002',
    'peer' => '10101010-0000-4000-8000-000000000003',
    'source_alias' => 'CLIENTS',
    'local_alias' => 'LOCAL',
    'instance' => 7,
    'gateway4' => '10101010-0000-4000-8000-000000000004',
    'source_interfaces' => ['lan'],
    'uplinks' => ['wan'],
    'wan' => 'wan',
    'interface' => 'opt7',
    'alias6' => '',
    'gateway6' => '',
    'ipv6' => 'block',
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
$ipv4 = ['ipv6' => 'ipv4_only'] + $profile;
foreach (['alias6' => 'CLIENTS6', 'gateway6' => $profile['id'], 'ipv6' => 'off'] as $field => $value) {
    foreach (['active', 'draft'] as $slot) {
        expect(profiles([$slot => [$field => $value] + $ipv4] + $req)['error'] === 'invalid_family');
    }
}
expect(profiles($req)['ok']);
expect(guardRevision('a', 'b', 'c') === substr(hash('sha256', 'a:b:c'), 0, 32));
expect(profiles($req)['error'] === 'revision_changed');
$snapshot = profiles(['op' => 'list']);
expect($snapshot['timezone'] === 'Europe/Berlin');
$rows = $snapshot['profiles'];
expect(count($rows) === 1 && $rows[0]['draft'] === $profile && $rows[0]['paused']);
expect(array_key_exists('guard', $rows[0]) && $rows[0]['guard'] === null);
$guard = ['lan' => 'lan', 'uplinks' => ['wan'], 'sources' => ['192.0.2.10']];
$enable = [
    'op' => 'guard', 'id' => $profile['id'], 'rev' => $req['next_rev'], 'next_rev' => bin2hex(random_bytes(16)),
    'guard' => $guard, 'routing_hash' => MullvadRotator\routingHash(\OPNsense\Core\Config::getInstance()->object())
];
expect(profiles(['routing_hash' => 'stale'] + $enable)['error'] === 'routing_changed');
expect(profiles(['rev' => 'stale'] + $enable)['error'] === 'revision_changed');
expect(profiles(['next_rev' => $enable['rev']] + $enable)['error'] === 'invalid_request');
foreach ([
    ['sources' => ['192.0.2.0/24']], ['sources' => ['192.0.2.10', '192.0.2.11']],
    ['lan' => 'wan'], ['uplinks' => ['wan', 'wan2']]
] as $invalid) {
    expect(profiles(['guard' => $invalid + $guard] + $enable)['error'] === 'invalid_request');
}
expect(profiles($enable)['ok']);
expect(profiles($enable)['error'] === 'revision_changed');
$protected = profiles(['op' => 'list'])['profiles'][0];
expect($protected['guard'] === $guard && $protected['rev'] === $enable['next_rev']);
expect($protected['paused'] && $protected['active'] === null && $protected['draft'] === $profile);
$req['rev'] = $enable['next_rev'];
$req['next_rev'] = bin2hex(random_bytes(16));
expect(profiles(['op' => 'remove'] + $req)['error'] === 'guard_enabled');
$retarget = ['sources' => ['192.0.2.11']] + $guard;
expect(profiles(['op' => 'guard', 'guard' => $retarget, 'routing_hash' => $enable['routing_hash']] + $req)['error'] === 'guard_enabled');
foreach (['source_alias' => 'OTHER', 'source_interfaces' => ['opt3'], 'uplinks' => ['wan', 'wan2'],
    'alias6' => 'CLIENTS6', 'ipv6' => 'tunnel', 'interface' => 'opt8', 'wan' => 'wan2'] as $field => $value) {
    expect(profiles(['draft' => [$field => $value] + $profile] + $req)['error'] === 'guard_enabled');
}
// A draft save omits the guard. An engine update can carry its own copy. Neither can mutate it.
expect(profiles(['draft' => ['source_alias' => 'OTHER'] + $ipv4] + $req)['error'] === 'guard_enabled');
expect(profiles(['draft' => $ipv4] + $req)['ok']);
$saved = profiles(['op' => 'list'])['profiles'][0];
expect($saved['guard'] === $guard && $saved['draft'] === $ipv4 && $saved['paused']);
$req['rev'] = $req['next_rev'];
$req['next_rev'] = bin2hex(random_bytes(16));
$req['draft']['days'] = [4];
expect(profiles($req)['ok']);
expect(profiles(['op' => 'list'])['profiles'][0]['guard'] === $guard);
$req['rev'] = $req['next_rev'];
$req['next_rev'] = bin2hex(random_bytes(16));
$req['active'] = $profile;
$req['paused'] = false;
expect(profiles(['guard' => null] + $req)['ok']);
$saved = profiles(['op' => 'list'])['profiles'][0];
expect($saved['active'] === $profile && $saved['guard'] === $guard);
$disable = ['guard' => null, 'rev' => $req['next_rev'], 'next_rev' => bin2hex(random_bytes(16))] + $enable;
expect(profiles(['routing_hash' => 'changed'] + $disable)['error'] === 'routing_changed');
expect(profiles(['previous' => null] + $disable)['error'] === 'guard_scope');
mkdir($dir . '/mullvadrotator', 0700);
$gate = $dir . '/mullvadrotator/gate-' . $profile['id'] . '.json';
file_put_contents($gate, '{}');
expect(profiles($disable)['error'] === 'gate_unconfirmed');
expect(profiles(['op' => 'list'])['profiles'][0]['guard'] === $guard);
unlink($gate);
expect(profiles($disable)['ok']);
expect(profiles(['op' => 'list'])['profiles'][0]['guard'] === null);
$req['rev'] = $disable['next_rev'];
$dual = ['sources' => ['192.0.2.10', '2001:db8::10']] + $guard;
$enable = ['guard' => $dual, 'rev' => $req['rev'], 'next_rev' => bin2hex(random_bytes(16))] + $enable;
expect(profiles($enable)['ok']);
expect(profiles(['op' => 'list'])['profiles'][0]['guard'] === $dual);
foreach (['active', 'draft'] as $slot) {
    expect(profiles([$slot => $ipv4, 'rev' => $enable['next_rev']] + $req)['error'] === 'guard_enabled');
}
expect(!validGuard($ipv4, $dual));
$disable = ['guard' => null, 'rev' => $enable['next_rev'], 'next_rev' => bin2hex(random_bytes(16))] + $enable;
expect(profiles($disable)['ok']);
$req['rev'] = $disable['next_rev'];
// Simulate failure after disabling a managed guard. LAN and GW no longer exist.
$restore = ['guard' => $guard + ['managed' => [
    'alias' => 'CLIENTS', 'local' => 'LOCAL', 'device' => 'wg7', 'gateway' => 'VPN',
    'probe' => '10.91.0.2', 'next_hop' => '10.91.0.1',
]], 'rev' => $req['rev'], 'next_rev' => bin2hex(random_bytes(16)), 'routing_hash' => 'changed'] + $enable;
expect(profiles($restore)['error'] === 'routing_changed');
expect(profiles(['restore' => true] + $restore)['error'] === 'routing_changed');
$restore['routing_hash'] = $enable['routing_hash'];
expect(profiles(['restore' => true] + $restore)['ok']);
expect(profiles(['restore' => true] + $restore)['error'] === 'revision_changed');
expect(profiles(['op' => 'list'])['profiles'][0]['guard'] === $restore['guard']);
$disable = ['guard' => null, 'rev' => $restore['next_rev'], 'next_rev' => bin2hex(random_bytes(16))] + $enable;
expect(profiles($disable)['ok']);
$req['rev'] = $disable['next_rev'];
$req['op'] = 'remove';
expect(profiles($req)['ok']);
expect(profiles(['op' => 'list'])['profiles'] === []);
echo "OK\n";
