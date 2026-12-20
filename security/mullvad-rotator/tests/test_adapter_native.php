<?php

// Real CE models and validation over synthetic XML; no service or network calls.
declare(strict_types=1);

use OPNsense\Autoload\Loader;
use OPNsense\Core\Config;
use OPNsense\Core\Backend;
use function MullvadRotator\{inventory, authorize, prepare, applyTarget, setRuntimeMtu, signaturesMatch, protectedHash, reloadGate};

require_once __DIR__ . '/../src/opnsense/scripts/MullvadRotator/native.php';

function check(bool $ok, string $test): void
{
    if (!$ok) {
        throw new RuntimeException($test);
    }
}

function denied(callable $fn, string $error): void
{
    try {
        $fn();
    } catch (MullvadRotator\Refusal $e) {
        check($e->getMessage() === $error, $e->getMessage());
        return;
    }
    throw new RuntimeException('unexpected acceptance ' . $error);
}

$core = getenv('OPNSENSE_CORE') . '/src/opnsense';
check(signaturesMatch($core), 'Source mismatch');
$app = $core . '/mvc/app';
require_once $app . '/library/OPNsense/Autoload/Loader.php';
$settings = require $app . '/config/config.php';
$dir = sys_get_temp_dir() . '/mv-adapter-' . bin2hex(random_bytes(12));
check(mkdir($dir, 0700), 'tmpdir');
register_shutdown_function(static function () use ($dir) {
    foreach (glob($dir . '/*') as $path) {
        unlink($path);
    }
    rmdir($dir);
});
$settings->update('application.configDir', $dir);
$settings->update('application.cacheDir', $dir);
$settings->update('application.tempDir', $dir);
$settings->update('globals.simulate_mode', true);
(new Loader([$app . '/models', $app . '/library']))->register();

$profile = [
    'id' => '10101010-0000-4000-8000-000000000001', 'server' => '10101010-0000-4000-8000-000000000002',
    'peer' => '10101010-0000-4000-8000-000000000003', 'gateway4' => '10101010-0000-4000-8000-000000000004',
    'interface' => 'opt7', 'instance' => 7, 'outer' => 4, 'ipv6' => 'block',
    'source_interfaces' => ['lan'], 'uplinks' => ['wan'], 'wan' => 'wan',
];
$primary = base64_encode(str_repeat('A', 32));
$other = base64_encode(str_repeat('B', 32));
$secret = base64_encode(str_repeat('K', 32));
$fixture = <<<XML
<opnsense>
 <interfaces>
  <opt7><enable>1</enable><if>wg7</if><descr>VPN</descr></opt7>
  <lan><enable>1</enable><if>igb0</if></lan><wan><enable>1</enable><if>igb1</if></wan>
 </interfaces>
 <filter><rule><tracker>12345</tracker></rule></filter>
 <nat><outbound><mode>hybrid</mode><rule><disabled>1</disabled></rule></outbound></nat>
 <system><timezone>Europe/Berlin</timezone><skip_rules_gw_down>1</skip_rules_gw_down></system>
 <OPNsense>
  <Gateways><gateway_item uuid="{$profile['gateway4']}"><name>WG_GW</name><interface>opt7</interface>
   <gateway>10.64.0.1</gateway><fargw>1</fargw><ipprotocol>inet</ipprotocol></gateway_item></Gateways>
  <Firewall><Filter><rules><rule uuid="10101010-0000-4000-8000-000000000005"><enabled>1</enabled></rule>
   </rules></Filter></Firewall>
  <wireguard>
   <general><enabled>1</enabled></general>
   <server version="1.0.1"><servers>
    <server uuid="{$profile['server']}"><enabled>1</enabled><name>Test7</name><instance>7</instance>
     <privkey>{$secret}</privkey><disableroutes>1</disableroutes>
     <tunneladdress>10.64.1.2/32</tunneladdress><peers>{$profile['peer']}</peers></server>
    <server uuid="10101010-0000-4000-8000-000000000006"><enabled>1</enabled><name>Control</name>
     <instance>12</instance><privkey>{$secret}</privkey><peers>10101010-0000-4000-8000-000000000007</peers></server>
   </servers></server>
   <client version="1.0.0" persisted_at="7"><clients>
    <client uuid="{$profile['peer']}"><enabled>1</enabled><name>Peer</name><pubkey>{$primary}</pubkey>
     <psk>{$secret}</psk><tunneladdress>0.0.0.0/0</tunneladdress><serveraddress>1.1.1.1</serveraddress>
     <serverport>51820</serverport><keepalive>25</keepalive><privkey/></client>
    <client uuid="10101010-0000-4000-8000-000000000007"><enabled>1</enabled><name>Other</name>
     <pubkey>{$other}</pubkey><psk/><tunneladdress>10.10.0.0/24</tunneladdress><serveraddress>9.9.9.9</serveraddress>
     <serverport>1234</serverport><keepalive/><privkey/></client>
   </clients></client>
  </wireguard>
 </OPNsense>
</opnsense>
XML;
file_put_contents($dir . '/config.xml', $fixture);
$config = Config::getInstance();
$config->lock()->lock(false);
$read = static function () use ($config, $profile) {
    $live = ['wg7' => ['flags' => ['up'], 'mtu' => '1420'], 'igb0' => [], 'igb1' => []];
    $data = inventory($config->object(), $live, [], 'test', true, $profile['peer']);
    // This test uses no kernel interface or status file.
    $data['servers'][0]['current'] = true;
    return $data;
};
$before = $read();
$unrelated = $config->object()->OPNsense->wireguard->client->clients->client[1];
$unrelated->serverport = '1235';
check($before['revision'] === $read()['revision'], 'independent peer revision');
$unrelated->serverport = '1234';
check(!str_contains(json_encode($before), $secret), 'non-disclosure');
check(array_column($before['clients'], 'keepalive') === ['25', ''], 'optional peer keepalive');
check($before['nat_mode'] === 'hybrid' && !$before['nat'][0]['enabled'], 'legacy nat');
check(array_column($before['rules'], 'type') === ['legacy', 'mvc'], 'rule sources');
check($before['skip_rules'] === true, 'skip');
$req = [
    'op' => 'write', 'profile' => $profile, 'revision' => $before['revision'],
    'expected' => ['serveraddress' => '1.1.1.1', 'serverport' => 51820, 'pubkey' => $primary],
    'next' => ['serveraddress' => '8.8.8.8', 'serverport' => 3022, 'pubkey' => base64_encode(str_repeat('C', 32))],
];
check(authorize($before, $req) === $profile['server'], 'binding');
check(array_column($before['servers'], 'runtime_mtu') === [1420, 0], 'runtime MTU independent of XML');

// Intercept ifconfig reads and writes, using a local status file to exercise the CE lock.
function legacy_interfaces_details(string $device): array
{
    global $mtu;
    check($device === 'wg7', 'read only selected interface');
    return [$device => ['mtu' => (string)$mtu]];
}

function mwexecfm(string $format, array $args): int
{
    global $mtu, $commands, $mode;
    $commands[] = [$format, $args];
    if ($mode === 'ok') {
        $mtu = (int)$args[1];
    }
    return (int)($mode === 'fail');
}

$mtu = 1420;
$mode = 'ok';
$commands = [];
$lower = array_replace($req, ['op' => 'mtu', 'before' => 1420, 'after' => 1280]);
$restore = array_replace($lower, ['before' => 1280, 'after' => 1420]);
$status = $dir . '/wg7.stat';
denied(fn() => setRuntimeMtu($before, $lower, $dir), 'quantum_mtu');
$lock = fopen($status, 'w');
flock($lock, LOCK_EX);
denied(fn() => setRuntimeMtu($before, $lower, $dir), 'quantum_mtu');
fclose($lock);
foreach (['1280', 1280.5, 1200, 1420, 1330, null] as $bad) {
    denied(fn() => setRuntimeMtu($before, array_replace($lower, ['after' => $bad]), $dir), 'quantum_mtu');
}
denied(fn() => setRuntimeMtu($before, array_replace($lower, ['revision' => 'changed']), $dir), 'revision_conflict');
denied(fn() => setRuntimeMtu($before, array_replace($lower, ['expected' => $req['next']]), $dir), 'peer_changed');
$mtu = 1376;
denied(fn() => setRuntimeMtu($before, $lower, $dir), 'quantum_mtu');
check(!$commands, 'refuse before invoking ifconfig');
$mtu = 1420;
check(setRuntimeMtu($before, $lower, $dir)['runtime_mtu'] === 1280, 'lower MTU');
$running = $before;
$running['servers'][0]['runtime_mtu'] = 1280;
denied(fn() => setRuntimeMtu($before, $restore, $dir), 'quantum_mtu');
foreach ([1280, 9301] as $bad) {
    denied(fn() => setRuntimeMtu($running, array_replace($restore, ['after' => $bad]), $dir), 'quantum_mtu');
}
check(setRuntimeMtu($running, $restore, $dir)['runtime_mtu'] === 1420, 'restore MTU');
check($commands === [
    ['/sbin/ifconfig %s mtu %s', ['wg7', '1280']],
    ['/sbin/ifconfig %s mtu %s', ['wg7', '1420']],
], 'targeted MTU updates');
foreach (['fail', 'ignored'] as $mode) {
    denied(fn() => setRuntimeMtu($before, $lower, $dir), 'quantum_mtu');
}
check($read()['revision'] === $before['revision'], 'MTU leaves model unchanged');

$hash = protectedHash($config->object(), $profile['peer']);
$rev = prepare($config, $req);
check($rev !== $before['revision'], 'revision');
$prior = fn($root) => MullvadRotator\priorRevision(
    $root, MullvadRotator\routingHash($root), $profile['peer'], $req['expected']
);
check($prior($config->object()) === $before['revision'], 'reconstruct the exact pre-write revision');
check($read()['revision'] === $rev, 'revision reconstruction is read only');
$altered = clone $config->object();
$altered->OPNsense->wireguard->client->clients->client[0]->keepalive = '19';
check($prior($altered) !== $before['revision'], 'other peer fields still matter');
$altered = clone $config->object();
$altered->interfaces->lan->descr = 'New';
check($prior($altered) !== $before['revision'], 'complete routing revision still matters');
check($hash === protectedHash($config->object(), $profile['peer']), 'three fields only');
check($before['routing_hash'] === $read()['routing_hash'], 'stable routing hash');
denied(fn() => authorize($read(), $req), 'revision_conflict');
$req['revision'] = $rev;
denied(fn() => authorize($read(), $req), 'peer_changed');
$req['expected'] = $req['next'];
check(authorize($read(), $req) === $profile['server'], 'post-write identity');
check($before['servers'] === $read()['servers'], 'control servers unchanged');
check($before['clients'][1] === $read()['clients'][1], 'control peer unchanged');
check(prepare($config, $req) === $rev, 'ignored no-op');
$req['next'] = ['serveraddress' => '9.9.9.9', 'serverport' => 1234, 'pubkey' => $other];
denied(fn() => prepare($config, $req), 'model_validation');
check($read()['revision'] === $rev, 'duplicate not written');
check($settings->application->configDir === $dir, 'fixture isolation');
$config->setRevisionContext(['username' => 'offline-test']);
$config->save(null, false);
$config->unlock();
$config->forceReload($dir . '/config.xml');
check($read()['revision'] === $rev, 'native serialization round trip');
check($hash === protectedHash($config->object(), $profile['peer']), 'three fields after reload');
check(str_contains(file_get_contents($dir . '/config.xml'), '<psk>' . $secret . '</psk>'), 'PSK preserved');

// Intercept only the backend transport. No configd or network.
$backend = new class extends Backend {
    public array $calls = [];
    public function configdpRun($event, $params = [], $detach = false, $timeout = 120, $connect_timeout = 10)
    {
        $this->calls[] = [$event, $params];
        return 'OK';
    }
};
$req['op'] = 'apply';
applyTarget($req, $read, $backend);
$req['op'] = 'repair';
applyTarget($req, $read, $backend);
check($backend->calls === [
    ['template reload', ['OPNsense/Wireguard']], ['wireguard configure', [$profile['server']]],
    ['template reload', ['OPNsense/Wireguard']], ['wireguard start', [$profile['server']]],
], 'targeted dispatch');
$reads = 0;
$conflict = static function () use ($read, &$reads) {
    $inv = $read();
    if (++$reads > 1) {
        $inv['revision'] = 'another administrator';
    }
    return $inv;
};
denied(fn() => applyTarget($req, $conflict, $backend), 'revision_conflict');
check(count($backend->calls) === 5 && end($backend->calls)[0] === 'template reload', 'stale after template');
// A client gate reload must belong to this guard, marker, revision,
// device and peer. It must not reconfigure WireGuard or run aliases.
$gateBackend = new class extends Backend {
    public array $calls = [];
    public function configdRun($event, $detach = false, $timeout = 120, $connect_timeout = 10)
    {
        $this->calls[] = [$event, $detach];
        return 'OK';
    }
};
$marker = ['token' => str_repeat('e', 32), 'phase' => 'hold'];
$guard = ['lan' => 'lan', 'sources' => ['192.0.2.10'], 'uplinks' => ['wan']];
$reload = ['op' => 'reload_gate', 'marker' => $marker, 'guard' => $guard,
    'routing_hash' => $before['routing_hash']] + $req;
$gateRead = static fn() => [
    'guards' => (object)[$profile['id'] => $guard],
    'client_gates' => (object)[$profile['id'] => $marker],
] + $read();
foreach (['marker' => [], 'guard' => null, 'routing_hash' => 'stale'] as $name => $bad) {
    denied(fn() => reloadGate([$name => $bad] + $reload, $gateRead, $gateBackend), 'gate_scope');
}
denied(fn() => reloadGate(['revision' => 'stale'] + $reload, $gateRead, $gateBackend), 'revision_conflict');
denied(fn() => reloadGate(['expected' => $req['next']] + $reload, $gateRead, $gateBackend), 'peer_changed');
foreach (['192.0.2.10', '::ffff:192.0.2.10', 'corrupt'] as $conflict) {
    $badAddress = fn() => ['local_addresses' => [$conflict]] + $gateRead();
    denied(fn() => reloadGate($reload, $badAddress, $gateBackend), 'gate_scope');
}
$scope = simplexml_load_string(<<<XML
<opnsense><interfaces>
  <wan2><if>ipsec42</if><enable>1</enable><ipaddr>192.0.2.1</ipaddr></wan2>
</interfaces>
<virtualip><vip><mode>ipalias</mode><subnet>2001:db8:2::10</subnet></vip></virtualip>
<OPNsense><Swanctl><VTIs><VTI><reqid>42</reqid><skip_fw>1</skip_fw></VTI></VTIs></Swanctl></OPNsense>
</opnsense>
XML);
$live = ['ipsec42' => [], 'igb9' => ['ipv4' => [['ipaddr' => '192.0.2.10', 'deprecated' => true]]]];
$vti = MullvadRotator\interfaces($scope, $live)[0];
check($vti['present'] && $vti['skip_pf'] && $vti['filter_layers'] === ['enc0'], 'pending VTI skip');
$scope->OPNsense->Swanctl->VTIs->VTI->skip_fw = '0';
check(!MullvadRotator\interfaces($scope, $live)[0]['skip_pf'], 'VTI with skip disabled');
check(!MullvadRotator\interfaces($scope, [])[0]['present'], 'unassigned device');
$addresses = MullvadRotator\localAddresses($scope, $live, $before['servers']);
check(!array_diff(['192.0.2.10', '192.0.2.1', '2001:db8:2::10', '10.64.1.2'], $addresses), 'local addresses');
$vipAddresses = static fn(string $xml) => MullvadRotator\localAddresses(
    simplexml_load_string("<opnsense><virtualip><vip/>{$xml}</virtualip></opnsense>"), [], []
);
check($vipAddresses('') === [], 'empty VIP list placeholder');
check($vipAddresses('<vip><subnet>192.0.2.1</subnet></vip>') === ['192.0.2.1'], 'VIP beside placeholder');
foreach (['<vip uuid="pending"/>', '<vip><mode>ipalias</mode></vip>', '<vip><subnet/></vip>',
          '<vip>invalid</vip>', '<vip><subnet>192.0.2.10</subnet></vip>'] as $vip) {
    $readVip = fn() => ['local_addresses' => $vipAddresses($vip)] + $gateRead();
    denied(fn() => reloadGate($reload, $readVip, $gateBackend), 'gate_scope');
}
foreach (['skip_pf' => true, 'present' => false] as $field => $value) {
    $bad = $gateRead();
    $bad['interfaces'][2][$field] = $value;
    denied(fn() => reloadGate($reload, fn() => $bad, $gateBackend), 'gate_scope');
}
check(!$gateBackend->calls, 'reject before reload');
check(reloadGate($reload, $gateRead, $gateBackend)['ok'], 'allowed gate reload');
check($gateBackend->calls === [['filter reload skip_alias', false]], 'one synchronous reload');
$req['profile']['server'] = $profile['peer'];
denied(fn() => applyTarget($req, $read, $backend), 'identity_conflict');
check(count($backend->calls) === 5, 'no actions on conflict');
echo "OK\n";
