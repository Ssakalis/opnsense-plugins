<?php

// Native MVC models, synthetic XML, no config saves or service calls.
declare(strict_types=1);

use OPNsense\Autoload\Loader;
use OPNsense\Core\Config;
use OPNsense\Firewall\Filter;

require_once __DIR__ . '/../src/opnsense/scripts/MullvadRotator/lan.php';

function expectLan(bool $ok, string $test): void
{
    if (!$ok) {
        throw new RuntimeException($test);
    }
}

$app = getenv('OPNSENSE_CORE') . '/src/opnsense/mvc/app';
require_once $app . '/library/OPNsense/Autoload/Loader.php';
$settings = require $app . '/config/config.php';
foreach (['configDir', 'cacheDir', 'tempDir'] as $name) {
    $settings->update('application.' . $name, $argv[1]);
}
$settings->update('globals.simulate_mode', true);
(new Loader([$app . '/models', $app . '/library']))->register();
$guard = ['lan' => 'lan', 'sources' => ['192.0.2.10'], 'uplinks' => ['wan'], 'managed' => [
    'alias' => 'CLIENT', 'local' => 'LOCAL', 'probe' => '10.10.0.5',
    'gateway' => 'WG_TEST', 'device' => 'wg1', 'next_hop' => '10.10.0.1',
]];
$tag = 'MV_NO_WAN_0123456789AB';
$xml = <<<'XML'
<opnsense>
 <interfaces>
  <lan><enable>1</enable><if>igb0</if></lan><wan><enable>1</enable><if>igb1</if></wan>
  <opt1><enable>1</enable><if>wg1</if></opt1>
 </interfaces>
 <nat><outbound><mode>hybrid</mode></outbound></nat>
 <OPNsense>
  <Gateways><gateway_item uuid="10101010-0000-4000-8000-000000000001"><name>WG_TEST</name>
   <interface>opt1</interface><gateway>10.10.0.1</gateway><ipprotocol>inet</ipprotocol></gateway_item></Gateways>
  <Firewall>
   <Alias><aliases>
    <alias uuid="10101010-0000-4000-8000-000000000002"><enabled>1</enabled><type>host</type>
     <name>CLIENT</name><content>192.0.2.10</content></alias>
    <alias uuid="10101010-0000-4000-8000-000000000003"><enabled>1</enabled><type>network</type>
     <name>LOCAL</name><content>192.0.2.0/24</content></alias>
   </aliases></Alias>
   <Filter version="1.0.6"><rules>
    <rule uuid="10101010-0000-4000-8000-000000000004">
     <enabled>1</enabled><action>pass</action><quick>1</quick><sequence>341</sequence><interface>lan</interface>
     <direction>in</direction><ipprotocol>inet</ipprotocol><protocol>any</protocol><source_net>192.0.2.10/32</source_net>
     <destination_net>any</destination_net><gateway>WG_TEST</gateway><log>1</log><description>VPN</description>
    </rule>
    <rule uuid="10101010-0000-4000-8000-000000000005">
     <enabled>1</enabled><action>pass</action><sequence>351</sequence><interface>lan</interface>
     <source_net>lan</source_net><description>Other clients</description>
    </rule>
   </rules></Filter>
  </Firewall>
 </OPNsense>
</opnsense>
XML;
$path = $argv[1] . '/config.xml';
file_put_contents($path, $xml);
$config = Config::getInstance();
$root = $config->object();
$filter = $root->OPNsense->Firewall->Filter;
$original = $filter->rules->rule[0];
$other = $filter->rules->rule[1];
$unchanged = $other->asXML();
$deny = static function (string $why, ?callable $pending = null) use ($root, $guard, $tag): void {
    $before = $root->asXML();
    try {
        ($pending ?? mullvadrotatorPrepareLan($guard, $tag))();
    } catch (RuntimeException $error) {
        expectLan($error->getMessage() === 'guard_scope' && $root->asXML() === $before, $why);
        return;
    }
    throw new RuntimeException('unexpected acceptance ' . $why);
};
$before = $root->asXML();
$pending = mullvadrotatorPrepareLan($guard, $tag);
expectLan($before === $root->asXML(), 'prepare wrote configuration');
$other->sequence = '342';
$deny('stale commit', $pending);
$deny('next slot occupied');
$other->sequence = '341';
$deny('pass position ambiguous');
$other->sequence = '351';
$original->unknown_condition = 'limited';
$deny('unexpected condition');
unset($original->unknown_condition);
$gateway = $root->OPNsense->Gateways->gateway_item;
$gateway->gateway = '10.10.0.2';
$deny('gateway moved');
$gateway->gateway = '10.10.0.1';
mullvadrotatorPrepareLan($guard, $tag)();
expectLan($other->asXML() === $unchanged && (string)$root->nat->outbound->mode === 'hybrid', 'unrelated changes');
expectLan((string)$original->source_net === 'CLIENT' && (string)$original->destination_net === 'LOCAL' &&
    (string)$original->destination_not === '1' && (string)$original->tag === $tag &&
    (string)$original->gateway === 'WG_TEST' && (string)$original->log === '1' &&
    (string)$original->description === 'VPN', 'wrong pass');
$block = $filter->rules->rule[2];
expectLan(count($filter->rules->rule) === 3 && (string)$block->sequence === '342' &&
    (string)$block->action === 'block' && (string)$block->quick === '1' && (string)$block->interface === 'lan' &&
    (string)$block->direction === 'in' && (string)$block->ipprotocol === 'inet' && (string)$block->protocol === 'any' &&
    (string)$block->source_net === 'CLIENT' && (string)$block->destination_not === '1' &&
    (string)$block->destination_net === 'LOCAL' && (string)$block->gateway === '' && (string)$block->tag === '',
    'wrong adjacent block');
$done = $root->asXML();
mullvadrotatorPrepareLan($guard, $tag)();
expectLan($done === $root->asXML(), 'retry changed configuration');
$native = new Filter();
$order = $native->rules->rule->sortedBy(['sort_order']);
expectLan(array_map(static fn ($r) => $r->getAttribute('uuid'), $order) ===
    [(string)$original['uuid'], (string)$block['uuid'], (string)$other['uuid']],
    'incorrect effective order');

$block->sequence = '346';
$before = $root->asXML();
mullvadrotatorPrepareLan($guard, $tag)();
expectLan($before === $root->asXML(), 'renumbered existing adjacent block');
$other->sequence = '345';
$deny('intervening rule');
$other->sequence = '351';
$block->sequence = '342';
foreach (['enabled' => '0', 'action' => 'block', 'quick' => '0', 'gateway' => 'OTHER', 'protocol' => 'TCP',
    'source_net' => '192.0.2.0/24', 'source_not' => '1', 'destination_not' => '0', 'tag' => 'OTHER',
    'tagged' => 'OTHER', 'sched' => 'office', 'source_port' => '53', 'max' => '10', 'direction' => 'out',
    'ipprotocol' => 'inet46', 'interface' => 'wan,lan'] as $field => $value) {
    $old = isset($original->$field) ? (string)$original->$field : null;
    $original->$field = $value;
    $deny($field);
    if ($old === null) {
        unset($original->$field);
    } else {
        $original->$field = $old;
    }
}
$source = $root->OPNsense->Firewall->Alias->aliases->alias[0];
$source->content = "192.0.2.10\n192.0.2.11";
$deny('alias expanded');
$source->content = '192.0.2.10';
$block->tagged = 'OTHER';
$deny('conditional adjacent block');
$block->tagged = '';
$other->sequence = '342';
$deny('conflicting sequence');
$other->sequence = '351';
$passData = $original->asXML();
unset($filter->rules->rule[2]);
mullvadrotatorPrepareLan($guard, $tag)();
expectLan($original->asXML() === $passData && (string)$filter->rules->rule[2]->action === 'block',
    'already tagged pass needs only the block');
$other->source_net = 'CLIENT';
$deny('competing pass without gateway');
$other->gateway = 'WG_TEST';
$deny('duplicate pass');
$other->sequence = '320';
$other->direction = 'in';
$other->ipprotocol = 'inet';
$other->quick = '1';
$other->destination_net = '10.64.0.1';
$other->destination_port = '53';
$other->tag = $tag;
$other->protocol = $argv[2] ?? 'UDP';
$deny('resolver pass outside single-client plan');
$other->gateway = '';
$other->tag = '';
$deny('resolver pass missing gateway and tag');
$other->enabled = '0';
mullvadrotatorPrepareLan($guard, $tag)();
$legacy = $root->addChild('filter')->addChild('rule');
$legacy->interface = 'lan';
$legacy->type = 'pass';
$legacy->source->address = 'CLIENT';
$legacy->destination->address = '10.64.0.1';
$legacy->destination->port = '53';
$deny('legacy resolver pass with no gateway');
expectLan(file_get_contents($path) === $xml, 'saved config');
echo "OK\n";
