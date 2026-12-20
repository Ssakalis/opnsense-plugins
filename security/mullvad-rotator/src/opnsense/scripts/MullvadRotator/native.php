<?php

// SPDX-License-Identifier: BSD-2-Clause
declare(strict_types=1);

namespace MullvadRotator;

use OPNsense\Core\AppConfig;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Filter;
use OPNsense\Routing\Gateways;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\General;
use OPNsense\Wireguard\Server;

require_once __DIR__ . '/guards.php';

// CE stable/26.7, core 532c909592b6baa3dc690ca6c2f8fcdbdf91862b.
// Unexpected action wrappers or a changed UUID parser must fail closed.
const CORE_FILES = [
    'scripts/wireguard/wg-service-control.php' => [
        '53d762c402a7a5459d57b16554c5dae7c704dee5f0ba6b0c1024fd3d0dd505b5',
        '65997d6962d4ec237e3a176174cb2d8bb074c3a30268e92deb0bda80aff6e1a8', // 26.7.11
    ],
    'mvc/app/models/OPNsense/Wireguard/Client.xml' => '80c1621f6fbf829a1dd0921905580754bc8ee7263983b6366e0de355d519fd03',
    'mvc/app/models/OPNsense/Wireguard/Server.xml' => '0f13d9b7a0baa1b83ce518f1835b0008bcb76743f8f39916abb16169450f2293',
    'mvc/app/models/OPNsense/Wireguard/General.xml' => '905d679b0e53ff75894119d33a9ef6d11623b6f9dfae22e48b6ae806a3b7ad39',
    'mvc/app/models/OPNsense/Wireguard/FieldTypes/ServerField.php' =>
        '36c6dd68fbb0bae11045cdaf346f35cea93c72787bf8ccdba2bc81292ce1f74f',
    'mvc/app/models/OPNsense/Wireguard/FieldTypes/ClientField.php' =>
        '42a11ec580101eb2cae523b158afa443c5aa279d388b8ae761b0cb9e28ccfbaa',
    'service/conf/actions.d/actions_wireguard.conf' => '748d8b1042e81dfdcaf4c50a897564d5538cd15e2d1774af2a84c7400e5c76f4',
    'service/templates/OPNsense/Wireguard/+TARGETS' => '23093e9b434adc25ed19eaab512b93ed766426352a46069807afa73930bf211a',
    'service/templates/OPNsense/Wireguard/wireguard-server.conf' =>
        '32ca5238b8b0d7356a09307ee1650646ecbaff70d5a69b8ed1de710464d8bb16',
];

function signaturesMatch(string $base): bool
{
    foreach (CORE_FILES as $suffix => $expected) {
        if (!in_array(@hash_file('sha256', $base . '/' . $suffix), (array)$expected, true)) {
            return false;
        }
    }
    return true;
}

/** Hash only applicable configuration. Exclude runtime data, profile and unrelated MVC revisions. */
function digest(\SimpleXMLElement $root, string $xpath): string
{
    $ctx = hash_init('sha256');
    foreach ($root->xpath($xpath) as $node) {
        hash_update($ctx, dom_import_simplexml($node)->C14N());
    }
    return hash_final($ctx);
}

function routingHash(\SimpleXMLElement $root): string
{
    return digest($root, implode('|', [
        'interfaces', 'ifgroups', 'virtualip', 'vlans', 'nat', 'filter', 'gateways',
        'staticroutes', 'system/skip_rules_gw_down', 'OPNsense/Firewall', 'OPNsense/Gateways',
        'bridges', 'laggs', 'gifs', 'gres', 'wireless', 'OPNsense/Interfaces',
    ]));
}

/**
 * Internal only. Keep the complete routingHash for revision checks and the
 * 0.6.2 migration. For manual evidence, separate assignments and rules that
 * are explicitly bound to a single interface. Preserve rule order. Unknown,
 * inverted or multiple selectors and rules affecting tags stay global.
 */
function reviewConfig(\SimpleXMLElement $root): array
{
    // Canonicalising a single node in the original document walks that
    // entire document for every rule. Isolate each subtree before C14N.
    $itemHash = static function (\SimpleXMLElement $node, ?string $description = null): string {
        $doc = new \DOMDocument();
        $doc->appendChild($doc->importNode(dom_import_simplexml($node), true));
        if ($description !== null) {
            // Only a single, plain rule description is cosmetic. Preserve
            // ownership markers, labels, tags and all unknown structure.
            $fields = (new \DOMXPath($doc))->query('/rule/' . $description);
            if ($fields->length === 1) {
                $field = $fields->item(0);
                if (
                    !$field->hasAttributes() && $field->childElementCount === 0 &&
                    !preg_match('/Mullvad Rotator|MV_NO_WAN_/i', $field->textContent)
                ) {
                    $field->remove();
                }
            }
        }
        return hash('sha256', $doc->C14N());
    };
    $result = [
        'common' => digest($root, implode('|', [
            'ifgroups', 'virtualip', 'vlans', 'gateways', 'staticroutes', 'system/skip_rules_gw_down',
            'OPNsense/Gateways', 'bridges', 'laggs', 'gifs', 'gres', 'wireless', 'OPNsense/Interfaces',
            'filter/*[not(self::rule)]', 'nat/*[not(self::outbound)]', 'nat/outbound/*[not(self::rule)]',
            'OPNsense/Firewall/*[not(self::Filter)]',
            'OPNsense/Firewall/Filter/*[not(self::rules or self::snatrules)]',
        ])),
        'interfaces' => [], 'rules' => [], 'nat' => [], 'client_rules' => [], 'client_nat' => [],
    ];
    foreach ($root->xpath('interfaces/*') as $node) {
        $result['interfaces'][$node->getName()] = $itemHash($node);
    }
    foreach ([
        'rules' => 'filter/rule|OPNsense/Firewall/Filter/rules/rule',
        'nat' => 'nat/outbound/rule|OPNsense/Firewall/Filter/snatrules/rule',
    ] as $key => $path) {
        foreach ($root->xpath($path) as $node) {
            $scope = (string)$node->interface;
            if (
                count($node->interface) !== 1 || !isset($result['interfaces'][$scope]) ||
                (isset($node->interfacenot) && (string)$node->interfacenot !== '0') ||
                (string)$node->tag !== '' || (string)$node->tagged !== '' ||
                (string)$node->gateway !== '' || (string)$node->replyto !== ''
            ) {
                $scope = '';
            }
            $full = $itemHash($node);
            $result[$key][] = [$scope, $full];
            $description = $node->xpath('ancestor::OPNsense') ? 'description' : 'descr';
            $result['client_' . $key][] = [$scope, isset($node->$description)
                ? $itemHash($node, $description) : $full];
        }
    }
    return $result;
}

function revision(\SimpleXMLElement $root, string $routingHash, ?string $peer): string
{
    // Concurrent rotations on separate instances change the client container's
    // timestamp. Bind to the selected client, all assignments and the routing
    // configuration. The native write still validates uniqueness across clients.
    $client = uuid($peer) ? 'client/clients/client[@uuid="' . $peer . '"]' : 'client';
    return hash('sha256', $routingHash . digest(
        $root,
        'OPNsense/wireguard/general|OPNsense/wireguard/server|hasync|OPNsense/wireguard/' . $client
    ));
}

/** Reconstruct the revision before a lost write reply on a private XML copy.
 * The peer triple is the complete set of fields the adapter may change.
 */
function priorRevision(\SimpleXMLElement $root, string $hash, string $peer, array $prior): string
{
    $copy = clone $root;
    $matches = uuid($peer) ? $copy->xpath('OPNsense/wireguard/client/clients/client[@uuid="' . $peer . '"]') : [];
    if (count($matches) !== 1) {
        throw new Refusal('peer_ambiguous');
    }
    foreach (triple($prior) as $field => $value) {
        if (count($matches[0]->$field) !== 1) {
            throw new Refusal('model_inconsistent');
        }
        $matches[0]->$field = (string)$value;
    }
    return revision($copy, $hash, $peer);
}

function interfaceHashCurrent(object $node): bool
{
    $number = (string)$node->instance;
    if (!preg_match('/\A(?:0|[1-9][0-9]{0,8})\z/', $number)) {
        return false;
    }
    $stat = '/usr/local/etc/wireguard/wg' . $number . '.stat';
    if ((string)$node->statFilename !== $stat || is_link($stat) || !is_file($stat)) {
        return false;
    }
    $parts = explode('|', (string)@file_get_contents($stat, false, null, 0, 100));
    // Compare the second component used by core wg_reconfigure_hash(). The
    // first legitimately changes during an apply or power-loss recovery.
    return ($parts[1] ?? '') === md5(sprintf('%s|%s|%s', $node->tunneladdress, $node->mtu, $node->gateway));
}

function interfaces(\SimpleXMLElement $root, array $live): array
{
    $items = [];
    $skip = ['lo0', 'pfsync0'];
    // Both reviewed CE cores emit "set skip on ipsec<reqid>" in filter.inc.
    // Reject a pending skip even before the next filter reload.
    foreach ($root->xpath('OPNsense/Swanctl/VTIs/VTI') as $vti) {
        if (!empty((string)$vti->skip_fw)) {
            $skip[] = 'ipsec' . (string)$vti->reqid;
        }
    }
    foreach ($root->xpath('interfaces/*') as $node) {
        $device = (string)$node->if;
        $details = $live[$device] ?? [];
        $addresses = [];
        foreach (array_merge($details['ipv4'] ?? [], $details['ipv6'] ?? []) as $addr) {
            if (empty($addr['tentative']) && empty($addr['detached']) && empty($addr['deprecated'])) {
                $addresses[] = $addr['ipaddr'] . '/' . $addr['subnetbits'];
            }
        }
        $items[] = [
            'id' => $node->getName(), 'name' => (string)$node->descr ?: $node->getName(),
            'present' => isset($live[$device]), 'skip_pf' => in_array($device, $skip, true),
            'filter_layers' => preg_match('/^ipsec[0-9]+$/D', $device) ? ['enc0'] : [],
            'device' => $device, 'addresses' => $addresses, 'enabled' => isset($node->enable) &&
                (string)$node->enable !== '0', 'up' => in_array('up', $details['flags'] ?? [], true),
        ];
    }
    return $items;
}

/** Include unassigned devices, VIPs and transitional addresses. Never expose this inventory via the API. */
function localAddresses(\SimpleXMLElement $root, array $live, array $servers): array
{
    $addresses = [];
    foreach ($live as $info) {
        foreach (array_merge($info['ipv4'] ?? [], $info['ipv6'] ?? []) as $address) {
            $addresses[] = (string)($address['ipaddr'] ?? '');
        }
    }
    foreach ($root->xpath('interfaces/*/ipaddr|interfaces/*/ipaddrv6') as $ip) {
        if (filter_var((string)$ip, FILTER_VALIDATE_IP)) {
            $addresses[] = (string)$ip;
        }
    }
    // An empty VIP list can contain <vip/>. Keep incomplete entries so the guard fails closed.
    foreach ($root->xpath('virtualip/vip[@* or node()]') as $vip) {
        $addresses[] = (string)$vip->subnet;
    }
    foreach ($servers as $server) {
        foreach ($server['tunneladdress'] as $cidr) {
            $addresses[] = explode('/', $cidr, 2)[0];
        }
    }
    return array_values(array_unique($addresses));
}

function rules(\SimpleXMLElement $root, string $legacyPath, object $mvcRules): array
{
    $items = [];
    foreach ($root->xpath($legacyPath) as $index => $node) {
        $id = (string)($node['uuid'] ?? $node->tracker ?? '');
        $items[] = [
            'id' => uuid($id) || preg_match('/\A[0-9]{1,14}\z/', $id) ? $id : 'legacy-' . ($index + 1),
            'type' => 'legacy', 'enabled' => !isset($node->disabled) || (string)$node->disabled === '0',
        ];
    }
    foreach ($mvcRules->iterateItems() as $id => $node) {
        $items[] = ['id' => $id, 'type' => 'mvc', 'enabled' => (string)$node->enabled === '1'];
    }
    return $items;
}

function inventory(
    \SimpleXMLElement $root,
    array $live,
    array $status,
    string $version,
    bool $supported,
    ?string $peer = null
): array
{
    $servers = $clients = $gateways = $aliases = [];
    foreach ((new Server())->servers->server->iterateItems() as $id => $node) {
        $servers[] = [
            'uuid' => $id, 'name' => (string)$node->name, 'enabled' => (string)$node->enabled === '1',
            'instance' => (int)(string)$node->instance, 'interface' => (string)$node->interface,
            'gateway' => (string)$node->gateway, 'mtu' => (int)(string)$node->mtu,
            'runtime_mtu' => (int)($live[(string)$node->interface]['mtu'] ?? 0),
            'disableroutes' => (string)$node->disableroutes === '1', 'carp' => (string)$node->carp_depend_on !== '',
            'peers' => $node->peers->getValues(), 'tunneladdress' => $node->tunneladdress->getValues(),
            'present' => isset($live[(string)$node->interface]), 'current' => interfaceHashCurrent($node),
        ];
    }
    foreach ((new Client())->clients->client->iterateItems() as $id => $node) {
        $clients[] = [
            'uuid' => $id, 'name' => (string)$node->name, 'enabled' => (string)$node->enabled === '1',
            'tunneladdress' => $node->tunneladdress->getValues(), 'pubkey' => (string)$node->pubkey,
            'keepalive' => (string)$node->keepalive, 'has_psk' => (string)$node->psk !== '',
            'serveraddress' => (string)$node->serveraddress, 'serverport' => (int)(string)$node->serverport,
        ];
    }
    foreach ((new Gateways())->gateway_item->iterateItems() as $id => $node) {
        $name = (string)$node->name;
        $report = $status[$name] ?? [];
        $online = match ($report['status'] ?? '') {
            'none' => ($report['delay'] ?? '~') !== '~' && (string)$node->monitor_disable !== '1' ? true : null,
            'down', 'force_down' => false,
            default => null,
        };
        $gateways[] = [
            'uuid' => $id, 'name' => $name, 'interface' => (string)$node->interface,
            'family' => (string)$node->ipprotocol === 'inet' ? 4 : 6,
            'gateway' => (string)$node->gateway, 'enabled' => (string)$node->disabled !== '1' &&
                (string)$node->force_down !== '1', 'monitor' => (string)$node->monitor,
            'monitor_disabled' => (string)$node->monitor_disable === '1',
            'monitor_noroute' => (string)$node->monitor_noroute === '1', 'online' => $online,
            'default' => (string)$node->defaultgw === '1', 'far' => (string)$node->fargw === '1',
        ];
    }
    foreach ((new Alias())->aliases->alias->iterateItems() as $id => $node) {
        $aliases[] = [
            'uuid' => $id, 'name' => (string)$node->name, 'type' => (string)$node->type,
            'enabled' => (string)$node->enabled === '1',
            // Internal only. Never publish arbitrary alias contents to status/index.
            'hosts' => (string)$node->type === 'host' && strlen((string)$node->content) <= 128
                ? explode("\n", (string)$node->content) : [],
        ];
    }
    $guards = $gates = [];
    $directory = (new AppConfig())->application->configDir . '/mullvadrotator';
    foreach ($root->OPNsense->MullvadRotator->profiles->profile ?? [] as $profile) {
        if ((string)$profile->guard !== '') {
            $id = (string)$profile['uuid'];
            $guards[$id] = json_decode(base64_decode((string)$profile->guard, true), true, 16, JSON_THROW_ON_ERROR);
            $gate = clientGate($directory, $id, $guards[$id]);
            if ($gate !== null) {
                $gates[$id] = $gate;
            }
        }
    }
    $filter = new Filter();
    $hash = routingHash($root);
    $ha = !empty($root->hasync->synchronizetoip) || !empty($root->hasync->pfsyncinterface)
        || !empty($root->hasync->pfsyncpeerip) || !empty($root->xpath('virtualip/vip[mode="carp"]'))
        || count(array_filter($live, static fn($d) => !empty($d['carp']))) > 0;
    return [
        'ok' => true, 'revision' => revision($root, $hash, $peer), 'routing_hash' => $hash,
        'review_config' => reviewConfig($root),
        'version' => $version, 'supported' => $supported,
        'timezone' => (string)$root->system->timezone ?: 'UTC',
        'enabled' => (string)(new General())->enabled === '1', 'ha' => $ha,
        'servers' => $servers, 'clients' => $clients, 'gateways' => $gateways,
        'guards' => (object)$guards, 'client_gates' => (object)$gates,
        'gateway_switching' => isset($root->system->gw_switch_default),
        'gateway_groups' => array_map('strval', $root->xpath('gateways/gateway_group/name')),
        'aliases' => $aliases, 'interfaces' => interfaces($root, $live),
        'local_addresses' => localAddresses($root, $live, $servers),
        'nat_mode' => (string)$filter->general->snat_mode,
        'rules' => rules($root, 'filter/rule', $filter->rules->rule),
        'nat' => rules($root, 'nat/outbound/rule', $filter->snatrules->rule),
        'skip_rules' => !empty($root->system->skip_rules_gw_down),
    ];
}

/** Abort before save if serialization would incidentally change any other peer field. */
function protectedHash(\SimpleXMLElement $root, string $target): string
{
    $nodes = $root->xpath('OPNsense/wireguard/client');
    if (count($nodes) !== 1 || !uuid($target)) {
        throw new Refusal('model_inconsistent');
    }
    $copy = clone $nodes[0];
    unset($copy["persisted_at"], $copy["description"]);
    $matches = $copy->xpath('clients/client[@uuid="' . $target . '"]');
    if (count($matches) !== 1) {
        throw new Refusal('peer_ambiguous');
    }
    unset($matches[0]->serveraddress, $matches[0]->serverport, $matches[0]->pubkey);
    return hash('sha256', dom_import_simplexml($copy)->C14N());
}

/** Called only under the native configuration lock, after authorize(). */
function prepare(Config $cfg, array $req): string
{
    $id = $req['profile']['peer'];
    $next = triple($req['next']);
    $expected = triple($req['expected']);
    if ($expected === $next) {
        return $req['revision'];
    }
    $before = protectedHash($cfg->object(), $id);
    $model = new Client();
    $peer = $model->getNodeByReference('clients.client.' . $id);
    if (!$peer) {
        throw new Refusal('object_missing');
    }
    foreach ($expected as $field => $value) {
        if ((string)$peer->$field !== (string)$value) {
            throw new Refusal('peer_changed');
        }
    }
    foreach ($next as $field => $value) {
        $peer->$field = (string)$value;
    }
    if ($model->validate() || !$model->serializeToConfig()) {
        throw new Refusal('model_validation');
    }
    if ($before !== protectedHash($cfg->object(), $id)) {
        throw new Refusal('model_side_effect');
    }
    return revision($cfg->object(), routingHash($cfg->object()), $id);
}

/** Runtime only. Serialize with CE's wg_start, which may reapply the configured MTU. */
function setRuntimeMtu(array $inv, array $req, string $directory = '/usr/local/etc/wireguard'): array
{
    $server = uniqueRow($inv['servers'], 'uuid', authorize($inv, $req));
    $before = $req['before'] ?? null;
    $after = $req['after'] ?? null;
    if (
        !is_int($before) || !is_int($after) || $before === $after ||
        min($before, $after) !== 1280 || max($before, $after) > 9300 ||
        $server['runtime_mtu'] !== $before
    ) {
        throw new Refusal('quantum_mtu');
    }
    $device = $server['interface'];
    $path = $directory . '/' . $device . '.stat';
    $lock = !is_link($path) && is_file($path) ? @fopen($path, 're') : false;
    if (!$lock) {
        throw new Refusal('quantum_mtu');
    }
    try {
        if (
            !flock($lock, LOCK_EX | LOCK_NB) ||
            (int)(legacy_interfaces_details($device)[$device]['mtu'] ?? 0) !== $before ||
            mwexecfm('/sbin/ifconfig %s mtu %s', [$device, (string)$after]) !== 0 ||
            (int)(legacy_interfaces_details($device)[$device]['mtu'] ?? 0) !== $after
        ) {
            throw new Refusal('quantum_mtu');
        }
        return ['ok' => true, 'runtime_mtu' => $after];
    } finally {
        fclose($lock);
    }
}

function inspect(array $request, bool $write = false): array
{
    $cfg = Config::getInstance();
    $live = legacy_interfaces_details();
    $status = in_array($request['op'], ['check', 'inventory'], true) ? return_gateways_status() : [];
    $platform = \product::getInstance();
    $supported = PHP_OS === 'FreeBSD' && $platform->id() === 'opnsense' && $platform->series() === '26.7'
        && signaturesMatch('/usr/local/opnsense');
    // 26.7 lock() reloads under flock(LOCK_SH). Reacquire exclusive and
    // detect an intervening writer during lock conversion, even within one second.
    $cfg->lock();
    try {
        $path = (new AppConfig())->application->configDir . '/config.xml';
        if ($write) {
            $checksum = hash_file('sha256', $path);
            $cfg->lock(false);
            if (!$checksum || $checksum !== hash_file('sha256', $path)) {
                throw new Refusal('revision_conflict');
            }
        }
        $inv = inventory(
            $cfg->object(),
            $live,
            $status,
            (string)$platform->version(),
            $supported,
            $request['profile']['peer'] ?? null
        );
        if (!$write) {
            if ($request['op'] === 'check' && isset($request['prior'])) {
                $inv['prior_revision'] = priorRevision(
                    $cfg->object(), $inv['routing_hash'], $request['profile']['peer'], $request['prior']
                );
            }
            return $inv;
        }
        if ($request['op'] === 'mtu') {
            return setRuntimeMtu($inv, $request);
        }
        authorize($inv, $request);
        $revision = prepare($cfg, $request);
        if ($revision !== $inv['revision']) {
            if ($cfg->hasChanged() || $checksum !== hash_file('sha256', $path)) {
                throw new Refusal('revision_conflict');
            }
            $cfg->save(['description' => 'Mullvad Rotator: update WireGuard peer']);
        }
        return ['ok' => true, 'revision' => $revision];
    } finally {
        $cfg->unlock();
    }
}

function applyTarget(array $req, callable $inspect, Backend $backend): array
{
    $target = authorize($inspect($req), $req);
    if (trim($backend->configdpRun('template reload', ['OPNsense/Wireguard'], false, 10, 2)) !== 'OK') {
        throw new Refusal('template_failed');
    }
    // Never use ServiceController::reconfigureAction, which configures all instances.
    if (!uuid($target) || authorize($inspect($req), $req) !== $target) {
        throw new Refusal('target_changed');
    }
    $action = $req['op'] === 'repair' ? 'wireguard start' : 'wireguard configure';
    if (trim($backend->configdpRun($action, [$target], false, 15, 2)) !== 'OK') {
        throw new Refusal('apply_failed');
    }
    authorize($inspect($req), $req);
    return ['ok' => true];
}

function reloadGate(array $req, callable $inspect, Backend $backend): array
{
    $verify = static function () use ($req, $inspect) {
        $inv = $inspect($req);
        authorize($inv, $req);
        $id = $req['profile']['id'];
        $gate = ((array)$inv['client_gates'])[$id] ?? null;
        if (
            !$gate || $gate !== ($req['marker'] ?? null) ||
            (((array)$inv['guards'])[$id] ?? null) != ($req['guard'] ?? null) ||
            $inv['routing_hash'] !== ($req['routing_hash'] ?? null)
        ) {
            throw new Refusal('gate_scope');
        }
        checkGuardScope($inv, $req['guard'], $req['profile']['interface']);
    };
    $verify();
    if (trim($backend->configdRun('filter reload skip_alias', false, 25, 2)) !== 'OK') {
        throw new Refusal('gate_unconfirmed');
    }
    $verify();
    return ['ok' => true];
}

function dispatch(array $req): array
{
    if ($req['op'] === 'reload_gate') {
        return reloadGate($req, __NAMESPACE__ . '\\inspect', new Backend());
    }
    if ($req['op'] === 'reload_guard') {
        $inventory = inspect($req);
        $id = $req['profile']['id'] ?? '';
        if (
            !uuid($id) || !$inventory['supported'] || $inventory['ha'] ||
            $inventory['revision'] !== ($req['revision'] ?? null) ||
            $inventory['routing_hash'] !== ($req['routing_hash'] ?? null) ||
            !array_key_exists('guard', $req) || (((array)$inventory['guards'])[$id] ?? null) != $req['guard']
        ) {
            throw new Refusal('routing_changed');
        }
        if ($req['guard'] !== null) {
            checkGuardScope($inventory, $req['guard']);
        }
        if (trim((new Backend())->configdRun('filter reload skip_alias')) !== 'OK') {
            throw new Refusal('guard_reload');
        }
        return ['ok' => true];
    }
    if (in_array($req['op'], ['write', 'mtu'], true)) {
        return inspect($req, true);
    }
    if (in_array($req['op'], ['apply', 'repair'], true)) {
        return applyTarget($req, __NAMESPACE__ . '\\inspect', new Backend());
    }
    if (!in_array($req['op'], ['inventory', 'check'], true)) {
        throw new Refusal('invalid_action');
    }
    $inventory = inspect($req);
    if ($req['op'] === 'check') {
        $inventory['issues'] = bindings($inventory, $req['profile']);
    }
    return $inventory;
}
