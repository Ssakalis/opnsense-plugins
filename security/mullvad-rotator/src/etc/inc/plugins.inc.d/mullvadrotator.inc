<?php

// SPDX-License-Identifier: BSD-2-Clause
declare(strict_types=1);

use OPNsense\Core\Config;
use OPNsense\Firewall\Plugin;

/** Keep the client guard independent of the optional probe rules. */
function mullvadrotator_guard(string $encoded): ?stdClass
{
    if ($encoded === '' || strlen($encoded) > 4096) {
        return null;
    }
    $raw = base64_decode($encoded, true);
    if ($raw === false || base64_encode($raw) !== str_replace("\n", '', $encoded)) {
        return null;
    }
    $guard = json_decode($raw);
    if (
        !is_object($guard) || count((array)$guard) !== (property_exists($guard, 'managed') ? 4 : 3) ||
        !isset($guard->lan, $guard->uplinks, $guard->sources) ||
        !is_array($guard->sources) || count($guard->sources) < 1 || count($guard->sources) > 2 ||
        !is_array($guard->uplinks) || count($guard->uplinks) < 1 || count($guard->uplinks) > 64
    ) {
        return null;
    }
    $seen = [];
    foreach ([$guard->lan, ...$guard->uplinks] as $id) {
        if (!is_string($id) || !preg_match('/\A[A-Za-z][A-Za-z0-9_]{0,31}\z/', $id) || isset($seen[$id])) {
            return null;
        }
        $seen[$id] = true;
    }
    foreach ($guard->sources as $index => $ip) {
        $family = $index === 0 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
        if (!is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP, $family)) {
            return null;
        }
    }
    return $guard;
}

/** Only the tunnel address may receive a route-to pass. Never pass the client here. */
function mullvadrotator_probe_rules(Plugin $fw, stdClass $guard, string $tag): void
{
    $managed = $guard->managed ?? null;
    if (count($guard->sources) !== 1 || !is_object($managed) || count((array)$managed) !== 6) {
        return;
    }
    foreach (['alias', 'local'] as $key) {
        if (!is_string($managed->$key ?? null) || !preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,30}\z/', $managed->$key)) {
            return;
        }
    }
    foreach (['probe', 'next_hop'] as $key) {
        if (!is_string($managed->$key ?? null) || !filter_var($managed->$key, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return;
        }
    }
    if (
        $managed->alias === $managed->local ||
        count(array_unique([$guard->sources[0], $managed->probe, $managed->next_hop])) !== 3 ||
        !is_string($managed->device ?? null) || !preg_match('/\Awg[0-9]{1,5}\z/', $managed->device) ||
        !is_string($managed->gateway ?? null) || !preg_match('/\A[A-Za-z0-9_-]{1,32}\z/', $managed->gateway) ||
        $managed->gateway === '0'
    ) {
        return;
    }

    // CE 26.7 indexes the map directly and warns on absent gateways. A missing
    // route-to would otherwise turn a policy pass into an ordinary WAN pass.
    $gw = @$fw->getGateway($managed->gateway);
    $routed = ($gw['type'] ?? null) === 'gateway' && ($gw['proto'] ?? null) === 'inet' &&
        ($gw['interface'] ?? null) === $managed->device && ($gw['gateway'] ?? null) === $managed->next_hop &&
        ($gw['logic'] ?? null) === "route-to ( {$managed->device} {$managed->next_hop} )";
    foreach ($guard->uplinks as $uplink) {
        $scope = [
            'interface' => $uplink, 'ipprotocol' => 'inet', 'from' => $managed->probe, 'to' => 'any',
            'descr' => "Mullvad Rotator probe {$managed->probe}",
        ];
        $fw->registerSourceNatRule(10, $scope + ['nonat' => true]);
        $scope += ['direction' => 'out', 'quick' => true, 'disablereplyto' => true];
        if ($routed) {
            $fw->registerFilterRule(10001, $scope + [
                'type' => 'pass', 'gateway' => $managed->gateway, 'skip_rules_gw_down' => true,
                'label' => md5("mvr-probe:$tag:$uplink:{$managed->probe}"),
            ]);
        }
        $fw->registerFilterRule(10001, $scope + ['type' => 'block']);
    }
}

/** A match only marks traffic. Native firewall policy still decides whether to pass the client. */
function mullvadrotator_firewall(Plugin $fw, string $directory = '/conf/mullvadrotator'): void
{
    $root = Config::getInstance()->object();
    foreach ($root->OPNsense->MullvadRotator->profiles->profile ?? [] as $profile) {
        $id = (string)$profile['uuid'];
        if (!preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/', $id)) {
            continue;
        }
        $guard = mullvadrotator_guard((string)$profile->guard);
        if ($guard === null) {
            continue;
        }
        // Recreate the quarantine on every filter build, including the first
        // boot filter. Never obtain a rule selector from the marker itself.
        $path = $directory . '/gate-' . $id . '.json';
        $gate = null;
        if (file_exists($path) || is_link($path)) {
            $helper = __DIR__ . '/../../../opnsense/scripts/MullvadRotator/guards.php';
            if (is_file($helper)) {
                require_once $helper;
            }
            $gate = function_exists('MullvadRotator\clientGate')
                ? MullvadRotator\clientGate($directory, $id, (array)$guard) : [];
        }
        $tag = 'MV_NO_WAN_' . strtoupper(substr(str_replace('-', '', $id), 0, 12));
        foreach ($guard->sources as $index => $ip) {
            $base = [
                'ipprotocol' => $index === 0 ? 'inet' : 'inet6', 'disablereplyto' => true,
                'to' => 'any', 'descr' => "Mullvad Rotator kill switch $ip",
                '#ref' => 'ui/mullvadrotator/index?section=routing&profile=' . $id,
            ];
            if ($gate !== null && ($gate['phase'] ?? '') !== 'opening') {
                $token = $gate['token'] ?? 'unconfirmed';
                $fw->registerFilterRule(-1, [
                    'type' => 'block', 'quick' => true, 'direction' => 'in', 'interface' => $guard->lan,
                    'from' => $ip, 'descr' => "Mullvad Rotator pending verification $ip",
                    'label' => substr(hash('sha256', "gate-v1:$id:$token:$ip"), 0, 32),
                ] + $base);
                // Prevent a fresh inbound flow to exactly this client from
                // opening reverse state before it reaches the LAN chain.
                $fw->registerFilterRule(-1, [
                    'type' => 'block', 'quick' => true, 'direction' => 'in', 'from' => 'any', 'to' => $ip,
                    'descr' => "Mullvad Rotator pending verification $ip",
                    'label' => substr(hash('sha256', "gate-v1:to:$id:$token:$ip"), 0, 32),
                ] + $base);
            }
            // CE's automatic quick passes start at 1. Neither rule grants access.
            $fw->registerFilterRule(0, $base + [
                'type' => 'match', 'direction' => 'in', 'quick' => false,
                'interface' => $guard->lan, 'from' => $ip, 'tag' => $tag,
            ]);
            foreach ($guard->uplinks as $uplink) {
                $fw->registerFilterRule(0, $base + [
                    'type' => 'block', 'direction' => 'out', 'quick' => true,
                    'interface' => $uplink, 'from' => 'any', 'tagged' => $tag,
                ]);
            }
        }
        mullvadrotator_probe_rules($fw, $guard, $tag);
    }
}
