<?php

// SPDX-License-Identifier: BSD-2-Clause
declare(strict_types=1);

use OPNsense\Core\Config;
use OPNsense\Firewall\Plugin;

/** Validate the entire pinned binding before registering any part of it. */
function mullvadrotator_guard(string $encoded): ?stdClass
{
    if ($encoded === '' || strlen($encoded) > 4096) {
        return null;
    }
    $raw = base64_decode($encoded, true);
    if ($raw === false || base64_encode($raw) !== str_replace("\n", '', $encoded)) {
        return null;
    }
    $guard = json_decode($raw, false, 4);
    if (
        !is_object($guard) || count((array)$guard) !== 3 ||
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

/** A match only marks traffic. Native firewall policy still decides whether to pass it. */
function mullvadrotator_firewall(Plugin $fw): void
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
        $tag = 'MV_NO_WAN_' . strtoupper(substr(str_replace('-', '', $id), 0, 12));
        foreach ($guard->sources as $index => $ip) {
            $base = [
                'ipprotocol' => $index === 0 ? 'inet' : 'inet6', 'disablereplyto' => true,
                'to' => 'any', 'descr' => "Mullvad Rotator kill switch $ip",
                '#ref' => 'ui/mullvadrotator/index?section=routing&profile=' . $id,
            ];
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
    }
}
