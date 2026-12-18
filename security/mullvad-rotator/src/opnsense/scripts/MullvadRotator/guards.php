<?php

// SPDX-License-Identifier: BSD-2-Clause
declare(strict_types=1);

namespace MullvadRotator;

final class Refusal extends \RuntimeException
{
}

function uuid(mixed $value): bool
{
    // Match wg-service-control.php, including the version and variant nibbles.
    return is_string($value) && preg_match(
        '/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/',
        $value
    ) === 1;
}

function uniqueRow(array $rows, string $key, mixed $value): ?array
{
    $found = null;
    foreach ($rows as $item) {
        if ($item[$key] === $value) {
            if ($found !== null) {
                return null;
            }
            $found = $item;
        }
    }
    return $found;
}

/** Recheck native assignment and address ownership right at the filter reload.
 * The PF interface flags and loaded rules are verified separately by the worker.
 */
function checkGuardScope(array $inv, array $guard, ?string $tunnel = null): void
{
    $required = [$guard['lan'], ...$guard['uplinks']];
    if ($tunnel !== null) {
        $required[] = $tunnel;
    }
    foreach ($required as $name) {
        $row = uniqueRow($inv['interfaces'], 'id', $name);
        if (
            !$row || !$row['enabled'] || !$row['present'] || $row['skip_pf'] ||
            !uniqueRow($inv['interfaces'], 'device', $row['device'])
        ) {
            throw new Refusal('gate_scope');
        }
    }
    $clients = array_map('inet_pton', $guard['sources']);
    foreach ($inv['local_addresses'] as $address) {
        $ip = @inet_pton($address);
        if (
            $ip === false || in_array($ip, $clients, true) ||
            (str_starts_with($ip, str_repeat("\0", 10) . "\xff\xff") && in_array(substr($ip, 12), $clients, true))
        ) {
            throw new Refusal('gate_scope');
        }
    }
}

function triple(array $peer): array
{
    $port = $peer['serverport'] ?? null;
    $key = $peer['pubkey'] ?? null;
    $ip = $peer['serveraddress'] ?? null;
    if (
        !is_int($port) || $port < 1 || $port > 65535 ||
        !is_string($key) || strlen($key) !== 44 ||
        strlen($raw = (string)base64_decode($key, true)) !== 32 ||
        base64_encode($raw) !== $key || trim($raw, "\0") === '' ||
        !is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)
    ) {
        throw new Refusal('invalid_peer_fields');
    }
    // PHP accepts multicast under FILTER_FLAG_GLOBAL_RANGE.
    $packed = inet_pton($ip);
    if (ord($packed[0]) >= (strlen($packed) === 4 ? 224 : 255)) {
        throw new Refusal('invalid_peer_fields');
    }
    return ['serveraddress' => $ip, 'serverport' => $port, 'pubkey' => $key];
}

function validClientFamily(array $p): bool
{
    return match ($p['ipv6'] ?? null) {
        'block', 'tunnel' => true,
        'ipv4_only' => ($p['alias6'] ?? null) === '' && ($p['gateway6'] ?? null) === '',
        default => false,
    };
}

function bindings(array $inv, array $p): array
{
    $errors = [];
    if (!$inv['supported']) {
        $errors[] = 'unsupported_core';
    }
    if ($inv['ha']) {
        $errors[] = 'ha_unsupported';
    }
    if (!$inv['enabled']) {
        $errors[] = 'wireguard_disabled';
    }
    foreach (['id', 'server', 'peer'] as $key) {
        if (!uuid($p[$key] ?? null)) {
            return [...$errors, 'invalid_uuid'];
        }
    }
    if (count(array_unique([$p['id'], $p['server'], $p['peer']])) !== 3) {
        return [...$errors, 'identity_conflict'];
    }
    $server = uniqueRow($inv['servers'], 'uuid', $p['server']);
    $peer = uniqueRow($inv['clients'], 'uuid', $p['peer']);
    if (!$server || !$peer) {
        return [...$errors, 'object_missing'];
    }
    if (
        in_array($server['uuid'], array_column($inv['clients'], 'uuid'), true) ||
        in_array($peer['uuid'], array_column($inv['servers'], 'uuid'), true)
    ) {
        $errors[] = 'identity_conflict';
    }
    if (!$server['enabled'] || !$peer['enabled']) {
        $errors[] = 'admin_disabled';
    }
    if ($server['carp']) {
        $errors[] = 'carp_unsupported';
    }
    if (!$server['disableroutes']) {
        $errors[] = 'disable_routes_required';
    }
    if (
        $server['instance'] !== ($p['instance'] ?? null) ||
        $server['instance'] < 0 ||
        $server['interface'] !== 'wg' . $server['instance'] ||
        !uniqueRow($inv['servers'], 'instance', $server['instance'])
    ) {
        $errors[] = 'instance_changed';
    }
    $assignment = uniqueRow($inv['interfaces'], 'device', $server['interface']);
    if (!$assignment || $assignment['id'] !== ($p['interface'] ?? null) || !$assignment['enabled']) {
        $errors[] = 'interface_assignment';
    }
    if (!$server['present']) {
        $errors[] = 'wg_device_missing';
    } elseif (!$server['current']) {
        $errors[] = 'wg_pending_reload';
    }
    if (!in_array($peer['uuid'], $server['peers'], true)) {
        $errors[] = 'peer_detached';
    }
    foreach ($server['peers'] as $id) {
        $other = uniqueRow($inv['clients'], 'uuid', $id);
        if (!$other || ($id !== $peer['uuid'] && $other['enabled'])) {
            $errors[] = 'dedicated_peer_required';
        }
    }
    foreach ($inv['servers'] as $other) {
        if ($other['uuid'] !== $server['uuid'] && in_array($peer['uuid'], $other['peers'], true)) {
            $errors[] = 'peer_shared';
        }
    }
    try {
        triple($peer);
    } catch (Refusal $e) {
        $errors[] = $e->getMessage();
    }
    if (!validClientFamily($p) || !in_array($p['outer'] ?? null, [4, 6], true)) {
        return [...$errors, 'invalid_family'];
    }
    foreach ($p['ipv6'] === 'tunnel' ? [4, 6] : [4] as $family) {
        $flag = $family === 4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
        $default = $family === 4 ? '0.0.0.0/0' : '::/0';
        if (!in_array($default, $peer['tunneladdress'], true)) {
            $errors[] = "allowed_ips_{$family}";
        }
        $hasSource = false;
        foreach ($server['tunneladdress'] as $cidr) {
            [$addr, $mask] = explode('/', $cidr, 2) + [1 => ''];
            if (filter_var($addr, FILTER_VALIDATE_IP, $flag) && (int)$mask > 0) {
                $hasSource = true;
            }
        }
        if (!$hasSource) {
            $errors[] = "tunnel_source_{$family}";
        }
        $id = $p["gateway{$family}"] ?? '';
        $gw = uniqueRow($inv['gateways'], 'uuid', $id);
        if (
            !uuid($id) || !$gw || !$gw['enabled'] || $gw['default'] ||
            $gw['family'] !== $family || $gw['interface'] !== ($p['interface'] ?? null) ||
            !filter_var($gw['gateway'], FILTER_VALIDATE_IP, $flag) ||
            in_array($gw['name'], $inv['gateway_groups'] ?? [], true) ||
            !uniqueRow($inv['gateways'], 'name', $gw['name'])
        ) {
            $errors[] = "gateway_binding_{$family}";
        }
    }
    if (
        empty($p['source_interfaces']) || empty($p['uplinks']) ||
        !in_array($p['wan'] ?? '', $p['uplinks'], true) ||
        array_intersect($p['source_interfaces'], $p['uplinks'])
    ) {
        return [...$errors, 'interface_roles'];
    }
    foreach (array_merge($p['source_interfaces'], $p['uplinks']) as $id) {
        $iface = uniqueRow($inv['interfaces'], 'id', $id);
        if (!$iface || !$iface['enabled'] || $iface['device'] === $server['interface']) {
            $errors[] = 'interface_missing';
        }
    }
    return array_values(array_unique($errors));
}

/** Return only an authenticated server UUID, never the caller's free-form target. */
function authorize(array $inv, array $request): string
{
    $p = $request['profile'];
    $issues = bindings($inv, $p);
    if ($issues) {
        throw new Refusal($issues[0]);
    }
    if ($inv['revision'] !== ($request['revision'] ?? null)) {
        throw new Refusal('revision_conflict');
    }
    $current = uniqueRow($inv['clients'], 'uuid', $p['peer']);
    if (triple($current) !== triple($request['expected'])) {
        throw new Refusal('peer_changed');
    }
    return uniqueRow($inv['servers'], 'uuid', $p['server'])['uuid'];
}

/**
 * Return null only for an absent marker. A damaged marker still requests an
 * ingress block on the original, independently validated profile addresses.
 * The checksum detects corruption, not an attacker with write access to /conf.
 */
function clientGate(string $directory, string $id, array $guard): ?array
{
    if (!uuid($id)) {
        return null;
    }
    $path = $directory . '/gate-' . $id . '.json';
    if (!file_exists($path) && !is_link($path)) {
        return null;
    }
    if (!is_file($path) || is_link($path)) {
        return [];
    }
    $row = json_decode((string)@file_get_contents($path, false, null, 0, 2048), true, 8);
    if (
        !is_array($row) || ($row['version'] ?? null) !== 1 || ($row['id'] ?? null) !== $id ||
        !is_string($row['token'] ?? null) || !preg_match('/\A[a-f0-9]{32}\z/', $row['token']) ||
        !is_string($row['device'] ?? null) || !preg_match('/\A[A-Za-z][A-Za-z0-9._-]{0,30}\z/', $row['device']) ||
        !in_array($row['phase'] ?? null, ['hold', 'opening'], true) ||
        ($row['lan'] ?? null) !== ($guard['lan'] ?? null) || empty($guard['sources']) ||
        ($row['sources'] ?? null) !== $guard['sources']
    ) {
        return [];
    }
    $sealed = ['gate-v1', $id, $row['token'], $row['phase'], $row['device'], $row['lan'], ...$row['sources']];
    return ($row['seal'] ?? null) === hash('sha256', implode('|', $sealed)) ? $row : [];
}
