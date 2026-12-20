<?php

use OPNsense\Core\Config;
use OPNsense\Core\Type;
use OPNsense\MullvadRotator\Rotator;
use OPNsense\Core\AppConfig;

require_once __DIR__ . '/guards.php';

function readPolicy($field)
{
    if ($field->isEmpty()) {
        return null;
    }
    return json_decode(base64_decode((string)$field, true), true, 16, JSON_THROW_ON_ERROR);
}

function validGuard(array $draft, mixed $guard): bool
{
    $sources = $guard['sources'] ?? null;
    if (is_array($guard) && array_key_exists('managed', $guard)) {
        $managed = $guard['managed'];
        if (
            !is_array($managed) || count($managed) !== 6 || !is_array($sources) || count($sources) !== 1 ||
            ($managed['alias'] ?? null) !== $draft['source_alias'] || ($managed['local'] ?? null) !== $draft['local_alias'] ||
            ($managed['device'] ?? null) !== 'wg' . $draft['instance'] ||
            !is_string($managed['gateway'] ?? null) || !preg_match('/^[A-Za-z0-9_-]{1,32}$/D', $managed['gateway']) ||
            $managed['gateway'] === '0' || $managed['alias'] === $managed['local'] ||
            !filter_var($managed['probe'] ?? null, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
            !filter_var($managed['next_hop'] ?? null, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
            count(array_unique([$sources[0] ?? null, $managed['probe'], $managed['next_hop']])) !== 3
        ) {
            return false;
        }
        unset($guard['managed']);
    }
    return is_array($guard) && count($guard) === 3 &&
        isset($guard['lan'], $guard['uplinks']) && [$guard['lan']] === $draft['source_interfaces'] &&
        $guard['uplinks'] === $draft['uplinks'] &&
        is_array($sources) && array_is_list($sources) && count($sources) >= 1 && count($sources) <= 2 &&
        filter_var($sources[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) &&
        (count($sources) === 1 || ($draft['ipv6'] !== 'ipv4_only' &&
            filter_var($sources[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)));
}

function guardAllowsPolicy(array $row, array $policy): bool
{
    $previous = $row['draft'];
    foreach (['server', 'peer', 'instance', 'interface', 'gateway4', 'gateway6', 'source_interfaces',
        'source_alias', 'alias6', 'local_alias', 'uplinks', 'wan'] as $field) {
        if (($policy[$field] ?? null) !== ($previous[$field] ?? null)) {
            return false;
        }
    }
    if ($policy['ipv6'] === $previous['ipv6']) {
        return true;
    }
    // The pinned IPv4 rule is identical in these two modes. Never unpin an IPv6 source.
    return in_array($policy['ipv6'], ['block', 'ipv4_only'], true) &&
        in_array($previous['ipv6'], ['block', 'ipv4_only'], true) &&
        validGuard($policy, $row['guard']) && count($row['guard']['sources']) === 1;
}

// Bind a managed LAN edit to the random transaction nonce. The worker
// can verify its exact post-image even if this PHP process loses its reply.
function guardRevision(string $nonce, string $routingHash, string $revision): string
{
    return substr(hash('sha256', $nonce . ':' . $routingHash . ':' . $revision), 0, 32);
}

function profiles(array $req): array
{
    $write = in_array($req['op'], ['put', 'remove', 'guard'], true);
    $config = Config::getInstance();
    if ($write) {
        $config->lock();
    }
    try {
        if ($write) {
            $path = (new AppConfig())->application->configDir . '/config.xml';
            $snapshot = hash_file('sha256', $path);
            $config->lock(false);
            if (!$snapshot || $snapshot !== hash_file('sha256', $path)) {
                return ['ok' => false, 'error' => 'revision_changed'];
            }
        }
        $model = new Rotator();
        $items = $model->profiles->profile;
        $rows = [];
        foreach ($items->iterateItems() as $id => $row) {
            $draft = readPolicy($row->draft);
            $active = readPolicy($row->active);
            foreach (array_filter([$draft, $active]) as $policy) {
                if (
                    $policy['id'] !== $id || $policy['server'] !== (string)$row->server ||
                    $policy['peer'] !== (string)$row->peer
                ) {
                    throw new RuntimeException();
                }
            }
            $rows[$id] = [
                'id' => $id,
                'rev' => (string)$row->revision,
                'paused' => (string)$row->paused === '1',
                'draft' => $draft,
                'active' => $active,
                'guard' => readPolicy($row->guard)
            ];
        }
        if (!$write) {
            return [
                'ok' => true, 'profiles' => array_values($rows),
                'timezone' => (string)$config->object()->system->timezone ?: 'UTC'
            ];
        }
        $id = $req['id'];
        if (
            !Type::isUUID($id) || ($rows[$id]['rev'] ?? '') !== $req['rev'] ||
            ($req['op'] !== 'put' && !isset($rows[$id]))
        ) {
            return ['ok' => false, 'error' => 'revision_changed'];
        }
        if ($req['op'] === 'put' && (!MullvadRotator\validClientFamily($req['draft']) ||
            (isset($req['active']) && !MullvadRotator\validClientFamily($req['active'])))) {
            return ['ok' => false, 'error' => 'invalid_family'];
        }
        if (isset($rows[$id]['guard']) && $req['op'] !== 'guard') {
            $stored = $rows[$id];
            if (
                $req['op'] === 'remove' || !guardAllowsPolicy($stored, $req['draft']) ||
                (isset($req['active']) && $req['active'] !== $stored['active'] &&
                    !guardAllowsPolicy($stored, $req['active']))
            ) {
                return ['ok' => false, 'error' => 'guard_enabled'];
            }
        }
        if ($req['op'] === 'guard') {
            $directory = (new AppConfig())->application->configDir . '/mullvadrotator';
            if (MullvadRotator\clientGate($directory, $id, $rows[$id]['guard'] ?? []) !== null) {
                return ['ok' => false, 'error' => 'gate_unconfirmed'];
            }
            if (
                !array_key_exists('guard', $req) || !is_string($req['next_rev'] ?? null) ||
                !preg_match('/^[a-f0-9]{32}$/D', $req['next_rev']) || $req['next_rev'] === $req['rev']
            ) {
                return ['ok' => false, 'error' => 'invalid_request'];
            }
            $guard = $req['guard'];
            require_once __DIR__ . '/native.php';
            $root = $config->object();
            $hash = MullvadRotator\routingHash($root);
            $peer = $rows[$id]['draft']['peer'];
            if (array_key_exists('previous', $req) && $req['previous'] != $rows[$id]['guard']) {
                return ['ok' => false, 'error' => 'guard_scope'];
            }
            if ($hash !== ($req['routing_hash'] ?? null) ||
                (isset($req['revision']) && MullvadRotator\revision($root, $hash, $peer) !== $req['revision'])) {
                return ['ok' => false, 'error' => 'routing_changed'];
            }
            if ($guard !== null) {
                if (!validGuard($rows[$id]['draft'], $guard)) {
                    return ['ok' => false, 'error' => 'invalid_request'];
                }
                $previous = $rows[$id]['guard'];
                $base = $guard;
                unset($base['managed']);
                if ($previous !== null && $previous !== $guard && !(isset($guard['managed']) && $base == $previous)) {
                    return ['ok' => false, 'error' => 'guard_enabled'];
                }
                // Only the root worker can request a rollback of its own just-cleared revision.
                // Restore the stored pins only. Never replay a LAN edit during recovery.
                $restoring = $previous === null && ($req['restore'] ?? false) === true;
                if (!$restoring && isset($guard['managed'])) {
                    $draft = $rows[$id]['draft'];
                    if (MullvadRotator\revision($root, $hash, $draft['peer']) !== ($req['revision'] ?? null)) {
                        return ['ok' => false, 'error' => 'routing_changed'];
                    }
                    $m = $guard['managed'];
                    $servers = $root->xpath("OPNsense/wireguard/server/servers/server[@uuid='{$draft['server']}']");
                    $gw = $root->xpath("OPNsense/Gateways/gateway_item[@uuid='{$draft['gateway4']}']");
                    if (
                        count($servers) !== 1 || (string)$servers[0]->instance !== (string)$draft['instance'] ||
                        (string)$servers[0]->gateway !== $m['next_hop'] ||
                        !in_array($m['probe'] . '/32', explode(',', (string)$servers[0]->tunneladdress), true) ||
                        count($gw) !== 1 || (string)$gw[0]->name !== $m['gateway'] ||
                        (string)$gw[0]->interface !== $draft['interface']
                    ) {
                        return ['ok' => false, 'error' => 'guard_scope'];
                    }
                    require_once __DIR__ . '/lan.php';
                    try {
                        $tag = 'MV_NO_WAN_' . strtoupper(substr(str_replace('-', '', $id), 0, 12));
                        $applyLan = mullvadrotatorPrepareLan($guard, $tag);
                    } catch (Throwable $e) {
                        return ['ok' => false, 'error' => 'guard_lan'];
                    }
                }
            }
            $row = $model->getNodeByReference('profiles.profile.' . $id);
            $row->guard = $guard === null ? '' : base64_encode(json_encode($guard, JSON_THROW_ON_ERROR));
            $row->revision = $req['next_rev'];
        } elseif ($req['op'] === 'remove') {
            if (!$items->del($id)) {
                throw new RuntimeException();
            }
        } else {
            $row = isset($rows[$id]) ? $model->getNodeByReference('profiles.profile.' . $id) : $items->add($id);
            $row->name = $req['draft']['name'];
            $row->server = $req['draft']['server'];
            $row->peer = $req['draft']['peer'];
            $row->paused = $req['paused'] ? '1' : '0';
            $row->revision = $req['next_rev'];
            foreach (['active', 'draft'] as $field) {
                $row->$field = isset($req[$field]) ? base64_encode(json_encode($req[$field], JSON_THROW_ON_ERROR)) : '';
            }
        }
        if (count($model->validate(null, '', true))) {
            return ['ok' => false, 'error' => 'model_validation'];
        }
        if (isset($applyLan)) {
            try {
                $applyLan();
                $post = MullvadRotator\routingHash($root);
                if ($post !== $hash) {
                    $row->revision = guardRevision($req['next_rev'], $post, MullvadRotator\revision($root, $post, $peer));
                }
            } catch (Throwable $e) {
                return ['ok' => false, 'error' => 'guard_lan'];
            }
        }
        $model->serializeToConfig();
        if ($config->hasChanged() || $snapshot !== hash_file('sha256', $path)) {
            return ['ok' => false, 'error' => 'revision_changed'];
        }
        $config->save(['description' => 'Mullvad Rotator profile']);
        if ($req['op'] === 'guard') {
            $hash = MullvadRotator\routingHash($root);
            return ['ok' => true, 'routing_hash' => $hash, 'revision' => MullvadRotator\revision($root, $hash, $peer)];
        }
        return ['ok' => true];
    } finally {
        if ($write) {
            $config->unlock();
        }
    }
}
