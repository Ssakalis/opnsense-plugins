<?php

use OPNsense\Core\Config;
use OPNsense\Core\Type;
use OPNsense\MullvadRotator\Rotator;
use OPNsense\Core\AppConfig;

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
    return is_array($guard) && count($guard) === 3 &&
        isset($guard['lan'], $guard['uplinks']) && [$guard['lan']] === $draft['source_interfaces'] &&
        $guard['uplinks'] === $draft['uplinks'] &&
        is_array($sources) && array_is_list($sources) && count($sources) >= 1 && count($sources) <= 2 &&
        filter_var($sources[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) &&
        (count($sources) === 1 || filter_var($sources[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6));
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
            return ['ok' => true, 'profiles' => array_values($rows)];
        }
        $id = $req['id'];
        if (
            !Type::isUUID($id) || ($rows[$id]['rev'] ?? '') !== $req['rev'] ||
            ($req['op'] !== 'put' && !isset($rows[$id]))
        ) {
            return ['ok' => false, 'error' => 'revision_changed'];
        }
        if (isset($rows[$id]['guard']) && $req['op'] !== 'guard') {
            if ($req['op'] === 'remove') {
                return ['ok' => false, 'error' => 'guard_enabled'];
            }
            foreach (['server', 'peer', 'instance', 'interface', 'gateway4', 'gateway6', 'source_interfaces',
                'source_alias', 'alias6', 'ipv6', 'local_alias', 'uplinks', 'wan'] as $field) {
                if (($req['draft'][$field] ?? null) !== ($rows[$id]['draft'][$field] ?? null)) {
                    return ['ok' => false, 'error' => 'guard_enabled'];
                }
            }
        }
        if ($req['op'] === 'guard') {
            if (
                !array_key_exists('guard', $req) || !is_string($req['next_rev'] ?? null) ||
                !preg_match('/^[a-f0-9]{32}$/D', $req['next_rev']) || $req['next_rev'] === $req['rev']
            ) {
                return ['ok' => false, 'error' => 'invalid_request'];
            }
            $guard = $req['guard'];
            if ($guard !== null) {
                if (!validGuard($rows[$id]['draft'], $guard)) {
                    return ['ok' => false, 'error' => 'invalid_request'];
                }
                if (isset($rows[$id]['guard']) && $rows[$id]['guard'] !== $guard) {
                    return ['ok' => false, 'error' => 'guard_enabled'];
                }
                require_once __DIR__ . '/native.php';
                if (MullvadRotator\routingHash($config->object()) !== ($req['routing_hash'] ?? null)) {
                    return ['ok' => false, 'error' => 'routing_changed'];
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
        $model->serializeToConfig();
        if ($config->hasChanged() || $snapshot !== hash_file('sha256', $path)) {
            return ['ok' => false, 'error' => 'revision_changed'];
        }
        $config->save(['description' => 'Mullvad Rotator profile']);
        return ['ok' => true];
    } finally {
        if ($write) {
            $config->unlock();
        }
    }
}
