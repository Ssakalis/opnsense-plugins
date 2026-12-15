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

function profiles(array $req): array
{
    $write = in_array($req['op'], ['put', 'remove'], true);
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
                'active' => $active
            ];
        }
        if (!$write) {
            return ['ok' => true, 'profiles' => array_values($rows)];
        }
        $id = $req['id'];
        if (!Type::isUUID($id) || ($rows[$id]['rev'] ?? '') !== $req['rev']) {
            return ['ok' => false, 'error' => 'revision_changed'];
        }
        if ($req['op'] === 'remove') {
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
