<?php

// SPDX-License-Identifier: BSD-2-Clause
namespace OPNsense\System\Status;

use OPNsense\System\AbstractStatus;
use OPNsense\System\SystemStatusCode;

/** Display a read-only notification. The core filters on the page ACL. */
class MullvadRotatorStatus extends AbstractStatus
{
    protected string $runtime = '/var/run/mullvadrotator';

    public function __construct()
    {
        $this->internalTitle = gettext('Mullvad Rotator');
        $this->internalLocation = '/ui/mullvadrotator/index';
        $this->internalPersistent = true;
    }

    public function collectStatus()
    {
        $latest = [];
        foreach (glob($this->runtime . '/bell-*.json') ?: [] as $path) {
            if (is_link($path) || !is_file($path)) {
                continue;
            }
            $data = json_decode((string)@file_get_contents($path, false, null, 0, 2048), true);
            if (
                !is_array($data)
                || !is_int($data['time'] ?? null)
                || !in_array($data['event'] ?? '', ['problem', 'recovery', 'rotation', 'summary', 'test'], true)
                || ($data['event'] !== 'problem' && $data['time'] < time() - 86400)
            ) {
                continue;
            }
            $score = [$data['event'] === 'problem', $data['time']];
            if (!$latest || $score > $latest[0]) {
                $latest = [$score, $data];
            }
        }
        if (!$latest) {
            return;
        }
        $data = $latest[1];
        $this->internalTimestamp = $data['time'];
        $this->internalStatus = $data['event'] === 'problem' ? SystemStatusCode::WARNING : SystemStatusCode::NOTICE;
        $this->internalMessage = $this->messageFor($data);
        $notice = $data['notice'] ?? null;
        if (
            is_array($notice)
            && in_array($notice['event'] ?? '', ['test', 'summary'], true)
            && is_int($notice['time'] ?? null)
            && $notice['time'] > time() - 86400
        ) {
            $this->internalMessage .= ' ' . $this->messageFor($notice);
        }
    }

    private function messageFor(array $data): string
    {
        // Core renders HTML here. Never use free-form event, relay or profile text.
        return match ($data['event']) {
            'problem' => gettext('A VPN profile requires attention. Check the Mullvad Rotator dashboard.'),
            'recovery' => gettext('A VPN connection has been verified again.'),
            'rotation' => gettext('A Mullvad server change has been verified.'),
            'test' => gettext('Mullvad Rotator test notification.'),
            'summary' => sprintf(
                gettext('VPN activity for one profile. Changes %d, repairs %d, error records %d.'),
                (int)($data['changes'] ?? 0),
                (int)($data['repairs'] ?? 0),
                (int)($data['errors'] ?? 0)
            ),
        };
    }
}
