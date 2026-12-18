<?php

namespace OPNsense\MullvadRotator\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Type;

abstract class BridgeController extends ApiControllerBase
{
    protected function mayInstallHelper(): bool
    {
        $acl = new \OPNsense\Core\ACL();
        $user = $this->getUserName();
        return $acl->isPageAccessible($user, '/api/mullvadrotator/settings/installhelper')
            && $acl->isPageAccessible($user, '/api/core/firmware/install/mullvad-rotator-pq');
    }

    protected function mayChangeGuard(): bool
    {
        $acl = new \OPNsense\Core\ACL();
        $user = $this->getUserName();
        return $acl->isPageAccessible($user, '/api/mullvadrotator/settings/guard')
            && $acl->isPageAccessible($user, '/api/firewall/filter/add_rule/')
            && $acl->isPageAccessible($user, '/api/firewall/filter/set_rule/')
            && $acl->isPageAccessible($user, '/api/firewall/source_nat/add_rule/')
            && $acl->isPageAccessible($user, '/api/firewall/filter/apply');
    }

    // Only the random one-use reference reaches configd's command line and action log.
    protected function dispatchRequest(string $action, ?array $payload = null): array
    {
        if ($payload === null) {
            if (!$this->request->isPost()) {
                return ['ok' => false, 'error' => 'post_required'];
            }
            if (!in_array($action, ['preview', 'audit'], true)) {
                $this->throwReadOnly();
            }
            $payload = $this->request->getPost();
        } elseif (!$this->request->isGet()) {
            return ['ok' => false, 'error' => 'get_required'];
        }
        $this->response->setHeader('Cache-Control', 'no-store');
        foreach (['id', 'job'] as $field) {
            if (isset($payload[$field]) && $payload[$field] !== '' &&
                (!is_string($payload[$field]) || strlen($payload[$field]) !== 36 || !Type::isUUID($payload[$field]))) {
                return ['ok' => false, 'error' => 'invalid_id'];
            }
        }
        $json = json_encode(['action' => $action, 'payload' => $payload]);
        if ($json === false || strlen($json) > 65536) {
            return ['ok' => false, 'error' => 'invalid_request'];
        }
        $ref = bin2hex(random_bytes(16));
        $path = '/tmp/mvr-' . $ref . '.req';
        $mask = umask(0077);
        try {
            $fp = @fopen($path, 'xb');
        } finally {
            umask($mask);
        }
        if ($fp) {
            try {
                $complete = fwrite($fp, $json) === strlen($json);
                fclose($fp);
                if ($complete) {
                    $reply = (new Backend())->configdpRun('mullvadrotator request', [$ref], false, 45);
                    $result = json_decode($reply, true);
                    if (is_array($result) && isset($result['ok'])) {
                        return $result;
                    }
                }
            } finally {
                @unlink($path);
            }
        }
        return ['ok' => false, 'error' => 'backend_unavailable'];
    }
}
