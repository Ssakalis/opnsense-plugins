<?php

namespace OPNsense\MullvadRotator\Api;

class StatusController extends BridgeController
{
    // Presentation only. The native dispatcher, CSRF check, throwReadOnly()
    // and additional endpoint checks still authorize each individual request.
    private function permissions(bool $widget): array
    {
        $acl = new \OPNsense\Core\ACL();
        $user = $this->getUserName();
        $writable = !$acl->hasPrivilege($user, 'user-config-readonly');
        $can = static fn ($path) => $writable && $acl->isPageAccessible($user, '/api/' . $path);
        $result = [];
        $actions = $widget ? ['rotate', 'check'] : ['rotate', 'check', 'manual', 'restore', 'reassign', 'refresh', 'measure'];
        foreach ($actions as $action) {
            $result[$action] = $can('mullvadrotator/service/' . $action);
        }
        if (!$widget) {
            foreach (['save', 'activate', 'pause', 'resume', 'remove', 'release', 'baseline', 'clear', 'record', 'notifytest'] as $action) {
                $result[$action] = $can('mullvadrotator/settings/' . $action);
            }
            $result['installhelper'] = $writable && $this->mayInstallHelper();
            $result['guard'] = $writable && $this->mayChangeGuard();
            $result['tunnel'] = $can('wireguard/client/add_client/') && $can('wireguard/server/add_server/');
            $result['gateway'] = $can('routing/settings/search_gateway/') && $can('routing/settings/add_gateway/');
        }
        return $result;
    }

    private function withPermissions(array $result, bool $widget): array
    {
        if (!empty($result['ok'])) {
            $rights = $this->permissions($widget);
            $result['permissions'] = $rights;
            $result['can_operate'] = $rights['rotate'] && $rights['check'];
            if (!$widget) {
                $result['quantum_verifiable'] = $rights['installhelper'];
                $result['quantum_installable'] = !empty($result['quantum_installable']) && $rights['installhelper'];
            }
        }
        return $result;
    }

    public function dashboardAction()
    {
        return $this->withPermissions($this->dispatchRequest('dashboard', []), true);
    }

    public function indexAction()
    {
        return $this->withPermissions($this->dispatchRequest('index', []), false);
    }

    public function catalogAction($id = '')
    {
        return $this->dispatchRequest('catalog', ['id' => $id]);
    }

    public function historyAction($id)
    {
        return $this->dispatchRequest('history', ['id' => $id]);
    }

    public function jobAction($id)
    {
        return $this->dispatchRequest('job', ['job' => $id]);
    }

    public function auditAction()
    {
        return $this->dispatchRequest('audit');
    }

    public function previewAction()
    {
        return $this->dispatchRequest('preview');
    }
}
