<?php

namespace OPNsense\MullvadRotator\Api;

class StatusController extends BridgeController
{
    public function dashboardAction()
    {
        $result = $this->dispatchRequest('dashboard', []);
        if (!empty($result['ok'])) {
            $acl = new \OPNsense\Core\ACL();
            $user = $this->getUserName();
            $result['can_operate'] = !$acl->hasPrivilege($user, 'user-config-readonly')
                && $acl->isPageAccessible($user, '/api/mullvadrotator/service/rotate')
                && $acl->isPageAccessible($user, '/api/mullvadrotator/service/check');
        }
        return $result;
    }

    public function indexAction()
    {
        return $this->dispatchRequest('index', []);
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
