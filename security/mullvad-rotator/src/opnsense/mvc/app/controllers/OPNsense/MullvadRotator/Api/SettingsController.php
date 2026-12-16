<?php

namespace OPNsense\MullvadRotator\Api;

class SettingsController extends BridgeController
{
    public function installhelperAction()
    {
        if (!$this->mayInstallHelper()) {
            $this->response->setStatusCode(403);
            return ['ok' => false, 'error' => 'forbidden'];
        }
        return $this->dispatchRequest('installhelper');
    }

    public function guardAction()
    {
        $acl = new \OPNsense\Core\ACL();
        $user = $this->getUserName();
        if (
            !$acl->isPageAccessible($user, '/api/firewall/filter/add_rule/') ||
            !$acl->isPageAccessible($user, '/api/firewall/filter/set_rule/') ||
            !$acl->isPageAccessible($user, '/api/firewall/source_nat/add_rule/') ||
            !$acl->isPageAccessible($user, '/api/firewall/filter/apply')
        ) {
            $this->response->setStatusCode(403);
            return ['ok' => false, 'error' => 'forbidden'];
        }
        return $this->dispatchRequest('guard');
    }

    public function notifytestAction()
    {
        return $this->dispatchRequest('notifytest');
    }

    public function saveAction()
    {
        return $this->dispatchRequest('save');
    }

    public function activateAction()
    {
        return $this->dispatchRequest('activate');
    }

    public function pauseAction()
    {
        return $this->dispatchRequest('pause');
    }

    public function resumeAction()
    {
        return $this->dispatchRequest('resume');
    }

    public function removeAction()
    {
        return $this->dispatchRequest('remove');
    }

    public function releaseAction()
    {
        return $this->dispatchRequest('release');
    }

    public function baselineAction()
    {
        return $this->dispatchRequest('baseline');
    }

    public function clearAction()
    {
        return $this->dispatchRequest('clear');
    }

    public function recordAction()
    {
        return $this->dispatchRequest('record');
    }
}
