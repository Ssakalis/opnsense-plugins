<?php

namespace OPNsense\MullvadRotator\Api;

class ServiceController extends BridgeController
{
    public function rotateAction()
    {
        return $this->dispatchRequest('rotate');
    }

    public function manualAction()
    {
        return $this->dispatchRequest('manual');
    }

    public function reassignAction()
    {
        return $this->dispatchRequest('reassign');
    }

    public function restoreAction()
    {
        return $this->dispatchRequest('restore');
    }

    public function checkAction()
    {
        return $this->dispatchRequest('check');
    }

    public function measureAction()
    {
        return $this->dispatchRequest('measure');
    }

    public function refreshAction()
    {
        return $this->dispatchRequest('refresh');
    }
}
