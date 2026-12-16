<?php

namespace OPNsense\MullvadRotator;

class IndexController extends \OPNsense\Base\IndexController
{
    protected function templateJSIncludes()
    {
        return array_merge(parent::templateJSIncludes(), [
            '/ui/js/mullvadrotator/common.js',
            '/ui/js/mullvadrotator/mullvad.js',
            '/ui/js/mullvadrotator/setup.js',
            '/ui/js/mullvadrotator/catalog.js',
            '/ui/js/mullvadrotator/routing.js',
            '/ui/js/mullvadrotator/index.js'
        ]);
    }

    public function indexAction()
    {
        $this->view->profileForm = $this->getForm('profile');
        $this->view->pick('OPNsense/MullvadRotator/index');
    }
}
