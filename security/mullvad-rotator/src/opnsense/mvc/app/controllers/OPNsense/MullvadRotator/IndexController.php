<?php

namespace OPNsense\MullvadRotator;

class IndexController extends \OPNsense\Base\IndexController
{
    protected function templateJSIncludes()
    {
        // CE's cache_safe() only changes when the core front controller changes.
        $files = parent::templateJSIncludes();
        $directory = dirname(__DIR__, 5) . '/www/js/mullvadrotator';
        foreach (['common', 'mullvad', 'setup', 'catalog', 'routing', 'index'] as $name) {
            $digest = substr(hash_file('sha256', "$directory/$name.js"), 0, 16);
            $files[] = "/ui/js/mullvadrotator/$name.js?mvr=$digest";
        }
        return $files;
    }

    public function indexAction()
    {
        $this->view->profileForm = $this->getForm('profile');
        $this->view->pick('OPNsense/MullvadRotator/index');
    }
}
