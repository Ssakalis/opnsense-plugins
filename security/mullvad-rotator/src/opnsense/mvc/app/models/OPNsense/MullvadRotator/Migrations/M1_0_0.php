<?php

namespace OPNsense\MullvadRotator\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\MullvadRotator\Rotator;

class M1_0_0 extends BaseModelMigration
{
    public function run($model)
    {
        if ($model instanceof Rotator) {
            foreach ($model->profiles->profile->iterateItems() as $row) {
                if ($row->revision->isEmpty()) {
                    $row->revision = bin2hex(random_bytes(16));
                    $row->paused = '1';
                }
            }
        }
    }
}
