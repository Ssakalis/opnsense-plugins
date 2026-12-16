<?php

// SPDX-License-Identifier: BSD-2-Clause
// Never load the host's config or invoke pfctl. The optional renderer comes from the CI checkout.
declare(strict_types=1);

namespace OPNsense\Core;

final class Config
{
    public static \SimpleXMLElement $fixture;

    public static function getInstance(): self
    {
        return new self();
    }

    public function object(): \SimpleXMLElement
    {
        return self::$fixture;
    }
}

namespace OPNsense\Firewall;

use OPNsense\Core\Config;

Config::$fixture = new \SimpleXMLElement(stream_get_contents(STDIN));
require __DIR__ . '/../src/etc/inc/plugins.inc.d/mullvadrotator.inc';

if (($argv[1] ?? '') === '--native') {
    $core = getenv('OPNSENSE_CORE') . '/src/opnsense/mvc/app/library/OPNsense/Firewall';
    foreach (['Util', 'Rule', 'FilterRule', 'Plugin'] as $name) {
        require "$core/$name.php";
    }
    // Only literal addresses and "any" are needed. Do not initialize the host's alias model.
    (new \ReflectionProperty(Rule::class, 'aliasMap'))->setValue(null, ['any' => 'any']);
    $fw = new Plugin();
    $interfaces = ['lan' => ['if' => 'igb1'], 'wan' => ['if' => 'igb0', 'gateway' => '198.51.100.1'],
        'opt1' => ['if' => 'igb2']];
    $fw->setInterfaceMapping($interfaces);
    // Register the user rule first, with no gateway mapping. The guard must still precede it.
    $fw->registerFilterRule(1, ['type' => 'pass', 'interface' => 'lan', 'direction' => 'in',
        'ipprotocol' => 'inet', 'gateway' => 'WG', 'from' => '192.0.2.10', 'to' => 'any']);
    mullvadrotator_firewall($fw);
    echo $fw->outputFilterRules();
} else {
    class Plugin
    {
        public array $rules = [];

        public function registerFilterRule(int $priority, array $rule): void
        {
            $this->rules[] = [$priority, $rule];
        }
    }

    $fw = new Plugin();
    mullvadrotator_firewall($fw);
    echo json_encode($fw->rules, JSON_THROW_ON_ERROR);
}
