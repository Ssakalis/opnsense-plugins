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

namespace OPNsense\Routing;

final class Gateways
{
    public function gatewaysIndexedByName(bool $disabled, bool $active): array
    {
        return [
            'WG_GW' => ['if' => 'wg1', 'ipprotocol' => 'inet', 'gateway' => '10.64.0.1'],
            'WRONG_FAMILY' => ['if' => 'wg1', 'ipprotocol' => 'inet6', 'gateway' => '10.64.0.1'],
            'IF_ONLY' => ['if' => 'wg1', 'ipprotocol' => 'inet', 'gateway_interface' => true],
        ];
    }
}

namespace OPNsense\Firewall;

use OPNsense\Core\Config;

Config::$fixture = new \SimpleXMLElement(stream_get_contents(STDIN));
require __DIR__ . '/../src/etc/inc/plugins.inc.d/mullvadrotator.inc';

if (($argv[1] ?? '') === '--native') {
    $core = getenv('OPNSENSE_CORE') . '/src/opnsense/mvc/app/library/OPNsense/Firewall';
    foreach (['Util', 'Rule', 'FilterRule', 'SNatRule', 'Plugin'] as $name) {
        require "$core/$name.php";
    }
    // Only literal addresses and "any" are needed. Do not initialize the host's alias model.
    (new \ReflectionProperty(Rule::class, 'aliasMap'))->setValue(null, ['any' => 'any']);
    $fw = new Plugin();
    $interfaces = ['lan' => ['if' => 'igb1'], 'wan' => ['if' => 'igb0', 'gateway' => '198.51.100.1'],
        'opt1' => ['if' => 'igb2']];
    $fw->setInterfaceMapping($interfaces);
    $fw->setGateways(new \OPNsense\Routing\Gateways());
    // The user's WG gateway has no mapping. Only the probe gateway WG_GW does.
    $fw->registerFilterRule(1, ['type' => 'pass', 'interface' => 'lan', 'direction' => 'in',
        'ipprotocol' => 'inet', 'gateway' => 'WG', 'from' => '192.0.2.10', 'to' => 'any']);
    mullvadrotator_firewall($fw, $argv[2]);
    echo $fw->outputNatRules(), $fw->outputFilterRules();
} else {
    class Plugin
    {
        public array $rules = [];

        public function getGateway(string $name): ?array
        {
            return $name === 'WG_GW' ? [
                'interface' => 'wg1', 'gateway' => '10.64.0.1', 'proto' => 'inet',
                'type' => 'gateway', 'logic' => 'route-to ( wg1 10.64.0.1 )',
            ] : null;
        }

        public function registerSourceNatRule(int $priority, array $rule): void
        {
            $this->rules[] = [$priority, $rule];
        }

        public function registerFilterRule(int $priority, array $rule): void
        {
            $this->rules[] = [$priority, $rule];
        }
    }

    $fw = new Plugin();
    mullvadrotator_firewall($fw, $argv[2]);
    echo json_encode($fw->rules, JSON_THROW_ON_ERROR);
}
