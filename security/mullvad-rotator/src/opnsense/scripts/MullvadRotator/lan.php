<?php

// SPDX-License-Identifier: BSD-2-Clause
declare(strict_types=1);

use OPNsense\Core\Config;
use OPNsense\Core\Type;
use OPNsense\Firewall\Filter;

/** Match only the simple all-protocol LAN policy. Unknown non-empty options fail closed. */
function mullvadrotatorSimpleRule(object $rule, array $expected): bool
{
    $expected += [
        'enabled' => '1', 'statetype' => 'keep', 'quick' => '1', 'interfacenot' => '0',
        'received-on-not' => '0', 'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'any',
        'source_not' => '0', 'disablereplyto' => '0', 'allowopts' => '0', 'nosync' => '0',
        'nopfsync' => '0', 'tcpflags_any' => '0',
    ];
    $metadata = ['sort_order', 'prio_group', 'sequence', 'description', 'categories', 'audit', 'log'];
    foreach ($rule->iterateItems() as $key => $field) {
        if (in_array($key, $metadata, true)) {
            continue;
        }
        if ((string)$field !== ($expected[$key] ?? '')) {
            return false;
        }
        unset($expected[$key]);
    }
    return !$expected && $rule->getPriority() === 400000;
}

/** A duplicate UUID or an unmapped condition must not silently disappear in MVC. */
function mullvadrotatorStoredRule(SimpleXMLElement $rules, object $rule): SimpleXMLElement
{
    $uuid = $rule->getAttribute('uuid');
    if (!Type::isUUID($uuid)) {
        throw new RuntimeException('guard_scope');
    }
    $matches = $rules->xpath("rule[@uuid='$uuid']");
    if (count($matches) !== 1) {
        throw new RuntimeException('guard_scope');
    }
    $seen = [];
    foreach ($matches[0]->children() as $key => $field) {
        if (isset($seen[$key]) || !$rule->hasChild($key) || $field->count()) {
            throw new RuntimeException('guard_scope');
        }
        $seen[$key] = true;
    }
    return $matches[0];
}

/** Recheck the identities referenced by the proposed rule against the locked configuration. */
function mullvadrotatorLanBindings(SimpleXMLElement $root, array $guard, string $tag): void
{
    $lan = $guard['lan'] ?? '';
    $ip = $guard['sources'][0] ?? '';
    $plan = $guard['managed'] ?? [];
    $alias = $plan['alias'] ?? '';
    $local = $plan['local'] ?? '';
    $gateway = $plan['gateway'] ?? '';
    if (
        !preg_match('/^MV_NO_WAN_[A-F0-9]{12}$/D', $tag) || !is_string($ip) ||
        !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $guard['sources'] !== [$ip] ||
        !is_string($lan) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,31}$/D', $lan) ||
        !isset($root->interfaces->$lan->enable) || (string)$root->interfaces->$lan->enable === '0' ||
        !is_string($gateway) || !preg_match('/^[A-Za-z0-9_-]{1,32}$/D', $gateway) || $gateway === '0' ||
        $alias === $local
    ) {
        throw new RuntimeException('guard_scope');
    }
    foreach ([$alias, $local] as $name) {
        if (
            !is_string($name) || !preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,30}$/D', $name) ||
            strtolower($name) === 'any' || isset($root->interfaces->$name)
        ) {
            throw new RuntimeException('guard_scope');
        }
    }
    $gateways = $root->xpath("OPNsense/Gateways/gateway_item[name='$gateway']");
    $assigned = (string)($gateways[0]->interface ?? '');
    if (
        !is_string($plan['device'] ?? null) || !preg_match('/^wg[0-9]{1,5}$/D', $plan['device']) ||
        !filter_var($plan['next_hop'] ?? null, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
        count($gateways) !== 1 || (string)$gateways[0]->disabled === '1' || (string)$gateways[0]->defaultgw === '1' ||
        (string)$gateways[0]->ipprotocol !== 'inet' || (string)$gateways[0]->gateway !== $plan['next_hop'] ||
        $assigned === '' || $assigned === $lan || !isset($root->interfaces->$assigned->enable) ||
        (string)$root->interfaces->$assigned->enable === '0' ||
        (string)$root->interfaces->$assigned->if !== $plan['device']
    ) {
        throw new RuntimeException('guard_scope');
    }
    $hosts = $root->xpath("OPNsense/Firewall/Alias/aliases/alias[name='$alias']");
    $destinations = $root->xpath("OPNsense/Firewall/Alias/aliases/alias[name='$local']");
    if (
        count($hosts) !== 1 || (string)$hosts[0]->enabled !== '1' || (string)$hosts[0]->type !== 'host' ||
        (string)$hosts[0]->content !== $ip || count($destinations) !== 1 || (string)$destinations[0]->enabled !== '1' ||
        !in_array((string)$destinations[0]->type, ['host', 'network'], true) || (string)$destinations[0]->content === ''
    ) {
        throw new RuntimeException('guard_scope');
    }

    foreach ($root->xpath('filter/rule') as $legacy) {
        if (
            (!isset($legacy->disabled) || (string)$legacy->disabled === '0') && (string)$legacy->interface === $lan &&
            ((string)$legacy->gateway === $gateway ||
                ((string)$legacy->type === 'pass' && (string)$legacy->ipprotocol !== 'inet6' &&
                    (string)$legacy->destination->port === '53')) &&
            in_array((string)$legacy->source->address, [$ip, $ip . '/32', $alias], true)
        ) {
            throw new RuntimeException('guard_scope');
        }
    }
}

/**
 * Prepare one native pass edit and its adjacent fail-closed block. The caller holds the
 * Config lock and saves the returned changes together with the pinned guard, or neither.
 */
function mullvadrotatorPrepareLan(array $guard, string $tag): callable
{
    $root = Config::getInstance()->object();
    mullvadrotatorLanBindings($root, $guard, $tag);
    $firewall = $root->OPNsense->Firewall;
    $lan = $guard['lan'];
    $ip = $guard['sources'][0];
    ['alias' => $alias, 'local' => $local, 'gateway' => $gateway] = $guard['managed'];
    $model = new Filter();
    $slots = [];
    $pass = $block = null;
    $sources = [$ip, $ip . '/32', $alias];
    $targets = [['any', '0'], [$local, '1']];
    foreach ($model->rules->rule->iterateItems() as $rule) {
        if ((string)$rule->interface !== $lan) {
            continue;
        }
        $sequence = (string)$rule->sequence;
        if (!preg_match('/^[1-9][0-9]{0,5}$/D', $sequence)) {
            throw new RuntimeException('guard_scope');
        }
        $slots[(int)$sequence][] = $rule;
        if ((string)$rule->enabled !== '1' || !in_array((string)$rule->source_net, $sources, true)) {
            continue;
        }
        $dest = [(string)$rule->destination_net, (string)$rule->destination_not];
        $external = (string)$rule->ipprotocol !== 'inet6' && in_array($dest, $targets, true);
        // A separate DNS pass would require a dedicated fallback block.
        // Leave that native configuration untouched, even during gateway loss.
        $resolver = (string)$rule->ipprotocol !== 'inet6' &&
            in_array('53', explode(',', (string)$rule->destination_port), true);
        if ((string)$rule->action === 'pass' && ($external || $resolver || (string)$rule->gateway === $gateway)) {
            if ($pass !== null) {
                throw new RuntimeException('guard_scope');
            }
            $pass = $rule;
        } elseif (
            (string)$rule->action === 'block' && (string)$rule->ipprotocol === 'inet' &&
            (string)$rule->destination_net === $local && (string)$rule->destination_not === '1'
        ) {
            if ($block !== null) {
                throw new RuntimeException('guard_scope');
            }
            $block = $rule;
        }
    }
    $target = ['source_net' => $alias, 'destination_net' => $local, 'destination_not' => '1', 'tag' => $tag];
    if (
        !$pass || !in_array((string)$pass->tag, ['', $tag], true) ||
        !in_array([(string)$pass->destination_net, (string)$pass->destination_not], $targets, true) ||
        !mullvadrotatorSimpleRule($pass, [
            'interface' => $lan, 'action' => 'pass', 'gateway' => $gateway,
            'source_net' => (string)$pass->source_net, 'destination_net' => (string)$pass->destination_net,
            'destination_not' => (string)$pass->destination_not, 'tag' => (string)$pass->tag,
        ])
    ) {
        throw new RuntimeException('guard_scope');
    }
    $position = (int)(string)$pass->sequence;
    $next = $block ? (int)(string)$block->sequence : $position + 1;
    $blockFields = [
        'interface' => $lan, 'action' => 'block', 'source_net' => $alias,
        'destination_net' => $local, 'destination_not' => '1',
    ];
    if (
        count($slots[$position]) !== 1 || $next <= $position || $next > 999999 ||
        ($slots[$next] ?? []) !== ($block ? [$block] : []) ||
        ($block && !mullvadrotatorSimpleRule($block, $blockFields))
    ) {
        throw new RuntimeException('guard_scope');
    }
    foreach (array_keys($slots) as $number) {
        if ($number > $position && $number < $next) {
            throw new RuntimeException('guard_scope');
        }
    }
    $original = mullvadrotatorStoredRule($firewall->Filter->rules, $pass);
    if ($block) {
        mullvadrotatorStoredRule($firewall->Filter->rules, $block);
    }
    $changes = [];
    foreach ($target as $field => $value) {
        if ((string)$pass->$field !== $value) {
            $pass->$field = $value;
            $changes[$field] = $value;
        }
    }
    if (!$block) {
        $created = $model->rules->rule->add();
        $created->sequence = (string)$next;
        $created->description = 'Mullvad Rotator ' . $tag;
        foreach ($blockFields as $field => $value) {
            $created->$field = $value;
        }
        if (!mullvadrotatorSimpleRule($created, $blockFields)) {
            throw new RuntimeException('guard_scope');
        }
    } elseif (!$changes) {
        return static function (): void {};
    }
    if ($model->validate()) {
        throw new RuntimeException('guard_scope');
    }
    // Filter::serializeToConfig also rewrites unrelated rules and the legacy SNAT mode.
    // Import only the validated differences from the native serializer.
    $serialized = $model->toXML()->Firewall->Filter;
    $updated = mullvadrotatorStoredRule($serialized->rules, $pass);
    foreach ($changes as $field => $value) {
        if ((string)$updated->$field !== $value) {
            throw new RuntimeException('guard_scope');
        }
    }
    $new = isset($created) ? mullvadrotatorStoredRule($serialized->rules, $created) : null;
    $snapshot = hash('sha256', $firewall->asXML());
    return static function () use ($firewall, $snapshot, $changes, $original, $new, $serialized): void {
        if (hash('sha256', $firewall->asXML()) !== $snapshot) {
            throw new RuntimeException('guard_scope');
        }
        foreach ($changes as $field => $value) {
            $original->$field = $value;
        }
        if ($new !== null) {
            $rules = dom_import_simplexml($firewall->Filter->rules);
            $rules->appendChild($rules->ownerDocument->importNode(dom_import_simplexml($new), true));
        }
        $firewall->Filter['persisted_at'] = (string)$serialized['persisted_at'];
    };
}
