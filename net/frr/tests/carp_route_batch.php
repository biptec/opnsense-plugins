<?php

require_once __DIR__ . '/../src/etc/inc/plugins.inc.d/frr.inc';

function check($expected, $actual)
{
    if ($expected !== $actual) {
        throw new RuntimeException('Unexpected CARP decision ' . var_export($actual, true));
    }
}

function shell_safe($format, $args)
{
    global $snapshot;
    return $snapshot;
}

function legacy_interfaces_details($device)
{
    global $role;
    return [$device => ['carp' => [['status' => $role]]]];
}

function is_linklocal($address)
{
    return str_starts_with($address, 'fe80:');
}

function is_ipaddrv6($address)
{
    return str_contains($address, ':');
}

function mwexecfm($format, $args)
{
    global $commands;
    $commands[] = [$format, $args];
    return 0;
}

$master = ['status' => 'MASTER'];
$backup = ['status' => 'BACKUP'];
check(null, frr_carp_endpoint_state([]));
check(null, frr_carp_endpoint_state([$master, $backup]));
check(null, frr_carp_endpoint_state([$master, ['status' => 'INIT']]));
check('MASTER', frr_carp_endpoint_state([$master, $master]));
check('BACKUP', frr_carp_endpoint_state([$backup]));

$snapshot = "destination: default\n    gateway: 192.0.2.1\n  interface: wan0\n";
check(null, frr_carp_route_snapshot('inet', '192.0.2.2'));
$snapshot = "destination: 192.0.2.0\n  interface: vlan17\n";
check(['interface' => 'vlan17', 'gateway' => ''], frr_carp_route_snapshot('inet', '192.0.2.2'));
$snapshot = "    gateway: fe80::1%vlan13\n  interface: vlan13\n";
check(['interface' => 'vlan13', 'gateway' => 'fe80::1%vlan13'], frr_carp_route_snapshot('inet6', '2001:db8::1'));

$snapshot = "destination: ::\n       mask: ::\n    gateway: fe80::1%wan0\n  interface: wan0\n";
check(null, frr_carp_route_snapshot('inet6', 'fe80::2%vlan17'));
check('fe80::2%vlan17', frr_carp_scoped_gateway('fe80::2', 'vlan17'));
check('fe80::2%vlan18', frr_carp_scoped_gateway('fe80::2%vlan18', 'vlan17'));
check('2001:db8::2', frr_carp_scoped_gateway('2001:db8::2', 'vlan17'));
check('192.0.2.2', frr_carp_scoped_gateway('192.0.2.2', 'vlan17'));

$commands = [];
$role = 'BACKUP';
$snapshot = "    gateway: fe80::1%vlan13\n  interface: vlan13\n      flags: <UP,GATEWAY,DONE,PROTO1>\n";
frr_carp_withdraw_linklocal('2001:db8::/48', 'vlan17');
check([], $commands);
$snapshot = "    gateway: fe80::2%vlan17\n  interface: vlan17\n      flags: <UP,GATEWAY,DONE,STATIC>\n";
$role = 'MASTER';
frr_carp_withdraw_linklocal('2001:db8::/48', 'vlan17');
check([], $commands);
$role = 'BACKUP';
frr_carp_withdraw_linklocal('2001:db8::/48', 'vlan17');
check([['/sbin/route delete -inet6 %s', ['2001:db8::/48']]], $commands);

$commands = [];
frr_carp_route_bind('inet', '192.0.2.9/32', 'fe80::1', 'vlan13');
check([['/sbin/route change -%s %s -inet6 %s', ['inet', '192.0.2.9/32', 'fe80::1%vlan13']]], $commands);
echo "CARP batch tests passed\n";
