<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Jobs\NormalizeAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentDependency;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFinding;

/** @return array<string, mixed> */
function inventoryOf(string $source): array
{
    $agent = ScannerGuardAgent::query()->where('source', $source)->sole();
    $strip = fn ($rows) => $rows->map(fn ($m) => collect($m->getAttributes())->except(['id'])->all())->sortBy(fn ($r) => json_encode($r))->values()->all();

    return [
        'agent' => collect($agent->only(['hostname', 'role', 'os', 'cpu_cores', 'mem_gb', 'metrics']))->all() + ['inventory_at' => (string) $agent->inventory_at],
        'ips' => $strip($agent->ips()->get()),
        'services' => $strip($agent->services()->get()),
        'systems' => $strip($agent->systems()->get()),
        'dependencies' => $strip($agent->dependencies()->get()),
        'findings' => $strip($agent->findings()->get()),
    ];
}

function app01(): array
{
    return [
        'host' => ['hostname' => 'app-01.internal', 'ips' => ['10.0.0.10', '2001:0db8::0001'], 'role' => 'app', 'os' => 'Ubuntu 24.04.1 LTS', 'cpu_cores' => 4, 'mem_gb' => 7.75],
        'metrics' => ['cpu_pct' => 12.5, 'mem_pct' => 61, 'disk_pct' => 40, 'uptime_days' => 12],
        'services' => [
            ['name' => 'nginx', 'port' => 443, 'bind' => '0.0.0.0', 'version' => '1.24.0', 'manager' => 'systemd'],
            ['name' => 'redis', 'protocol' => 'tcp', 'port' => 6379, 'bind' => '0.0.0.0', 'version' => '7.0.15', 'manager' => 'systemd'],
        ],
        'systems' => [
            ['domain' => 'shop.test', 'root' => '/home/forge/shop.test/public', 'stack' => 'laravel'],
            ['domain' => null, 'root' => '/home/forge/shop.test', 'stack' => 'horizon'],
        ],
        'dependencies' => [
            ['from' => 'shop.test', 'to_ip' => '10.0.0.20', 'to_port' => 3306, 'kind' => 'mysql', 'detected_by' => 'env'],
            ['from' => 'shop.test', 'to_ip' => '127.0.0.1', 'to_port' => 6379, 'kind' => 'redis', 'detected_by' => 'env'],
            ['from' => 'shop.test', 'to_ip' => '203.0.113.9', 'to_port' => 443, 'kind' => 'http', 'detected_by' => 'ss'],
        ],
        'findings' => [
            ['id' => 'public-bind:redis:6379', 'severity' => 'critical', 'title' => 'Redis listens on 0.0.0.0', 'evidence' => '0.0.0.0:6379'],
        ],
    ];
}

it('normalizes a snapshot into the server inventory', function () {
    normalize('app-01', app01(), '2026-11-28 10:00:00');

    $agent = ScannerGuardAgent::query()->sole();

    expect($agent->hostname)->toBe('app-01.internal')
        ->and($agent->role)->toBe('app')
        ->and($agent->os)->toBe('Ubuntu 24.04.1 LTS')
        ->and($agent->cpu_cores)->toBe(4)
        ->and($agent->mem_gb)->toBe('7.75')
        ->and($agent->metrics['disk_pct'])->toBe(40)
        ->and($agent->inventory_at?->toDateTimeString())->toBe('2026-11-28 10:00:00')
        ->and($agent->ips()->pluck('ip')->sort()->values()->all())->toBe(['10.0.0.10', '2001:db8::1'])
        ->and($agent->services()->count())->toBe(2)
        ->and($agent->services()->where('name', 'redis')->sole()->isExposed())->toBeTrue()
        ->and($agent->services()->where('name', 'nginx')->sole()->isExposed())->toBeFalse()
        ->and($agent->systems()->count())->toBe(2)
        ->and($agent->dependencies()->count())->toBe(3)
        ->and($agent->findings()->sole()->first_seen_at->toDateTimeString())->toBe('2026-11-28 10:00:00');
});

it('never stores the findings set to be ignored, for one server or all', function () {
    config(['scanner-guard.inventory.ignore_findings' => [
        'db-01' => ['public-bind:mysqld:3306'],
        '*' => ['eol-os:*'],
    ]]);
    $findings = ['findings' => [
        ['id' => 'public-bind:mysqld:3306', 'severity' => 'critical', 'title' => 'MySQL on every address'],
        ['id' => 'eol-os:ubuntu-18.04', 'severity' => 'high', 'title' => 'Ubuntu 18.04'],
        ['id' => 'disk:/', 'severity' => 'high', 'title' => 'Disk 90% full'],
    ]];

    normalize('db-01', $findings);
    normalize('db-02', $findings);

    $keys = fn (string $source): array => ScannerGuardAgent::query()->where('source', $source)->sole()->findings()->orderBy('key')->pluck('key')->all();
    expect($keys('db-01'))->toBe(['disk:/'])
        ->and($keys('db-02'))->toBe(['disk:/', 'public-bind:mysqld:3306']);
});

it('is idempotent: the same snapshot again gives the same rows', function () {
    $snapshot = normalize('app-01', app01());
    $before = inventoryOf('app-01');

    NormalizeAgentSnapshot::dispatchSync($snapshot->id);
    NormalizeAgentSnapshot::dispatchSync($snapshot->id);

    expect(inventoryOf('app-01'))->toBe($before);
});

it('replaces the whole state of the server, and only of that server', function () {
    normalize('app-01', app01(), '2026-11-28 10:00:00');
    normalize('db-01', ['services' => [['name' => 'mysql', 'port' => 3306, 'bind' => '10.0.0.20']]], '2026-11-28 10:00:00');

    normalize('app-01', [
        'host' => ['hostname' => 'app-01', 'ips' => ['10.0.0.11'], 'role' => 'worker'],
        'services' => [['name' => 'supervisord', 'port' => null]],
        'systems' => [],
        'dependencies' => [],
        'findings' => [],
    ], '2026-11-28 10:05:00');

    $agent = ScannerGuardAgent::query()->where('source', 'app-01')->sole();

    expect($agent->role)->toBe('worker')
        ->and($agent->cpu_cores)->toBeNull()
        ->and($agent->ips()->pluck('ip')->all())->toBe(['10.0.0.11'])
        ->and($agent->services()->pluck('name')->all())->toBe(['supervisord'])
        ->and($agent->systems()->count())->toBe(0)
        ->and($agent->dependencies()->count())->toBe(0)
        ->and($agent->findings()->count())->toBe(0)
        ->and(ScannerGuardAgent::query()->where('source', 'db-01')->sole()->services()->pluck('name')->all())->toBe(['mysql']);
});

it('skips a snapshot older than the one the inventory comes from', function () {
    $old = normalize('app-01', app01(), '2026-11-28 10:00:00');
    normalize('app-01', ['host' => ['hostname' => 'app-01', 'ips' => [], 'role' => 'db']], '2026-11-28 10:05:00');

    // The older job ran late (another worker).
    NormalizeAgentSnapshot::dispatchSync($old->id);

    expect(ScannerGuardAgent::query()->sole()->role)->toBe('db')
        ->and(ScannerGuardAgent::query()->sole()->services()->count())->toBe(0);
});

it('keeps when a finding first showed up while it keeps showing up', function () {
    $finding = app01()['findings'][0];

    normalize('app-01', ['findings' => [$finding]], '2026-11-28 10:00:00');
    normalize('app-01', ['findings' => [$finding, ['id' => 'disk:/', 'severity' => 'high', 'title' => 'Disk at 90%']]], '2026-11-28 10:05:00');

    $seen = ScannerGuardAgentFinding::query()->pluck('first_seen_at', 'key')->map(fn ($at) => $at->toDateTimeString())->all();
    expect($seen)->toBe(['public-bind:redis:6379' => '2026-11-28 10:00:00', 'disk:/' => '2026-11-28 10:05:00']);

    // Gone, then back: a new finding.
    normalize('app-01', ['findings' => []], '2026-11-28 10:10:00');
    normalize('app-01', ['findings' => [$finding]], '2026-11-28 10:15:00');

    expect(ScannerGuardAgentFinding::query()->sole()->first_seen_at->toDateTimeString())->toBe('2026-11-28 10:15:00');
});

it('resolves dependency targets whatever order the servers arrive in', function (array $order) {
    $snapshots = [
        'app-01' => app01(),
        'db-01' => ['host' => ['hostname' => 'db-01', 'ips' => ['10.0.0.20'], 'role' => 'db']],
        'worker-01' => [
            'host' => ['hostname' => 'worker-01', 'ips' => ['10.0.0.30'], 'role' => 'worker'],
            'dependencies' => [
                ['from' => 'horizon', 'to_ip' => '10.0.0.20', 'to_port' => 3306, 'kind' => 'mysql'],
                ['from' => 'horizon', 'to_ip' => '10.0.0.10', 'to_port' => 6379, 'kind' => 'redis'],
            ],
        ],
    ];

    foreach ($order as $source) {
        normalize($source, $snapshots[$source]);
    }

    $id = fn (string $source) => ScannerGuardAgent::query()->where('source', $source)->value('id');
    $targets = ScannerGuardAgentDependency::query()->get()
        ->mapWithKeys(fn ($d) => [ScannerGuardAgent::query()->find($d->agent_id)->source.' '.$d->to_ip => $d->target_agent_id])
        ->sortKeys()
        ->all();

    expect($targets)->toBe([
        'app-01 10.0.0.20' => $id('db-01'),
        'app-01 127.0.0.1' => $id('app-01'), // loopback is the server itself
        'app-01 203.0.113.9' => null,        // outside the fleet: external
        'worker-01 10.0.0.10' => $id('app-01'),
        'worker-01 10.0.0.20' => $id('db-01'),
    ]);
})->with([
    'db first' => [['db-01', 'app-01', 'worker-01']],
    'db last' => [['app-01', 'worker-01', 'db-01']],
    'db in between' => [['worker-01', 'db-01', 'app-01']],
]);

it('lets go of a target when its server stops reporting the IP', function () {
    normalize('db-01', ['host' => ['hostname' => 'db-01', 'ips' => ['10.0.0.20']]]);
    normalize('app-01', ['dependencies' => [['from' => 'shop.test', 'to_ip' => '10.0.0.20', 'to_port' => 3306]]]);

    expect(ScannerGuardAgentDependency::query()->sole()->target_agent_id)->not->toBeNull();

    $this->travel(5)->minutes();
    normalize('db-01', ['host' => ['hostname' => 'db-01', 'ips' => ['10.0.0.21']]]);

    expect(ScannerGuardAgentDependency::query()->sole()->target_agent_id)->toBeNull();
});

it('leaves an IP several servers report unresolved, unless it is the server itself', function () {
    // The same private address in two networks.
    normalize('a', ['host' => ['hostname' => 'a', 'ips' => ['10.0.0.5']], 'dependencies' => [['from' => 'x', 'to_ip' => '10.0.0.5', 'to_port' => 6379]]]);
    normalize('b', ['host' => ['hostname' => 'b', 'ips' => ['10.0.0.5']]]);
    normalize('c', ['dependencies' => [['from' => 'y', 'to_ip' => '10.0.0.5', 'to_port' => 6379]]]);

    $target = fn (string $source) => ScannerGuardAgentDependency::query()
        ->where('agent_id', ScannerGuardAgent::query()->where('source', $source)->value('id'))->sole()->target_agent_id;

    expect($target('a'))->toBe(ScannerGuardAgent::query()->where('source', 'a')->value('id'))
        ->and($target('c'))->toBeNull();
});

it('keeps finding ids that differ only by case apart (two mounts)', function () {
    normalize('app-01', ['findings' => [
        ['id' => 'disk:/Data', 'severity' => 'high', 'title' => 'Disk /Data at 90%'],
        ['id' => 'disk:/data', 'severity' => 'high', 'title' => 'Disk /data at 91%'],
    ]]);

    expect(ScannerGuardAgentFinding::query()->orderBy('title')->pluck('key')->all())->toBe(['disk:/Data', 'disk:/data']);
});

it('does nothing for a snapshot pruned before the job ran', function () {
    NormalizeAgentSnapshot::dispatchSync(999);

    expect(ScannerGuardAgent::query()->count())->toBe(0);
});
