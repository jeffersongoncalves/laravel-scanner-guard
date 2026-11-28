<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Topology;

it('stores tags one way and trims the group', function () {
    $agent = ScannerGuardAgent::query()->create([
        'source' => 'app-01', 'last_seen_at' => now(),
        'group' => '  Production ', 'tags' => ['Forge', ' legacy ', 'forge', ''],
    ]);

    expect($agent->refresh()->group)->toBe('Production')
        ->and($agent->tags)->toBe(['forge', 'legacy']);

    $agent->update(['group' => '  ', 'tags' => []]);
    expect($agent->refresh()->group)->toBeNull()
        ->and($agent->tags)->toBeNull();
});

it('lists every tag and filters agents by one', function () {
    ScannerGuardAgent::query()->create(['source' => 'a', 'last_seen_at' => now(), 'tags' => ['forge', 'php8']]);
    ScannerGuardAgent::query()->create(['source' => 'b', 'last_seen_at' => now(), 'tags' => ['legacy', 'forge']]);
    ScannerGuardAgent::query()->create(['source' => 'c', 'last_seen_at' => now()]);

    expect(ScannerGuardAgent::allTags())->toBe(['forge', 'legacy', 'php8'])
        ->and(ScannerGuardAgent::query()->withTag('Forge')->orderBy('source')->pluck('source')->all())->toBe(['a', 'b'])
        ->and(ScannerGuardAgent::query()->withTag('legacy')->pluck('source')->all())->toBe(['b']);
});

it('narrows the map to a group or a tag, naming the servers left out', function () {
    normalize('app-01', ['host' => ['hostname' => 'app-01', 'ips' => ['10.0.0.10']], 'dependencies' => [['from' => 'shop.test', 'to_ip' => '10.0.0.20', 'to_port' => 3306, 'kind' => 'mysql']]]);
    normalize('db-01', ['host' => ['hostname' => 'db-01', 'ips' => ['10.0.0.20']]]);
    ScannerGuardAgent::query()->where('source', 'app-01')->sole()->update(['group' => 'shop', 'tags' => ['forge']]);
    ScannerGuardAgent::query()->where('source', 'db-01')->sole()->update(['group' => 'data']);

    $map = app(Topology::class)->build(group: 'shop');
    $nodes = collect($map['nodes'])->keyBy('id');

    expect($map['summary']['servers'])->toBe(1)
        ->and($nodes->keys()->all())->toBe(['app-01', 'db-01'])
        ->and($nodes['app-01'])->toMatchArray(['type' => 'server', 'group' => 'shop', 'tags' => ['forge']])
        ->and($nodes['db-01'])->toMatchArray(['type' => 'filtered', 'hostname' => 'db-01'])
        ->and($map['edges'][0])->toMatchArray(['from' => 'app-01', 'to' => 'db-01']);

    expect(app(Topology::class)->build(tag: 'forge')['summary']['servers'])->toBe(1)
        ->and(app(Topology::class)->build(tag: 'none')['summary']['servers'])->toBe(0)
        ->and(app(Topology::class)->build()['summary']['servers'])->toBe(2);
});
