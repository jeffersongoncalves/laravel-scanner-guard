<?php

declare(strict_types=1);

use Illuminate\Foundation\Auth\User;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\ScannerGuardServiceProvider;
use JeffersonGoncalves\ScannerGuard\Topology;

beforeEach(function () {
    config(['scanner-guard.http.server.enabled' => true, 'scanner-guard.http.secret' => 'shared-secret']);
    (new ScannerGuardServiceProvider(app()))->packageBooted();
});

function fleet(): void
{
    normalize('app-01', [
        'host' => ['hostname' => 'app-01.internal', 'ips' => ['10.0.0.10'], 'role' => 'app', 'os' => 'Ubuntu 24.04.1 LTS'],
        'metrics' => ['cpu_pct' => 12, 'mem_pct' => 60, 'disk_pct' => 40, 'uptime_days' => 3],
        'services' => [
            ['name' => 'nginx', 'port' => 443, 'bind' => '0.0.0.0'],
            ['name' => 'nginx', 'port' => 80, 'bind' => '::'],
            ['name' => 'php-fpm8.3', 'port' => 9000, 'bind' => '0.0.0.0'],
            ['name' => 'redis-server', 'port' => 6379, 'bind' => '127.0.0.1'],
            ['name' => 'sshd', 'port' => 2222, 'bind' => '0.0.0.0'], // meant to be reached
            ['name' => 'memcached', 'port' => 11211, 'bind' => '0.0.0.0', 'firewall' => 'ufw: 10.0.0.30'], // ufw opens it to one IP
        ],
        'systems' => [
            ['domain' => 'shop.test', 'root' => '/home/forge/shop.test/public', 'stack' => 'laravel (php8.3)', 'aliases' => ['www.shop.test']],
            ['domain' => 'blog.test', 'root' => '/home/forge/blog.test/public', 'stack' => 'laravel (php8.3)'],
        ],
        'dependencies' => [
            ['from' => 'shop.test', 'to_ip' => '10.0.0.20', 'to_port' => 3306, 'kind' => 'mysql'],
            ['from' => 'blog.test', 'to_ip' => '10.0.0.20', 'to_port' => 3306, 'kind' => 'mysql'],
            ['from' => 'shop.test', 'to_ip' => '127.0.0.1', 'to_port' => 6379, 'kind' => 'redis'],
            ['from' => 'php-fpm8.3', 'to_ip' => '203.0.113.9', 'to_port' => 443, 'kind' => 'http'],
        ],
        'findings' => [
            ['id' => 'public-bind:php-fpm8.3:9000', 'severity' => 'high', 'title' => 'php-fpm listens on every address'],
            ['id' => 'tls-expiry:/ssl/shop', 'severity' => 'low', 'title' => 'TLS certificate expires in 10 days'],
        ],
    ]);

    normalize('db-01', [
        'host' => ['hostname' => 'db-01', 'ips' => ['10.0.0.20'], 'role' => 'db'],
        'services' => [['name' => 'mysqld', 'port' => 3306, 'bind' => '0.0.0.0', 'version' => '5.7.42']],
        'findings' => [
            ['id' => 'eol-mysql:5.7', 'severity' => 'high', 'title' => 'MySQL 5.7 is out of support'],
            ['id' => 'public-bind:mysqld:3306', 'severity' => 'critical', 'title' => 'mysqld listens on every address'],
        ],
    ]);
}

it('builds the fleet map', function () {
    fleet();

    $map = app(Topology::class)->build();

    expect($map['summary'])->toBe(['servers' => 2, 'systems' => 2, 'exposed_services' => 2, 'severe_findings' => 3]);

    $nodes = collect($map['nodes'])->keyBy('id');
    expect($nodes->keys()->sort()->values()->all())->toBe(['app-01', 'db-01', 'external:203.0.113.9'])
        ->and($nodes['app-01']['ip'])->toBe('10.0.0.10')
        ->and($nodes['app-01']['role'])->toBe('app')
        ->and($nodes['app-01']['status'])->toBe('online')
        ->and($nodes['app-01']['metrics']['disk_pct'])->toBe(40)
        ->and($nodes['app-01']['worst_severity'])->toBe('high')
        ->and($nodes['app-01']['services'])->toHaveCount(6)
        ->and(collect($nodes['app-01']['services'])->firstWhere('name', 'memcached')['firewall'])->toBe('ufw: 10.0.0.30')
        ->and(collect($nodes['app-01']['services'])->where('exposed', true)->pluck('name')->all())->toBe(['php-fpm8.3'])
        ->and($nodes['app-01']['systems'])->toHaveCount(2)
        ->and(collect($nodes['app-01']['systems'])->pluck('aliases', 'domain')->all())->toBe(['shop.test' => ['www.shop.test'], 'blog.test' => []])
        ->and($nodes['db-01']['worst_severity'])->toBe('critical')
        ->and($nodes['external:203.0.113.9'])->toMatchArray(['type' => 'external', 'ip' => '203.0.113.9', 'role' => 'external', 'services' => []]);

    expect(collect($map['edges'])->sortBy(fn ($e) => $e['to'].$e['port'])->values()->all())->toBe([
        ['from' => 'app-01', 'to' => 'app-01', 'kind' => 'redis', 'port' => 6379, 'systems_count' => 1, 'systems' => ['shop.test']],
        ['from' => 'app-01', 'to' => 'db-01', 'kind' => 'mysql', 'port' => 3306, 'systems_count' => 2, 'systems' => ['shop.test', 'blog.test']],
        ['from' => 'app-01', 'to' => 'external:203.0.113.9', 'kind' => 'http', 'port' => 443, 'systems_count' => 1, 'systems' => ['php-fpm8.3']],
    ]);

    expect(collect($map['findings'])->map(fn ($f) => $f['severity'].' '.$f['server'].' '.$f['key'])->all())->toBe([
        'critical db-01 public-bind:mysqld:3306',
        'high app-01 public-bind:php-fpm8.3:9000',
        'high db-01 eol-mysql:5.7',
        'low app-01 tls-expiry:/ssl/shop',
    ]);
});

it('marks a server stale after three intervals without a snapshot', function () {
    fleet();

    $this->travel(16)->minutes();

    $nodes = collect(app(Topology::class)->build()['nodes'])->keyBy('id');
    expect($nodes['app-01']['status'])->toBe('stale')
        ->and($nodes['app-01']['collected_at'])->not->toBeNull();
});

it('leaves out agents that never sent a snapshot', function () {
    ScannerGuardAgent::query()->create(['source' => 'old-agent', 'last_seen_at' => now()]);

    expect(app(Topology::class)->build())->toBe([
        'summary' => ['servers' => 0, 'systems' => 0, 'exposed_services' => 0, 'severe_findings' => 0],
        'nodes' => [],
        'edges' => [],
        'findings' => [],
        'resolved' => [],
    ]);
});

it('serves the map as JSON to signed-in users only', function () {
    fleet();

    $this->getJson('/scanner-guard/topology')->assertUnauthorized();

    $this->actingAs(new User)->getJson('/scanner-guard/topology')
        ->assertOk()
        ->assertJsonPath('summary.servers', 2)
        ->assertJsonCount(3, 'nodes')
        ->assertJsonPath('findings.0.severity', 'critical');
});

it('can take other middleware, or no route at all', function () {
    $this->refreshApplication();
    config(['scanner-guard.http.server.enabled' => true, 'scanner-guard.inventory.topology.middleware' => []]);
    (new ScannerGuardServiceProvider(app()))->packageBooted();
    app('router')->getRoutes()->refreshNameLookups();

    expect(app('router')->getRoutes()->getByName('scanner-guard.topology')?->gatherMiddleware())->toBe([]);

    $this->refreshApplication();
    config(['scanner-guard.http.server.enabled' => true, 'scanner-guard.inventory.topology.path' => null]);
    (new ScannerGuardServiceProvider(app()))->packageBooted();
    app('router')->getRoutes()->refreshNameLookups();

    expect(app('router')->getRoutes()->getByName('scanner-guard.topology'))->toBeNull();
});
