<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentDependency;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use JeffersonGoncalves\ScannerGuard\ScannerGuardServiceProvider;
use JeffersonGoncalves\ScannerGuard\Topology;

beforeEach(function () {
    config(['scanner-guard.http.server.enabled' => true, 'scanner-guard.http.secret' => 'shared-secret']);
    (new ScannerGuardServiceProvider(app()))->packageBooted();
});

function heartbeatFrom(string $remoteAddr, string $source = 'nat-01')
{
    $timestamp = (string) now()->timestamp;
    $body = json_encode(['source' => $source, 'version' => '2.14.0', 'rules' => [], 'active_bans' => 0, 'addresses' => ['10.0.0.5']], JSON_THROW_ON_ERROR);

    return test()->call('POST', '/scanner-guard/bans/heartbeat', [], [], [], [
        'REMOTE_ADDR' => $remoteAddr,
        'CONTENT_TYPE' => 'application/json',
        'HTTP_ACCEPT' => 'application/json',
        'HTTP_X_TIMESTAMP' => $timestamp,
        'HTTP_X_SIGNATURE' => app(ScannerGuard::class)->sign($timestamp, $body, 'shared-secret'),
    ], $body);
}

it('stores where the agent heartbeats come from as its public IP', function () {
    heartbeatFrom('203.0.113.7')->assertNoContent();

    $agent = ScannerGuardAgent::query()->sole();
    expect($agent->public_ip)->toBe('203.0.113.7')
        ->and($agent->addresses)->toBe(['10.0.0.5']);

    // It follows the agent when it moves.
    $this->travel(1)->minutes();
    heartbeatFrom('2001:0db8::0007')->assertNoContent();
    expect($agent->refresh()->public_ip)->toBe('2001:db8::7');
});

it('keeps the public IP set for the source over the shared NAT address', function () {
    // Before the overrides: every server got the NAT's address.
    foreach (['nat-01', 'nat-02', 'bad', 'unset'] as $source) {
        heartbeatFrom('203.0.113.7', $source)->assertNoContent();
    }
    config(['scanner-guard.inventory.public_ips' => ['nat-01' => '198.51.100.10', 'bad' => 'not-an-ip', 'unset' => null]]);

    $this->travel(1)->minutes();
    foreach (['nat-01', 'nat-02', 'bad', 'unset'] as $source) {
        heartbeatFrom('203.0.113.7', $source)->assertNoContent();
    }

    // An invalid or null entry clears the NAT's address instead of keeping it.
    expect(ScannerGuardAgent::query()->orderBy('source')->pluck('public_ip', 'source')->all())
        ->toBe(['bad' => null, 'nat-01' => '198.51.100.10', 'nat-02' => '203.0.113.7', 'unset' => null]);
});

it('keeps where the requests come from as the egress IP, next to the public one', function () {
    config(['scanner-guard.inventory.public_ips' => ['nat-01' => '198.51.100.10']]);

    heartbeatFrom('203.0.113.7')->assertNoContent();
    heartbeatFrom('203.0.113.7', 'nat-02')->assertNoContent();

    $agents = ScannerGuardAgent::query()->orderBy('source')->get()->keyBy('source');
    expect([$agents['nat-01']->public_ip, $agents['nat-01']->egress_ip])->toBe(['198.51.100.10', '203.0.113.7'])
        ->and([$agents['nat-02']->public_ip, $agents['nat-02']->egress_ip])->toBe(['203.0.113.7', '203.0.113.7']);

    // The map only lists servers that sent a snapshot.
    normalize('nat-01', ['host' => ['hostname' => 'nat-01', 'ips' => ['10.0.0.5']]]);
    $node = collect(app(Topology::class)->build()['nodes'])->firstWhere('id', 'nat-01');
    expect([$node['public_ip'], $node['egress_ip']])->toBe(['198.51.100.10', '203.0.113.7']);
});

it('takes several public IPs for a source, and resolves a dependency to any of them', function () {
    config(['scanner-guard.inventory.public_ips' => ['web-02' => ['198.51.100.11', 'bad', '2001:0db8::0012']]]);

    heartbeatFrom('203.0.113.7', 'web-02')->assertNoContent();
    normalize('web-02', ['host' => ['hostname' => 'web-02', 'ips' => ['10.0.0.6']]]);
    normalize('app-01', ['dependencies' => [['from' => 'shop.test', 'to_ip' => '2001:db8::12', 'to_port' => 443, 'kind' => 'http']]]);

    $web = ScannerGuardAgent::query()->where('source', 'web-02')->sole();
    expect([$web->public_ip, $web->egress_ip])->toBe(['198.51.100.11', '203.0.113.7'])
        ->and(ScannerGuardAgentDependency::query()->sole()->target_agent_id)->toBe($web->id);

    $node = collect(app(Topology::class)->build()['nodes'])->firstWhere('id', 'web-02');
    expect($node['public_ips'])->toBe(['198.51.100.11', '2001:db8::12']);
});

it('resolves dependencies that point to a server by its public IP', function () {
    heartbeatFrom('203.0.113.7', 'db-01')->assertNoContent();
    normalize('db-01', ['host' => ['hostname' => 'db-01', 'ips' => ['10.0.0.5']]]);
    normalize('app-01', ['dependencies' => [['from' => 'shop.test', 'to_ip' => '203.0.113.7', 'to_port' => 3306, 'kind' => 'mysql']]]);

    $db = ScannerGuardAgent::query()->where('source', 'db-01')->sole();
    expect(ScannerGuardAgentDependency::query()->sole()->target_agent_id)->toBe($db->id);

    $node = collect(app(Topology::class)->build()['nodes'])->firstWhere('id', 'db-01');
    expect($node['public_ip'])->toBe('203.0.113.7')
        ->and($node['ips'])->toBe(['10.0.0.5']);
});
