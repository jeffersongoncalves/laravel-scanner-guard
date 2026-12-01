<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Queue;
use JeffersonGoncalves\ScannerGuard\Jobs\NormalizeAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use JeffersonGoncalves\ScannerGuard\ScannerGuardServiceProvider;

beforeEach(function () {
    config(['scanner-guard.http.server.enabled' => true, 'scanner-guard.http.secret' => 'shared-secret']);
    (new ScannerGuardServiceProvider(app()))->packageBooted();
    Queue::fake();
});

function postSnapshot(array $payload, string $secret = 'shared-secret', ?int $timestamp = null)
{
    $timestamp = (string) ($timestamp ?? now()->timestamp);
    $body = json_encode($payload, JSON_THROW_ON_ERROR);

    return test()->call('POST', '/scanner-guard/bans/snapshots', [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_ACCEPT' => 'application/json',
        'HTTP_X_TIMESTAMP' => $timestamp,
        'HTTP_X_SIGNATURE' => app(ScannerGuard::class)->sign($timestamp, $body, $secret),
    ], $body);
}

function snapshot(array $overrides = []): array
{
    return array_replace([
        'schema' => 'scanner-guard/snapshot@1',
        'source' => 'app-01',
        'agent' => ['name' => 'scanner-guard-agent', 'version' => '2.11.0'],
        'interval' => 300,
        'collected_at' => now()->toIso8601String(),
        'host' => ['hostname' => 'app-01', 'ips' => ['10.0.0.10'], 'role' => 'app', 'os' => 'Ubuntu 24.04.1 LTS', 'cpu_cores' => 4, 'mem_gb' => 7.7],
        'metrics' => ['cpu_pct' => 12.5, 'mem_pct' => 61, 'disk_pct' => 40, 'uptime_days' => 12],
        'services' => [['name' => 'nginx', 'port' => 443, 'bind' => '0.0.0.0', 'version' => '1.24.0', 'manager' => 'systemd']],
        'systems' => [['domain' => 'shop.test', 'root' => '/home/forge/shop.test/public', 'stack' => 'laravel']],
        'dependencies' => [['from' => 'shop.test', 'to_ip' => '10.0.0.20', 'to_port' => 3306, 'kind' => 'mysql', 'detected_by' => 'env']],
        'findings' => [['id' => 'disk-full:/', 'severity' => 'high', 'title' => 'Disk at 90%', 'evidence' => '/ 90%']],
    ], $overrides);
}

it('stores a signed snapshot, answers 202 and queues the normalizing', function () {
    $this->freezeSecond(); // compared to now() below: a second may tick during the request
    postSnapshot(snapshot())->assertStatus(202);

    $agent = ScannerGuardAgent::query()->sole();
    $stored = ScannerGuardAgentSnapshot::query()->sole();

    expect($agent->source)->toBe('app-01')
        ->and($agent->snapshot_interval)->toBe(300)
        ->and($agent->snapshot_at?->timestamp)->toBe(now()->timestamp)
        ->and($stored->agent_id)->toBe($agent->id)
        ->and($stored->schema)->toBe('scanner-guard/snapshot@1')
        ->and($stored->payload['services'][0]['name'])->toBe('nginx');

    Queue::assertPushed(NormalizeAgentSnapshot::class, fn ($job) => $job->snapshotId === $stored->id);
});

it('keeps only validated keys in the stored snapshot', function () {
    postSnapshot(snapshot(['password' => 'hunter2', 'host' => snapshot()['host'] + ['token' => 'abc']]))->assertStatus(202);

    $payload = json_encode(ScannerGuardAgentSnapshot::query()->sole()->payload);

    expect($payload)->not->toContain('hunter2')->not->toContain('abc');
});

it('keeps what a firewall lets reach a service', function () {
    postSnapshot(snapshot(['services' => [['name' => 'redis-server', 'port' => 6379, 'bind' => '0.0.0.0', 'firewall' => 'ufw: 10.166.121.41']]]))->assertStatus(202);

    expect(ScannerGuardAgentSnapshot::query()->sole()->payload['services'][0]['firewall'])->toBe('ufw: 10.166.121.41');
});

it('keeps the aliases of a site, null included', function () {
    postSnapshot(snapshot(['systems' => [
        ['domain' => 'shop.test', 'root' => '/srv/shop', 'stack' => 'laravel', 'aliases' => ['www.shop.test', '*.shop.test']],
        ['domain' => 'api.shop.test', 'root' => '', 'stack' => 'proxy', 'aliases' => null],
    ]]))->assertStatus(202);

    $systems = ScannerGuardAgentSnapshot::query()->sole()->payload['systems'];
    expect($systems[0]['aliases'])->toBe(['www.shop.test', '*.shop.test'])
        ->and($systems[1])->toHaveKey('aliases')
        ->and($systems[1]['aliases'])->toBeNull();
});

it('rejects bad signatures, other sources secrets and replays', function () {
    postSnapshot(snapshot(), 'wrong')->assertForbidden();
    postSnapshot(snapshot(), timestamp: now()->subMinutes(10)->timestamp)->assertForbidden();

    config(['scanner-guard.http.secrets' => ['app-01' => 'own-secret']]);
    postSnapshot(snapshot())->assertForbidden();

    $timestamp = now()->timestamp;
    postSnapshot(snapshot(), 'own-secret', $timestamp)->assertStatus(202);
    postSnapshot(snapshot(), 'own-secret', $timestamp)->assertStatus(409);

    expect(ScannerGuardAgentSnapshot::query()->count())->toBe(1);
});

it('rejects an unknown schema', function () {
    postSnapshot(snapshot(['schema' => 'scanner-guard/snapshot@99']))->assertUnprocessable()->assertJsonValidationErrors('schema');
    postSnapshot(snapshot(['schema' => null]))->assertUnprocessable()->assertJsonValidationErrors('schema');

    expect(ScannerGuardAgentSnapshot::query()->count())->toBe(0);
    Queue::assertNothingPushed();
});

it('rejects a snapshot older than the last one of the same server, not of another', function () {
    postSnapshot(snapshot())->assertStatus(202);

    $this->travel(1)->minutes();
    postSnapshot(snapshot(['collected_at' => now()->subMinutes(2)->toIso8601String()]))
        ->assertUnprocessable()
        ->assertJsonValidationErrors('collected_at');

    // Another server has its own clock of snapshots.
    postSnapshot(snapshot(['source' => 'db-01', 'collected_at' => now()->subMinutes(2)->toIso8601String()]))->assertStatus(202);

    expect(ScannerGuardAgentSnapshot::query()->count())->toBe(2);
});

it('compares collected_at across timezones', function () {
    postSnapshot(snapshot(['collected_at' => now()->setTimezone('America/Sao_Paulo')->toIso8601String()]))->assertStatus(202);

    // The same instant written in UTC is not older.
    postSnapshot(snapshot(['collected_at' => now()->utc()->toIso8601String()]))->assertStatus(202);

    // One second earlier, in yet another timezone, is.
    postSnapshot(snapshot(['collected_at' => now()->subSecond()->setTimezone('Asia/Tokyo')->toIso8601String()]))->assertUnprocessable();
});

it('takes the same snapshot again as one row (a retry after a lost answer)', function () {
    $payload = snapshot();

    postSnapshot($payload)->assertStatus(202);
    $this->travel(5)->seconds(); // a fresh signature, as the agent's retry
    postSnapshot($payload)->assertStatus(202);

    expect(ScannerGuardAgentSnapshot::query()->count())->toBe(1);
    Queue::assertPushed(NormalizeAgentSnapshot::class, 2);
});

it('refuses a collected_at ahead of this clock', function () {
    postSnapshot(snapshot(['collected_at' => now()->addHour()->toIso8601String()]))->assertUnprocessable()->assertJsonValidationErrors('collected_at');
});

it('requires every list, even empty, and validates the items', function () {
    $payload = snapshot();
    unset($payload['services']);
    postSnapshot($payload)->assertUnprocessable()->assertJsonValidationErrors('services');

    postSnapshot(snapshot(['services' => [], 'systems' => [], 'dependencies' => [], 'findings' => []]))->assertStatus(202);

    $this->travel(1)->seconds();
    postSnapshot(snapshot(['findings' => [['id' => 'x', 'severity' => 'urgent', 'title' => 'x']]]))->assertJsonValidationErrors('findings.0.severity');
    postSnapshot(snapshot(['findings' => [['id' => 'x', 'severity' => 'low', 'title' => 'a'], ['id' => 'x', 'severity' => 'low', 'title' => 'b']]]))->assertJsonValidationErrors('findings.0.id');
    postSnapshot(snapshot(['services' => [['name' => 'redis', 'bind' => 'everywhere']]]))->assertJsonValidationErrors('services.0.bind');
    postSnapshot(snapshot(['dependencies' => [['from' => 'x', 'to_ip' => '10.0.0.1', 'to_port' => 70000]]]))->assertJsonValidationErrors('dependencies.0.to_port');
    postSnapshot(snapshot(['host' => ['hostname' => 'x', 'ips' => ['nope']]]))->assertJsonValidationErrors('host.ips.0');
    postSnapshot(snapshot(['host' => ['hostname' => 'x', 'ips' => [], 'role' => 'App Server']]))->assertJsonValidationErrors('host.role');
});

it('creates the agent when it sent no heartbeat yet, and keeps the heartbeat columns', function () {
    $this->freezeSecond();
    ScannerGuardAgent::query()->create(['source' => 'app-01', 'version' => '2.10.0', 'active_bans' => 7, 'last_seen_at' => now()->subHour()]);

    postSnapshot(snapshot())->assertStatus(202);
    postSnapshot(snapshot(['source' => 'new-01']))->assertStatus(202);

    $agent = ScannerGuardAgent::query()->where('source', 'app-01')->sole();
    expect(ScannerGuardAgent::query()->count())->toBe(2)
        ->and($agent->active_bans)->toBe(7)
        ->and($agent->last_seen_at->timestamp)->toBe(now()->timestamp);
});

it('counts a server as stale after three intervals without a snapshot', function () {
    $this->freezeSecond(); // the boundary is exact: no request time may slip in
    postSnapshot(snapshot(['interval' => 60]))->assertStatus(202);
    $agent = ScannerGuardAgent::query()->sole();

    $this->travel(179)->seconds();
    expect($agent->isInventoryStale())->toBeFalse();

    $this->travel(2)->seconds();
    expect($agent->isInventoryStale())->toBeTrue()
        ->and((new ScannerGuardAgent)->isInventoryStale())->toBeFalse(); // never sent one
});

it('prunes snapshots past their retention, not the agent', function () {
    postSnapshot(snapshot())->assertStatus(202);

    $this->travel(8)->days();
    postSnapshot(snapshot())->assertStatus(202);

    Artisan::call('scanner-guard:aggregate-and-prune');

    expect(ScannerGuardAgentSnapshot::query()->count())->toBe(1)
        ->and(ScannerGuardAgent::query()->count())->toBe(1);
});

it('deletes the inventory with its agent', function () {
    postSnapshot(snapshot())->assertStatus(202);

    ScannerGuardAgent::query()->sole()->delete();

    expect(ScannerGuardAgentSnapshot::query()->count())->toBe(0);
});
