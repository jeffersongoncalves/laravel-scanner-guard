<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use JeffersonGoncalves\ScannerGuard\Events\AgentFindingOpened;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFinding;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFindingHistory;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardFindingMute;
use JeffersonGoncalves\ScannerGuard\Topology;

function finding(string $id, string $severity = 'critical'): array
{
    return ['id' => $id, 'severity' => $severity, 'title' => "{$id} found"];
}

it('keeps when each finding showed up and went away, and alerts only the new ones', function () {
    Event::fake([AgentFindingOpened::class]);
    Http::fake();
    config(['scanner-guard.inventory.alerts.webhook' => 'https://discord.test/hook']);

    // What the server had when it started reporting isn't news.
    normalize('db-01', ['findings' => [finding('public-bind:mysqld:3306'), finding('tls-expiry:/a', 'low')]], '2026-11-01 10:00:00');
    Event::assertNotDispatched(AgentFindingOpened::class);

    // Again: nothing new. Then the mysqld one is fixed and Redis shows up.
    normalize('db-01', ['findings' => [finding('public-bind:mysqld:3306'), finding('tls-expiry:/a', 'low')]], '2026-11-01 10:05:00');
    normalize('db-01', ['findings' => [finding('public-bind:redis-server:6379'), finding('tls-expiry:/a', 'low'), finding('eol-php:7.4', 'low')]], '2026-11-01 10:10:00');

    Event::assertDispatchedTimes(AgentFindingOpened::class, 2);
    Event::assertDispatched(AgentFindingOpened::class, fn (AgentFindingOpened $e): bool => $e->finding->key === 'public-bind:redis-server:6379' && $e->agent->source === 'db-01');

    // Only the critical one is posted, Discord and Slack read it.
    Http::assertSentCount(1);
    Http::assertSent(fn (Request $r): bool => $r->url() === 'https://discord.test/hook'
        && $r['content'] === 'CRITICAL · db-01: public-bind:redis-server:6379 found [public-bind:redis-server:6379]'
        && $r['text'] === $r['content']);

    $history = ScannerGuardAgentFindingHistory::query()->orderBy('id')->get()->keyBy('key');
    expect($history)->toHaveCount(4)
        ->and($history['public-bind:mysqld:3306']->closed_at?->toDateTimeString())->toBe('2026-11-01 10:10:00')
        ->and($history['tls-expiry:/a']->closed_at)->toBeNull()
        ->and($history['public-bind:redis-server:6379']->opened_at->toDateTimeString())->toBe('2026-11-01 10:10:00');

    $this->travelTo('2026-11-02 00:00:00');
    expect(collect(app(Topology::class)->build()['resolved'])->map(fn (array $r): string => $r['server'].' '.$r['key'])->all())
        ->toBe(['db-01 public-bind:mysqld:3306']);
});

it('mutes a finding from the panel until it expires, then brings it back as news', function () {
    Event::fake([AgentFindingOpened::class]);
    $this->travelTo('2026-11-01 10:00:00');

    normalize('db-01', ['findings' => [finding('eol-mysql:5.7', 'high')]]);
    ScannerGuardFindingMute::query()->create(['source' => 'db-01', 'pattern' => 'eol-mysql:*', 'reason' => 'upgrade in Q1', 'muted_by' => 'ops', 'expires_at' => '2026-11-10 00:00:00']);
    ScannerGuardFindingMute::query()->create(['source' => 'other', 'pattern' => '*']);

    $this->travelTo('2026-11-01 10:05:00');
    normalize('db-01', ['findings' => [finding('eol-mysql:5.7', 'high')]]);
    expect(ScannerGuardAgentFinding::query()->count())->toBe(0)
        ->and(ScannerGuardAgentFindingHistory::query()->sole()->closed_at)->not->toBeNull();

    $this->travelTo('2026-11-10 00:05:00');
    normalize('db-01', ['findings' => [finding('eol-mysql:5.7', 'high')]]);
    expect(ScannerGuardAgentFinding::query()->sole()->key)->toBe('eol-mysql:5.7');
    Event::assertDispatchedTimes(AgentFindingOpened::class, 1);
});

it('mutes a finding on every server', function () {
    ScannerGuardFindingMute::query()->create(['source' => ScannerGuardFindingMute::EVERY_SERVER, 'pattern' => 'eol-php:*']);

    normalize('app-01', ['findings' => [finding('eol-php:7.4', 'high'), finding('public-bind:redis-server:6379')]]);

    expect(ScannerGuardAgentFinding::query()->pluck('key')->all())->toBe(['public-bind:redis-server:6379']);
});

it('takes the public IPs set in the panel over the config', function () {
    config(['scanner-guard.inventory.public_ips' => ['web-02' => '198.51.100.11']]);
    normalize('web-02', ['host' => ['hostname' => 'web-02', 'ips' => ['10.0.0.6']]]);
    ScannerGuardAgent::query()->where('source', 'web-02')->update(['public_ips' => json_encode(['203.0.113.5', 'bad', '2001:0db8::5'])]);
    normalize('app-01', ['dependencies' => [['from' => 'shop.test', 'to_ip' => '2001:db8::5', 'to_port' => 443, 'kind' => 'http']]]);

    $node = collect(app(Topology::class)->build()['nodes'])->firstWhere('id', 'web-02');
    expect($node['public_ips'])->toBe(['203.0.113.5', '2001:db8::5'])
        ->and(collect(app(Topology::class)->build()['edges'])->sole()['to'])->toBe('web-02');
});

it('never fails a snapshot when the webhook does', function () {
    Http::fake(fn () => Http::response('down', 500));
    config(['scanner-guard.inventory.alerts.webhook' => 'https://discord.test/hook']);

    normalize('db-01', ['findings' => []], '2026-11-01 10:00:00');
    normalize('db-01', ['findings' => [finding('x')]], '2026-11-01 10:05:00');
    normalize('db-01', ['findings' => []], '2026-11-01 10:10:00');
    normalize('db-01', ['findings' => [finding('y')]], '2026-11-01 10:15:00');

    expect(ScannerGuardAgentFinding::query()->sole()->key)->toBe('y');
});
