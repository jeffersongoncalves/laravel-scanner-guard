<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFindingHistory;

beforeEach(function () {
    config(['ip-reputation.drivers.virustotal.api_key' => 'test-key']);
    Sleep::fake();
});

/** VirusTotal's IP report with $malicious engines flagging it. */
function vtReport(int $malicious): array
{
    return ['data' => ['attributes' => [
        'asn' => 64500, 'as_owner' => 'ACME', 'country' => 'BR', 'reputation' => $malicious > 0 ? -20 : 0,
        'last_analysis_stats' => ['malicious' => $malicious, 'suspicious' => 0, 'harmless' => 60, 'undetected' => 20],
    ]]];
}

function serverAt(string $source, string $ip): ScannerGuardAgent
{
    return ScannerGuardAgent::query()->create(['source' => $source, 'last_seen_at' => now(), 'public_ip' => $ip]);
}

it('turns a flagged public IP of the fleet into a finding of its server', function () {
    serverAt('web-01', '8.8.8.8');
    serverAt('web-02', '1.1.1.1');
    Http::fake([
        '*/ip_addresses/8.8.8.8' => Http::response(vtReport(4)),
        '*/ip_addresses/1.1.1.1' => Http::response(vtReport(0)),
    ]);

    $this->artisan('scanner-guard:ip-reputation')
        ->expectsOutputToContain('malicious')
        ->assertSuccessful();

    normalize('web-01');
    normalize('web-02');

    $finding = ScannerGuardAgent::query()->where('source', 'web-01')->sole()->findings()->sole();
    expect($finding->key)->toBe('ip-reputation:8.8.8.8')
        ->and($finding->severity)->toBe('high')
        ->and($finding->title)->toContain('virustotal')
        ->and($finding->evidence)->toContain('4 malicious')
        ->and(ScannerGuardAgent::query()->where('source', 'web-02')->sole()->findings()->count())->toBe(0);
});

it('closes the finding once the IP is clean again', function () {
    serverAt('web-01', '8.8.8.8');
    Http::fake(['*' => Http::sequence()->push(vtReport(2))->push(vtReport(0))]);

    $this->artisan('scanner-guard:ip-reputation')->assertSuccessful();
    normalize('web-01', at: '2026-11-28 10:00:00');
    $this->artisan('scanner-guard:ip-reputation', ['--fresh' => true])->assertSuccessful();
    normalize('web-01', at: '2026-11-28 10:05:00');

    expect(ScannerGuardAgent::query()->sole()->findings()->count())->toBe(0)
        ->and(ScannerGuardAgentFindingHistory::query()->sole()->closed_at?->toDateTimeString())->toBe('2026-11-28 10:05:00');
});

it('checks any IP on demand, a banned one say', function () {
    Http::fake(['*' => Http::response(vtReport(7))]);

    $this->artisan('scanner-guard:ip-reputation', ['ip' => ['9.9.9.9', '10.0.0.1']])
        ->expectsOutputToContain('not public')
        ->expectsOutputToContain('7 / 0')
        ->assertSuccessful();

    Http::assertSentCount(1);
});

it('waits out the minute window instead of leaving servers unchecked', function () {
    foreach (['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9'] as $i => $ip) {
        serverAt("web-0{$i}", $ip);
    }
    Http::fake(['*' => Http::response(vtReport(0))]);
    $this->travelTo(now()->startOfMinute()->addSeconds(30));

    // The fake Sleep doesn't move the clock: move it as a real wait would.
    Sleep::whenFakingSleep(fn () => $this->travel(1)->minutes());

    $this->artisan('scanner-guard:ip-reputation')->assertSuccessful();

    Http::assertSentCount(5);
    Sleep::assertSleptTimes(1);
});

it('stops when the daily quota is spent', function () {
    config(['ip-reputation.drivers.virustotal.limits' => ['per_minute' => null, 'per_day' => 1, 'per_month' => null]]);
    serverAt('web-01', '8.8.8.8');
    serverAt('web-02', '1.1.1.1');
    Http::fake(['*' => Http::response(vtReport(0))]);

    $this->artisan('scanner-guard:ip-reputation')
        ->expectsOutputToContain('per_day quota exceeded')
        ->assertFailed();

    Http::assertSentCount(1);
});

it('adds no finding when turned off', function () {
    config(['scanner-guard.inventory.ip_reputation.enabled' => false]);
    serverAt('web-01', '8.8.8.8');
    Http::fake(['*' => Http::response(vtReport(5))]);

    $this->artisan('scanner-guard:ip-reputation')->assertSuccessful();
    normalize('web-01');

    expect(ScannerGuardAgent::query()->sole()->findings()->count())->toBe(0);
});

it('schedules the fleet check daily when the package is installed', function () {
    $event = collect(app(Schedule::class)->events())
        ->first(fn ($event) => str_contains($event->command ?? '', 'scanner-guard:ip-reputation'));

    expect($event?->expression)->toBe('0 0 * * *');
});
