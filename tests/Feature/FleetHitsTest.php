<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardBan;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use JeffersonGoncalves\ScannerGuard\ScannerGuardServiceProvider;

beforeEach(function () {
    config([
        'scanner-guard.http.server.enabled' => true,
        'scanner-guard.http.secret' => 'shared-secret',
        'scanner-guard.store_details' => true,
        'scanner-guard.fleet.rules' => ['bad_request' => ['threshold' => 5, 'window' => 3600]],
    ]);
    (new ScannerGuardServiceProvider(app()))->packageBooted();
});

function fleetBeat(string $source, array $hits)
{
    $timestamp = (string) now()->timestamp;
    $body = json_encode(['source' => $source, 'version' => '2.20.0', 'rules' => ['bad_request'], 'active_bans' => 0, 'hits' => $hits], JSON_THROW_ON_ERROR);

    return test()->call('POST', '/scanner-guard/bans/heartbeat', [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_ACCEPT' => 'application/json',
        'HTTP_X_TIMESTAMP' => $timestamp,
        'HTTP_X_SIGNATURE' => app(ScannerGuard::class)->sign($timestamp, $body, 'shared-secret'),
    ], $body);
}

function sendFleet(string $source, array $hits): void
{
    $guard = app(ScannerGuard::class);
    $guard->recordFleetHits($source, $hits);
}

it('bans an IP once the servers together reach the threshold, none alone', function () {
    sendFleet('adcondo', ['bad_request' => ['45.135.193.198' => 2]]);
    sendFleet('adp1', ['bad_request' => ['45.135.193.198' => 1]]);
    expect(ScannerGuardBan::query()->count())->toBe(0);

    sendFleet('adev', ['bad_request' => ['45.135.193.198' => 2, '203.0.113.9' => 1]]);

    $ban = ScannerGuardBan::query()->sole();
    expect([$ban->ip, $ban->reason, $ban->source, $ban->matched_value, $ban->hit_count, $ban->offense])
        ->toBe(['45.135.193.198', 'bad_request', 'fleet', 'fleet', 5, 1])
        ->and($ban->expires_at->diffInSeconds($ban->banned_at, absolute: true))->toEqual(86400)
        ->and($ban->evidence[0])->toStartWith('5 lines across 3 servers')->toContain('adcondo 2', 'adev 2', 'adp1 1')
        ->and(app(ScannerGuard::class)->isBanned('45.135.193.198'))->toBeTrue();
});

it('takes the hits with the agent heartbeat', function () {
    fleetBeat('adcondo', ['bad_request' => ['45.135.193.198' => 3]])->assertNoContent();
    fleetBeat('adp1', ['bad_request' => ['45.135.193.198' => 2]])->assertNoContent();

    expect(ScannerGuardBan::query()->sole()->source)->toBe('fleet');
});

it('escalates a repeat offender and forgets the count after the window', function () {
    sendFleet('a', ['bad_request' => ['198.51.100.7' => 5]]);
    ScannerGuardBan::query()->update(['expires_at' => now()->subMinute()]);
    app(ScannerGuard::class)->cache()->flush(); // the cached ban expired too

    $this->travel(2)->hours();
    sendFleet('a', ['bad_request' => ['198.51.100.7' => 4]]);
    $this->travel(2)->hours();
    sendFleet('b', ['bad_request' => ['198.51.100.7' => 4]]); // the earlier 4 are out of the window
    expect(ScannerGuardBan::query()->count())->toBe(1);

    sendFleet('c', ['bad_request' => ['198.51.100.7' => 1]]);
    $second = ScannerGuardBan::query()->latest('id')->first();
    expect($second->offense)->toBe(2)
        ->and($second->expires_at->diffInSeconds($second->banned_at, absolute: true))->toEqual(604800);
});

it('leaves out rules not in fleet.rules, ignored IPs and bad input', function () {
    config(['scanner-guard.ip_ignore' => ['10.0.0.0/8']]);

    sendFleet('a', [
        'ssh_bruteforce' => ['203.0.113.1' => 50],
        'bad_request' => ['10.0.0.5' => 50, 'not-an-ip' => 50, '203.0.113.2' => 0],
        7 => ['203.0.113.3' => 50],
    ]);

    expect(ScannerGuardBan::query()->count())->toBe(0);
    fleetBeat('a', ['bad_request' => ['203.0.113.4' => 'many']])->assertUnprocessable();
});
