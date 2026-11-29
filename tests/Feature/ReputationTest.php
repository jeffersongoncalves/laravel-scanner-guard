<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use JeffersonGoncalves\IpReputation\Contracts\Driver;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\IpReputation;
use JeffersonGoncalves\IpReputation\IpReputationServiceProvider;
use JeffersonGoncalves\IpReputation\Quota;
use JeffersonGoncalves\IpReputation\Reputation;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardBan;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;

/**
 * A provider that says malicious for the IPs in $bad, clean for the others,
 * and counts its lookups.
 */
function fakeReputation(array $bad = [], bool $quotaFull = false): object
{
    $driver = new class($bad, $quotaFull) implements Driver
    {
        public int $lookups = 0;

        public function __construct(private array $bad, private bool $quotaFull) {}

        public function lookup(string $ip): Reputation
        {
            if ($this->quotaFull) {
                throw new QuotaExceeded('fake', 'per_day', 3600);
            }
            $this->lookups++;
            $bad = in_array($ip, $this->bad, true);

            return new Reputation(
                ip: $ip, provider: 'fake', malicious: $bad ? 3 : 0, suspicious: 0, harmless: $bad ? 0 : 5, undetected: 0,
                score: $bad ? 100 : 0, country: 'US', asn: 64500, asOwner: 'ACME', network: '203.0.113.0/24',
                analyzedAt: null, checkedAt: CarbonImmutable::now(), tags: $bad ? ['scanner', 'tor'] : [],
            );
        }

        public function quota(): ?Quota
        {
            return null;
        }
    };

    app()->register(IpReputationServiceProvider::class);
    app(IpReputation::class)->extend('fake', fn () => $driver);
    config(['scanner-guard.reputation.driver' => 'fake']);

    return $driver;
}

beforeEach(function () {
    config(['scanner-guard.driver' => 'database', 'scanner-guard.store_details' => true]);
});

it('keeps the reputation of a banned IP on its ban', function () {
    config(['scanner-guard.reputation.check' => true]);
    fakeReputation(bad: ['203.0.113.9']);

    app(ScannerGuard::class)->recordForwardedBan('203.0.113.9', 'web_attack', 'x', 3, now(), now()->addDay(), 1, 'web-01');

    $ban = ScannerGuardBan::query()->sole();
    expect($ban->reputation)->toBe('malicious')
        ->and($ban->reputation_details)->toMatchArray(['provider' => 'fake', 'malicious' => 3, 'as_owner' => 'ACME', 'tags' => ['scanner', 'tor']]);
});

it('never touches the ban when the quota is full', function () {
    config(['scanner-guard.reputation.check' => true]);
    fakeReputation(quotaFull: true);

    app(ScannerGuard::class)->recordForwardedBan('203.0.113.9', 'web_attack', 'x', 3, now(), now()->addDay(), 1, 'web-01');

    $ban = ScannerGuardBan::query()->sole();
    expect($ban->reputation)->toBeNull()
        ->and(app(ScannerGuard::class)->isBanned('203.0.113.9'))->toBeTrue();
});

it('reports a ban to AbuseIPDB with the categories of its reason and no personal data', function () {
    config([
        'scanner-guard.reputation.report.enabled' => true,
        'ip-reputation.drivers.abuseipdb.api_key' => 'key',
    ]);
    fakeReputation();
    Http::fake(['api.abuseipdb.com/api/v2/report' => Http::response(['data' => ['abuseConfidenceScore' => 40]])]);

    $guard = app(ScannerGuard::class);
    $guard->recordForwardedBan('203.0.113.9', 'ssh_bruteforce', 'Failed password for root', 5, now(), now()->addDay(), 1, 'web-01');
    $guard->recordForwardedBan('203.0.113.10', 'asn_blocklist', '64500', 1, now(), now()->addDay(), 1, 'web-01'); // no categories: not reported

    Http::assertSentCount(1);
    Http::assertSent(fn (Request $r): bool => $r['ip'] === '203.0.113.9' && $r['categories'] === '18,22'
        && $r['comment'] === 'ssh_bruteforce: Failed password for root');
    expect(ScannerGuardBan::query()->whereNull('reputation')->count())->toBe(2); // check is off
});

it('bans an IP under the fleet threshold early when the provider knows it as malicious', function () {
    config([
        'scanner-guard.fleet.rules' => ['bad_request' => ['threshold' => 5, 'window' => 3600]],
        'scanner-guard.reputation.early_ban.enabled' => true,
    ]);
    $provider = fakeReputation(bad: ['203.0.113.9']);
    $guard = app(ScannerGuard::class);

    $guard->recordFleetHits('adcondo', ['bad_request' => ['203.0.113.9' => 1, '203.0.113.10' => 1]]);

    $ban = ScannerGuardBan::query()->sole();
    expect([$ban->ip, $ban->reason, $ban->source, $ban->matched_value])->toBe(['203.0.113.9', 'bad_request', 'fleet', 'reputation'])
        ->and($ban->evidence[0])->toContain('under the threshold', 'fake: malicious (3, scanner, tor)');

    // Checked once a window: more lines of the clean IP don't spend another lookup.
    $guard->recordFleetHits('adp1', ['bad_request' => ['203.0.113.10' => 1]]);
    expect($provider->lookups)->toBe(2)
        ->and(ScannerGuardBan::query()->count())->toBe(1);
});

it('checks a ban now, from the panel, and keeps the answer', function () {
    $provider = fakeReputation(bad: ['203.0.113.9']);
    $ban = app(ScannerGuard::class)->recordForwardedBan('203.0.113.9', 'web_attack', 'x', 3, now(), now()->addDay(), 1, 'web-01');

    $reputation = app(ScannerGuard::class)->checkBanReputation($ban, fresh: true);

    expect($reputation?->verdict())->toBe('malicious')
        ->and($ban->refresh()->reputation)->toBe('malicious')
        ->and($provider->lookups)->toBe(1);
});

it('does nothing without the package migration or with everything off', function () {
    fakeReputation(bad: ['203.0.113.9']);
    config(['scanner-guard.fleet.rules' => ['bad_request' => ['threshold' => 5, 'window' => 3600]]]);

    app(ScannerGuard::class)->recordFleetHits('adcondo', ['bad_request' => ['203.0.113.9' => 1]]);
    app(ScannerGuard::class)->recordForwardedBan('203.0.113.11', 'web_attack', 'x', 3, now(), now()->addDay(), 1, 'web-01');

    expect(ScannerGuardBan::query()->pluck('reputation')->all())->toBe([null]);
});
