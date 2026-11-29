<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardBan;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;

beforeEach(function () {
    config(['scanner-guard.driver' => 'database']);
});

it('keeps the host of a request the middleware banned on', function () {
    config(['scanner-guard.ban_threshold' => 1]);
    app('router')->middleware('web')->get('/{any}', fn () => 'ok')->where('any', '.*')->middleware('scanner-guard');

    $this->get('http://Shop.Example.COM/wp-login.php');

    expect(ScannerGuardBan::query()->sole()->host)->toBe('shop.example.com');
});

it('takes the host of an agent ban from the host= of its log lines', function () {
    $guard = app(ScannerGuard::class);

    $guard->recordForwardedBan('203.0.113.9', 'web_attack', 'x', 3, now(), now()->addDay(), 1, 'web-01', null, [
        '<ip> - [29/Nov/2026:00:10:00 +0000] "GET /.env HTTP/1.1" 403 rule=dotfile host=blog.example.com "curl"',
        '<ip> - [29/Nov/2026:00:10:01 +0000] "GET /.git/config HTTP/1.1" 403 rule=dotfile host=shop.example.com "curl"',
        '<ip> - [29/Nov/2026:00:10:02 +0000] "GET /wp-login.php HTTP/1.1" 403 rule=wp host=shop.example.com "curl"',
    ]);
    // A satellite app says it.
    $guard->recordForwardedBan('203.0.113.10', 'scanner_path', '.env', 3, now(), now()->addDay(), 1, 'app-02', '/.env', null, 'API.Example.com:8443');
    // Nothing tells: no host.
    $guard->recordForwardedBan('203.0.113.11', 'ssh_bruteforce', 'x', 5, now(), now()->addDay(), 1, 'web-01', null, ['Failed password for root from <ip> port 22']);

    expect(ScannerGuardBan::query()->orderBy('id')->pluck('host')->all())->toBe(['shop.example.com', 'api.example.com', null]);
});

it('keeps the host even without store_details, and refuses what is no host', function () {
    config(['scanner-guard.store_details' => false]);
    $guard = app(ScannerGuard::class);

    $guard->recordForwardedBan('203.0.113.9', 'web_attack', 'x', 3, now(), now()->addDay(), 1, 'web-01', null, ['" 403 rule=dotfile host=a.example.com "']);
    expect(ScannerGuardBan::query()->sole()->host)->toBe('a.example.com');

    foreach (['_', '', 'evil host', str_repeat('a', 300), '<script>'] as $bad) {
        expect($guard->cleanHost($bad))->toBeNull();
    }
    expect($guard->cleanHost('Example.com.'))->toBe('example.com')
        ->and($guard->cleanHost('[2001:db8::1]'))->toBe('[2001:db8::1]');
});

it('fills in the host of older bans from their log lines', function () {
    config(['scanner-guard.store_details' => true]);
    $line = fn (string $host) => '<ip> - [29/Nov/2026:00:10:00 +0000] "GET /.env HTTP/1.1" 403 rule=dotfile host='.$host.' "curl"';
    $old = fn (array $evidence, $at = null) => ScannerGuardBan::query()->create([
        'ip_hash' => bin2hex(random_bytes(8)), 'reason' => 'web_attack', 'matched_value' => 'x', 'hit_count' => 3,
        'banned_at' => $at ?? now(), 'expires_at' => now()->addDay(), 'evidence' => $evidence,
    ]);

    $shop = $old([$line('shop.example.com'), $line('shop.example.com'), $line('blog.example.com')]);
    $ssh = $old(['Failed password for root from <ip> port 22']);
    $older = $old([$line('old.example.com')], now()->subDays(40));
    $set = ScannerGuardBan::query()->create(['ip_hash' => 'x', 'reason' => 'web_attack', 'matched_value' => 'x', 'hit_count' => 1, 'banned_at' => now(), 'expires_at' => now()->addDay(), 'host' => 'kept.example.com', 'evidence' => [$line('other.example.com')]]);

    $this->artisan('scanner-guard:backfill-hosts', ['--days' => 30, '--dry-run' => true])->expectsOutputToContain('Would fill in 1 bans')->assertSuccessful();
    expect($shop->refresh()->host)->toBeNull();

    $this->artisan('scanner-guard:backfill-hosts', ['--days' => 30])->expectsOutputToContain('Filled in 1 bans; 1 have no host=')->assertSuccessful();
    expect([$shop->refresh()->host, $ssh->refresh()->host, $older->refresh()->host, $set->refresh()->host])
        ->toBe(['shop.example.com', null, null, 'kept.example.com']);

    $this->artisan('scanner-guard:backfill-hosts')->assertSuccessful();
    expect($older->refresh()->host)->toBe('old.example.com');
});

it('counts the bans per site attacked, most first, over the last days', function () {
    $guard = app(ScannerGuard::class);
    $ban = fn (string $ip, string $host, $at) => $guard->recordForwardedBan($ip, 'web_attack', 'x', 3, $at, $at->copy()->addDay(), 1, 'web-01', null, null, $host);

    $ban('203.0.113.1', 'shop.example.com', now());
    $ban('203.0.113.2', 'shop.example.com', now()->subDays(2));
    $ban('203.0.113.3', 'blog.example.com', now());
    $ban('203.0.113.4', 'old.example.com', now()->subDays(40));

    expect($guard->bansByHost(30))->toBe(['shop.example.com' => 2, 'blog.example.com' => 1])
        ->and($guard->bansByHost(30, limit: 1))->toBe(['shop.example.com' => 2]);
});
