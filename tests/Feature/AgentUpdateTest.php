<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use JeffersonGoncalves\ScannerGuard\ScannerGuardServiceProvider;

beforeEach(function () {
    config(['scanner-guard.http.server.enabled' => true, 'scanner-guard.http.secret' => 'shared-secret']);
    (new ScannerGuardServiceProvider(app()))->packageBooted();
});

function updateAgent(string $source, string $version): ScannerGuardAgent
{
    return ScannerGuardAgent::query()->create(['source' => $source, 'version' => $version, 'last_seen_at' => now()]);
}

function updateHeartbeat(array $payload)
{
    $timestamp = (string) now()->timestamp;
    $body = json_encode($payload + ['rules' => [], 'active_bans' => 0], JSON_THROW_ON_ERROR);

    return test()->call('POST', '/scanner-guard/bans/heartbeat', [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_ACCEPT' => 'application/json',
        'HTTP_X_TIMESTAMP' => $timestamp,
        'HTTP_X_SIGNATURE' => app(ScannerGuard::class)->sign($timestamp, $body, 'shared-secret'),
    ], $body);
}

it('asks only the chosen agents to update, in their pull, while they run an older release', function () {
    updateAgent('app-01', '2.13.0');
    updateAgent('app-02', '2.13.0');
    $guard = app(ScannerGuard::class);

    expect($guard->requestAgentUpdate(['app-01', 'unknown'], '2.14.0'))->toBe(1)
        ->and($guard->denylist('app-01')['update'] ?? null)->toBe(['version' => '2.14.0'])
        ->and($guard->denylist('app-02'))->not->toHaveKey('update')
        ->and($guard->denylist())->not->toHaveKey('update');

    // Already there (or past it): nothing to ask.
    ScannerGuardAgent::query()->where('source', 'app-01')->update(['version' => '2.14.0']);
    expect($guard->denylist('app-01'))->not->toHaveKey('update');

    ScannerGuardAgent::query()->where('source', 'app-01')->update(['version' => '2.15.0']);
    expect($guard->denylist('app-01'))->not->toHaveKey('update');
});

it('compares versions as numbers', function () {
    updateAgent('app-01', '2.9.0');
    app(ScannerGuard::class)->requestAgentUpdate(['app-01'], '2.10.0');

    expect(app(ScannerGuard::class)->denylist('app-01')['update'] ?? null)->toBe(['version' => '2.10.0'])
        ->and(ScannerGuardAgent::query()->sole()->isUpdatePending())->toBeTrue();
});

it('only takes a release version', function (string $version) {
    updateAgent('app-01', '2.13.0');

    expect(fn () => app(ScannerGuard::class)->requestAgentUpdate(['app-01'], $version))->toThrow(InvalidArgumentException::class)
        ->and(ScannerGuardAgent::query()->sole()->update_to)->toBeNull();
})->with(['latest', '2.14', '2.14.0-rc1', 'v2.14.0', '2.14.0; rm -rf /', '../2.14.0']);

it('records the update error from the heartbeat and is done once the agent runs the release', function () {
    updateAgent('app-01', '2.13.0');
    app(ScannerGuard::class)->requestAgentUpdate(['app-01'], '2.14.0');

    updateHeartbeat(['source' => 'app-01', 'version' => '2.13.0', 'update_error' => 'checksum mismatch'])->assertNoContent();
    $agent = ScannerGuardAgent::query()->sole();
    expect($agent->update_error)->toBe('checksum mismatch')
        ->and($agent->update_to)->toBe('2.14.0');

    // Asking again clears the error.
    app(ScannerGuard::class)->requestAgentUpdate(['app-01'], '2.14.0');
    expect($agent->refresh()->update_error)->toBeNull();

    $this->travel(1)->minutes();
    updateHeartbeat(['source' => 'app-01', 'version' => '2.14.0'])->assertNoContent();
    expect($agent->refresh()->update_to)->toBeNull()
        ->and($agent->update_error)->toBeNull()
        ->and($agent->version)->toBe('2.14.0');

    $this->travel(1)->minutes();
    updateHeartbeat(['source' => 'app-01', 'version' => '2.14.0', 'update_error' => str_repeat('x', 2001)])->assertUnprocessable();
});
