<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Jobs\NormalizeAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\Tests\TestCase;

uses(TestCase::class)->in('Feature', 'Unit');

/**
 * Stores a snapshot of $source as the snapshot controller does and normalizes it.
 */
function normalize(string $source, array $overrides = [], ?string $at = null): ScannerGuardAgentSnapshot
{
    $at ??= now()->toDateTimeString();
    $agent = ScannerGuardAgent::query()->firstOrCreate(['source' => $source], ['last_seen_at' => now()]);

    $snapshot = ScannerGuardAgentSnapshot::query()->updateOrCreate(
        ['agent_id' => $agent->id, 'collected_at' => $at],
        ['schema' => 'scanner-guard/snapshot@1', 'payload' => array_replace([
            'schema' => 'scanner-guard/snapshot@1',
            'source' => $source,
            'collected_at' => $at,
            'host' => ['hostname' => $source, 'ips' => [], 'role' => 'app'],
            'metrics' => ['cpu_pct' => 10],
            'services' => [],
            'systems' => [],
            'dependencies' => [],
            'findings' => [],
        ], $overrides)],
    );
    $agent->update(['snapshot_at' => $agent->snapshot_at?->max($at) ?? $at]);

    NormalizeAgentSnapshot::dispatchSync($snapshot->id);

    return $snapshot;
}
