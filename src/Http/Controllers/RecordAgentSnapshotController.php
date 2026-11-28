<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Http\Controllers;

use JeffersonGoncalves\ScannerGuard\Http\Requests\RecordAgentSnapshotRequest;
use JeffersonGoncalves\ScannerGuard\Jobs\NormalizeAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use Symfony\Component\HttpFoundation\Response;

/**
 * Receives full server snapshots from scanner-guard-agent 2.11.0+, stores
 * them as received and leaves the normalizing to NormalizeAgentSnapshot.
 * Only registered when scanner-guard.http.server.enabled is true; 404 (the
 * agent stops sending) until the inventory migrations run.
 */
class RecordAgentSnapshotController
{
    public function __invoke(RecordAgentSnapshotRequest $request, ScannerGuard $scannerGuard): Response
    {
        $tolerance = (int) config('scanner-guard.http.tolerance', 300);

        abort_unless($scannerGuard->cache()->add("scanner-guard:nonce:{$request->signature}", true, $tolerance * 2), 409);

        $data = $request->validated();
        $collectedAt = $request->collectedAt();

        // Heartbeats usually create the row; a snapshot from an agent that sends
        // none yet still gets one.
        $agent = ScannerGuardAgent::query()->firstOrCreate(['source' => $data['source']], ['last_seen_at' => now()]);
        $agent->update([
            'snapshot_at' => $agent->snapshot_at?->max($collectedAt) ?? $collectedAt,
            'snapshot_interval' => $data['interval'] ?? $agent->snapshot_interval,
            'last_seen_at' => now(),
        ]);

        $snapshot = ScannerGuardAgentSnapshot::query()->updateOrCreate(
            ['agent_id' => $agent->id, 'collected_at' => $collectedAt],
            ['schema' => $data['schema'], 'payload' => $data],
        );

        NormalizeAgentSnapshot::dispatch($snapshot->id)->onQueue(config('scanner-guard.inventory.queue'));

        return response()->noContent(202);
    }
}
