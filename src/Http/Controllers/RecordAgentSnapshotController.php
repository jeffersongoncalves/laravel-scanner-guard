<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Http\Controllers;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use JeffersonGoncalves\ScannerGuard\Http\Requests\RecordAgentSnapshotRequest;
use JeffersonGoncalves\ScannerGuard\Jobs\NormalizeAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use Symfony\Component\HttpFoundation\Response;

/**
 * Receives full server snapshots from scanner-guard-agent 2.13.0+, stores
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
        ScannerGuardAgent::query()->firstOrCreate(['source' => $data['source']], ['last_seen_at' => now()]);

        // The request's own check, again under a lock on the agent row: two
        // snapshots of one server racing can't let the older one through.
        $snapshot = DB::transaction(function () use ($data, $collectedAt): ScannerGuardAgentSnapshot {
            $agent = ScannerGuardAgent::query()->where('source', $data['source'])->lockForUpdate()->firstOrFail();

            if ($agent->snapshot_at !== null && $collectedAt->lt($agent->snapshot_at)) {
                throw ValidationException::withMessages(['collected_at' => 'A newer snapshot of this server was already received.']);
            }

            $agent->update([
                'snapshot_at' => $collectedAt,
                'snapshot_interval' => $data['interval'] ?? $agent->snapshot_interval,
                'last_seen_at' => now(),
            ]);

            return ScannerGuardAgentSnapshot::query()->updateOrCreate(
                ['agent_id' => $agent->id, 'collected_at' => $collectedAt],
                ['schema' => $data['schema'], 'payload' => $data],
            );
        });

        $scannerGuard->recordAgentPublicIp($snapshot->agent, $request->ip());

        NormalizeAgentSnapshot::dispatch($snapshot->id)->onQueue(config('scanner-guard.inventory.queue'));

        return response()->noContent(202);
    }
}
