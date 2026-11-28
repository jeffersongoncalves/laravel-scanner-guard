<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use JeffersonGoncalves\ScannerGuard\Topology;

/**
 * The fleet map as JSON (see Topology), behind inventory.topology.middleware.
 * 404 until the inventory migrations run.
 */
class TopologyController
{
    public function __invoke(Request $request, ScannerGuard $scannerGuard, Topology $topology): JsonResponse
    {
        abort_unless($scannerGuard->hasTable(ScannerGuardAgentSnapshot::class), 404);

        // ?group=production&tag=forge narrow the servers shown.
        return response()->json($topology->build($request->string('group')->toString() ?: null, $request->string('tag')->toString() ?: null));
    }
}
