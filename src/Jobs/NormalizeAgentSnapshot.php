<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;

/**
 * Turns a snapshot into its server's normalized inventory.
 */
class NormalizeAgentSnapshot implements ShouldQueue
{
    use Dispatchable;
    use Queueable;

    public function __construct(public int $snapshotId) {}

    public function handle(): void
    {
        // Etapa 2.
    }
}
