<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Events;

use Illuminate\Foundation\Events\Dispatchable;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFindingHistory;

/**
 * Fired when a server shows a finding it didn't have (new, back after a fix,
 * or after its mute expired). Not for a server's first findings ever: what it
 * had when it started reporting isn't news. inventory.alerts.webhook posts
 * the ones of inventory.alerts.severities; listen to it for anything else.
 */
class AgentFindingOpened
{
    use Dispatchable;

    public function __construct(
        public readonly ScannerGuardAgent $agent,
        public readonly ScannerGuardAgentFindingHistory $finding,
    ) {}
}
