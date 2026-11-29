<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use InvalidArgumentException;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\IpReputation;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;

/**
 * An IP still under a fleet rule's threshold (reputation.early_ban): banned
 * at once when the reputation provider already knows it as malicious. A full
 * quota just skips it: the fleet threshold still applies.
 */
class CheckFleetReputation implements ShouldQueue
{
    use Dispatchable;
    use Queueable;

    public function __construct(public string $rule, public string $ip, public int $hits) {}

    public function handle(ScannerGuard $scannerGuard, IpReputation $reputations): void
    {
        if (! $scannerGuard->reputationAvailable() || $scannerGuard->isIpIgnored($this->ip) || $scannerGuard->isBanned($this->ip)) {
            return;
        }

        try {
            $reputation = $reputations->check($this->ip, driver: config('scanner-guard.reputation.driver'));
        } catch (QuotaExceeded|InvalidArgumentException) {
            return;
        }

        if (! $reputation->isMalicious(max(1, (int) config('scanner-guard.reputation.early_ban.min_malicious', 1)))) {
            return;
        }

        $tags = $reputation->tags === [] ? '' : ', '.implode(', ', array_slice($reputation->tags, 0, 5));
        $scannerGuard->banFleet($this->ip, $this->rule, $this->hits, [
            "{$this->hits} lines across the fleet, under the threshold; {$reputation->provider}: malicious ({$reputation->malicious}{$tags})",
        ], 'reputation');
    }
}
