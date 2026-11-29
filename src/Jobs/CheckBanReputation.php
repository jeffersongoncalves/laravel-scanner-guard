<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Support\Str;
use InvalidArgumentException;
use JeffersonGoncalves\IpReputation\Drivers\AbuseIpDbDriver;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\IpReputation;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardBan;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;

/**
 * After a ban (scanner-guard.reputation): keeps what the reputation provider
 * says about the IP on the ban row, and reports the ban to AbuseIPDB. A full
 * quota delays the check (the job comes back after the provider's
 * Retry-After) and skips the report; neither ever touches the ban itself.
 * The IP travels with the job: the row only keeps it with store_details.
 */
class CheckBanReputation implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;

    public int $tries = 4;

    public function __construct(public int $banId, public string $ip) {}

    public function handle(ScannerGuard $scannerGuard, IpReputation $reputations): void
    {
        $ban = ScannerGuardBan::query()->find($this->banId);

        if ($ban === null || ! $scannerGuard->reputationAvailable() || ! IpReputation::isPublic($this->ip)) {
            return;
        }

        if (config('scanner-guard.reputation.check') && $ban->reputation === null) {
            try {
                $reputation = $reputations->check($this->ip, driver: config('scanner-guard.reputation.driver'));
            } catch (QuotaExceeded $e) {
                $this->release(max(60, $e->retryAfter));

                return;
            } catch (InvalidArgumentException) {
                return;
            }

            $ban->update(['reputation' => $reputation->verdict(), 'reputation_details' => $scannerGuard->reputationSummary($reputation)]);
        }

        $this->report($ban, $reputations);
    }

    /**
     * Sends the ban to AbuseIPDB when its reason has categories. The comment
     * is public: the reason and the path or rule, nothing about anyone.
     */
    protected function report(ScannerGuardBan $ban, IpReputation $reputations): void
    {
        $categories = array_values(array_map('intval', (array) (config('scanner-guard.reputation.report.categories')[$ban->reason] ?? [])));

        if (! config('scanner-guard.reputation.report.enabled') || $categories === []) {
            return;
        }

        $comment = Str::limit($ban->reason.': '.($ban->path ?? $ban->matched_value), 300);

        // A full report quota, a refused or failed report: skipped, the ban stays as it is.
        rescue(function () use ($reputations, $categories, $comment): void {
            $abuseipdb = $reputations->driver('abuseipdb');
            if ($abuseipdb instanceof AbuseIpDbDriver) {
                $abuseipdb->report($this->ip, $categories, $comment);
            }
        }, report: fn ($e): bool => ! $e instanceof QuotaExceeded);
    }
}
