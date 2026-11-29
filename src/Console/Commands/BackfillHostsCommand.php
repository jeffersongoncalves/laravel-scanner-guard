<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Console\Commands;

use Illuminate\Console\Command;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardBan;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;

/**
 * Fills in the site of the bans stored before the add_host migration: the
 * host= of the log lines a scanner-guard-agent banned on (kept with
 * store_details). Bans without such lines (a local ban, an ssh one) stay
 * without a host: nothing says which site it was.
 */
class BackfillHostsCommand extends Command
{
    protected $signature = 'scanner-guard:backfill-hosts
                            {--days= : Only bans from the last N days}
                            {--dry-run : Count what would be filled in, write nothing}';

    protected $description = 'Fill in the site attacked of older bans from the log lines their agents sent';

    public function handle(ScannerGuard $scannerGuard): int
    {
        if (! $scannerGuard->hasColumn(ScannerGuardBan::class, 'host') || ! $scannerGuard->hasColumn(ScannerGuardBan::class, 'evidence')) {
            $this->error('Run the add_host_to_scanner_guard_bans_table and add_evidence_to_scanner_guard_bans_table migrations first.');

            return self::FAILURE;
        }

        $query = ScannerGuardBan::query()->whereNull('host')->whereNotNull('evidence');
        if ($days = $this->option('days')) {
            $query->where('banned_at', '>=', now()->subDays((int) $days));
        }

        $dry = (bool) $this->option('dry-run');
        $filled = $none = $unreadable = 0;
        $hosts = [];

        // The evidence is encrypted: read row by row, by id so updates don't shift the pages.
        $query->select(['id', 'evidence'])->chunkById(500, function ($bans) use ($scannerGuard, $dry, &$filled, &$none, &$unreadable, &$hosts): void {
            foreach ($bans as $ban) {
                // A row encrypted under another APP_KEY can't be read: skip it, never stop.
                $evidence = rescue(fn (): mixed => $ban->evidence, null, report: false);
                if (! is_array($evidence)) {
                    $unreadable++;

                    continue;
                }

                $host = $scannerGuard->hostFromEvidence($evidence);
                if ($host === null) {
                    $none++;

                    continue;
                }

                if (! $dry) {
                    ScannerGuardBan::query()->whereKey($ban->getKey())->update(['host' => $host]);
                }
                $filled++;
                $hosts[$host] = ($hosts[$host] ?? 0) + 1;
            }
        });

        arsort($hosts);
        $this->info(($dry ? 'Would fill in' : 'Filled in')." {$filled} bans; {$none} have no host= in their log lines, {$unreadable} can't be decrypted.");
        if ($hosts !== []) {
            $this->table(['Site', 'Bans'], array_map(null, array_keys(array_slice($hosts, 0, 20, true)), array_values(array_slice($hosts, 0, 20, true))));
        }

        return self::SUCCESS;
    }
}
