<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Sleep;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\IpReputation;
use JeffersonGoncalves\IpReputation\Reputation;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use Throwable;

/**
 * Checks IP health with jeffersongoncalves/laravel-ip-reputation: the given
 * IPs (a banned one, on demand) or, without any, every public IP of the
 * fleet (scheduled daily). Each verdict is kept a week, for the findings
 * NormalizeAgentSnapshot adds (ScannerGuard::reputationFindings()).
 */
class IpReputationCommand extends Command
{
    protected $signature = 'scanner-guard:ip-reputation
                            {ip?* : IPs to check; none = the public IPs of every server}
                            {--fresh : Ask the provider again, even for an IP checked today}';

    protected $description = 'Check the reputation (VirusTotal) of IPs or of the fleet\'s public IPs';

    public function handle(ScannerGuard $scannerGuard): int
    {
        if (! class_exists(IpReputation::class)) {
            $this->components->error('Needs jeffersongoncalves/laravel-ip-reputation: composer require jeffersongoncalves/laravel-ip-reputation');

            return self::FAILURE;
        }

        /** @var list<string> $ips */
        $ips = (array) $this->argument('ip');
        $ips = $ips !== [] ? $scannerGuard->validIps($ips) : $this->fleetIps($scannerGuard);

        if ($ips === []) {
            $this->components->info('No public IP to check.');

            return self::SUCCESS;
        }

        $reputations = app(IpReputation::class);
        $rows = [];
        $status = self::SUCCESS;

        foreach ($ips as $ip) {
            if (! IpReputation::isPublic($ip)) {
                $rows[] = [$ip, 'not public', '', '', '', ''];

                continue;
            }

            try {
                $reputation = $this->check($reputations, $ip);
            } catch (QuotaExceeded $e) {
                $this->components->warn($e->getMessage().' The rest is left for the next run.');
                $status = self::FAILURE;

                break;
            } catch (Throwable $e) {
                report($e);
                $rows[] = [$ip, 'error: '.$e->getMessage(), '', '', '', ''];
                $status = self::FAILURE;

                continue;
            }

            $scannerGuard->cache()->put($scannerGuard->ipReputationKey($ip), $reputation->toArray(), now()->addWeek());

            $rows[] = [
                $ip,
                $reputation->verdict(),
                "{$reputation->malicious} / {$reputation->suspicious}",
                $reputation->score ?? '-',
                trim(($reputation->asn !== null ? "AS{$reputation->asn} " : '').($reputation->asOwner ?? '')),
                $reputation->country ?? '',
            ];
        }

        $this->table(['IP', 'Verdict', 'Malicious / suspicious', 'Reputation', 'Owner', 'Country'], $rows);

        return $status;
    }

    /**
     * One lookup; when only the minute window is full (free key: 4 a minute),
     * wait for it once instead of leaving the rest of the fleet for tomorrow.
     */
    private function check(IpReputation $reputations, string $ip): Reputation
    {
        try {
            return $reputations->check($ip, (bool) $this->option('fresh'));
        } catch (QuotaExceeded $e) {
            if ($e->window !== 'per_minute') {
                throw $e;
            }

            Sleep::for($e->retryAfter)->seconds();

            return $reputations->check($ip, (bool) $this->option('fresh'));
        }
    }

    /** @return list<string> */
    private function fleetIps(ScannerGuard $scannerGuard): array
    {
        if (! $scannerGuard->hasTable(ScannerGuardAgent::class)) {
            return [];
        }

        $ips = [];
        foreach (ScannerGuardAgent::query()->get() as $agent) {
            array_push($ips, ...$scannerGuard->publicIpsOf($agent));
        }

        return array_values(array_unique($ips));
    }
}
