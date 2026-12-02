<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use JeffersonGoncalves\ScannerGuard\Events\AgentFindingOpened;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentContainer;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentDependency;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFinding;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFindingHistory;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentInventoryChange;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentIp;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentService;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSystem;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardFindingMute;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Turns a snapshot into its server's normalized inventory: the whole state is
 * replaced in one transaction, so running it again gives the same rows. A
 * snapshot older than the one the inventory already comes from (two workers,
 * jobs out of order) is skipped. Then every dependency of the fleet is
 * resolved again to the server owning its IP, so the order the servers send
 * their snapshots in doesn't matter.
 */
class NormalizeAgentSnapshot implements ShouldQueue
{
    use Dispatchable;
    use Queueable;

    private const LOOPBACK = ['127.0.0.0/8', '::1/128'];

    private const CHUNK = 500;

    /** @var list<ScannerGuardAgentFindingHistory> findings the server didn't have, alerted after the commit */
    protected array $opened = [];

    public function __construct(public int $snapshotId) {}

    public function handle(ScannerGuard $scannerGuard): void
    {
        $snapshot = ScannerGuardAgentSnapshot::query()->find($this->snapshotId);

        if ($snapshot === null) {
            return; // pruned (or its agent deleted) before the job ran
        }

        $this->opened = [];
        $agent = DB::transaction(function () use ($snapshot, $scannerGuard): ?ScannerGuardAgent {
            $agent = ScannerGuardAgent::query()->lockForUpdate()->find($snapshot->agent_id);

            if ($agent === null || ($agent->inventory_at !== null && $snapshot->collected_at->lt($agent->inventory_at))) {
                return null;
            }

            $this->replace($agent, $snapshot, $scannerGuard);

            return $agent;
        });

        foreach ($agent !== null ? $this->opened : [] as $finding) {
            AgentFindingOpened::dispatch($agent, $finding);
            $scannerGuard->alertFinding($agent, $finding);
        }

        // One resolution at a time, each reading the owners after its own commit:
        // the last to run sees every server's IPs, so a slower worker can't
        // leave targets from an older map behind.
        $store = $scannerGuard->cache()->getStore();
        if ($store instanceof LockProvider) {
            $store->lock('scanner-guard:resolve-targets', 120)->block(60, fn () => static::resolveTargets());
        } else {
            static::resolveTargets(); // ponytail: no lock in this cache store; the next snapshot corrects a race
        }
    }

    protected function replace(ScannerGuardAgent $agent, ScannerGuardAgentSnapshot $snapshot, ScannerGuard $scannerGuard): void
    {
        /** @var array<string, mixed> $data */
        $data = $snapshot->payload;
        $host = (array) $data['host'];
        $id = $agent->id;
        // The first inventory is the baseline, not a change.
        $hadInventory = $agent->inventory_at !== null;
        $previousAt = $agent->inventory_at;

        $agent->update([
            'hostname' => $host['hostname'],
            'role' => $host['role'] ?? null,
            'os' => $host['os'] ?? $agent->os,
            'cpu_cores' => $host['cpu_cores'] ?? null,
            'mem_gb' => $host['mem_gb'] ?? null,
            'metrics' => $data['metrics'] ?? null,
            'inventory_at' => $snapshot->collected_at,
        ]);

        $ips = array_values(array_unique(array_map(
            fn (string $ip): string => $scannerGuard->canonicalIp($ip),
            (array) $host['ips'],
        )));
        $this->put(ScannerGuardAgentIp::class, $id, array_map(fn (string $ip): array => ['ip' => $ip], $ips));

        $aliases = $scannerGuard->hasColumn(ScannerGuardAgentSystem::class, 'aliases');
        // Agent 2.23.0+ sends them, [] without docker; an older one leaves the key out and keeps its rows as they are.
        $containers = array_key_exists('containers', $data) && $scannerGuard->hasTable(ScannerGuardAgentContainer::class)
            ? (array) $data['containers'] : null;

        if ($hadInventory && $scannerGuard->hasTable(ScannerGuardAgentInventoryChange::class)) {
            // Only between two snapshots that both carry them: the first from an
            // updated agent is the baseline, not every container showing up.
            $compareContainers = $containers !== null && array_key_exists('containers', (array) ScannerGuardAgentSnapshot::query()
                ->where('agent_id', $id)->where('collected_at', $previousAt)->first()?->payload);

            $this->recordChanges($id, (array) $data['services'], (array) $data['systems'], $snapshot->collected_at, $aliases, $compareContainers ? $containers : null);
        }

        $firewall = $scannerGuard->hasColumn(ScannerGuardAgentService::class, 'firewall');
        $this->put(ScannerGuardAgentService::class, $id, array_map(fn (array $s): array => [
            'name' => $s['name'],
            'protocol' => $s['protocol'] ?? 'tcp',
            'port' => $s['port'] ?? null,
            'bind' => isset($s['bind']) ? $scannerGuard->canonicalIp($s['bind']) : null,
            'version' => $s['version'] ?? null,
            'manager' => $s['manager'] ?? null,
            ...($firewall ? ['firewall' => $s['firewall'] ?? null] : []),
        ], (array) $data['services']));

        $this->put(ScannerGuardAgentSystem::class, $id, array_map(fn (array $s): array => [
            'domain' => $s['domain'] ?? null,
            'root' => $s['root'] ?? null,
            'stack' => $s['stack'] ?? null,
            // null: an agent that doesn't send them; [] a site without any.
            ...($aliases ? ['aliases' => array_key_exists('aliases', $s) ? json_encode(array_values((array) $s['aliases'])) : null] : []),
        ], (array) $data['systems']));

        if ($containers !== null) {
            $this->put(ScannerGuardAgentContainer::class, $id, array_map(fn (array $c): array => [
                'name' => $c['name'],
                'image' => $c['image'] ?? null,
                'version' => $c['version'] ?? null,
                'state' => $c['state'] ?? null,
                'status' => $c['status'] ?? null,
                'ports' => $c['ports'] ?? null,
                'project' => $c['project'] ?? null,
            ], $containers));
        }

        // target_agent_id is filled by resolveTargets(), right after.
        $this->put(ScannerGuardAgentDependency::class, $id, array_map(fn (array $d): array => [
            'from' => $d['from'],
            'to_ip' => $scannerGuard->canonicalIp($d['to_ip']),
            'to_port' => $d['to_port'],
            'kind' => $d['kind'] ?? null,
            'detected_by' => $d['detected_by'] ?? null,
            'target_agent_id' => null,
        ], (array) $data['dependencies']));

        // A finding still there keeps the day it first showed up; a new one
        // dates from this snapshot (not from now, so a rerun changes nothing).
        $firstSeen = ScannerGuardAgentFinding::query()->where('agent_id', $id)->toBase()->pluck('first_seen_at', 'key')->all();
        $collectedAt = $snapshot->collected_at;

        // inventory.ignore_findings and the active mutes of the panel: what you decided to live with never shows up.
        $ignore = (array) config('scanner-guard.inventory.ignore_findings', []);
        $ignored = array_values(array_merge(
            (array) ($ignore['*'] ?? []),
            (array) ($ignore[$agent->source] ?? []),
            $scannerGuard->hasTable(ScannerGuardFindingMute::class) ? ScannerGuardFindingMute::patternsFor($agent->source) : [],
        ));
        $findings = array_values(array_filter((array) $data['findings'], fn (array $f): bool => $ignored === [] || ! Str::is($ignored, (string) $f['id'])));

        if ($scannerGuard->hasTable(ScannerGuardAgentFindingHistory::class)) {
            $this->recordHistory($agent, $findings, $collectedAt);
        }

        $this->put(ScannerGuardAgentFinding::class, $id, array_map(fn (array $f): array => [
            'key' => $f['id'],
            'severity' => $f['severity'],
            'title' => $f['title'],
            'evidence' => $f['evidence'] ?? null,
            'first_seen_at' => (isset($firstSeen[$f['id']]) ? Carbon::parse($firstSeen[$f['id']])->min($collectedAt) : $collectedAt)->format('Y-m-d H:i:s'),
        ], $findings));
    }

    /**
     * Opens a history row for each finding the server didn't have and closes
     * the ones it no longer has. A new one is news (opened, alerted after the
     * commit) unless the server had no history yet: what it had when it
     * started reporting, or when the history table came, isn't.
     *
     * @param  list<array<string, mixed>>  $findings
     */
    protected function recordHistory(ScannerGuardAgent $agent, array $findings, Carbon $at): void
    {
        $known = ScannerGuardAgentFindingHistory::query()->where('agent_id', $agent->id)->exists();
        $open = ScannerGuardAgentFindingHistory::query()->where('agent_id', $agent->id)->open()->get()->keyBy('key');
        $current = [];

        foreach ($findings as $f) {
            $key = (string) $f['id'];
            $current[$key] = true;

            if ($open->has($key)) {
                continue;
            }

            $row = ScannerGuardAgentFindingHistory::query()->create([
                'agent_id' => $agent->id,
                'key' => $key,
                'severity' => (string) $f['severity'],
                'title' => Str::limit((string) $f['title'], 250),
                'opened_at' => $at,
            ]);

            if ($known) {
                $this->opened[] = $row;
            }
        }

        $gone = $open->keys()->reject(fn ($key): bool => isset($current[$key]))->all();
        if ($gone !== []) {
            ScannerGuardAgentFindingHistory::query()->where('agent_id', $agent->id)->open()
                ->whereIn('key', $gone)->update(['closed_at' => $at]);
        }
    }

    /**
     * Compares the services and sites of the snapshot with the ones the server
     * had (its rows, before put() replaces them) and logs each one that showed
     * up, changed (a service's version, a site's stack, the site an alias
     * points to, a container's image and version) or went away.
     *
     * @param  list<array<string, mixed>>  $services
     * @param  list<array<string, mixed>>  $systems
     * @param  list<array<string, mixed>>|null  $containers  null: not compared (an older agent, or the baseline)
     */
    protected function recordChanges(int $agentId, array $services, array $systems, Carbon $at, bool $aliases, ?array $containers = null): void
    {
        $rows = (fn ($model, array $columns) => $model::query()->where('agent_id', $agentId)->toBase()->get($columns)->map(fn ($r): array => (array) $r)->all());
        $sites = $rows(ScannerGuardAgentSystem::class, ['domain', 'stack', ...($aliases ? ['aliases'] : [])]);

        // ponytail: workers (no domain) left out, nothing stable names them
        $compare = [
            ScannerGuardAgentInventoryChange::SERVICE => [
                static::valuesByName($rows(ScannerGuardAgentService::class, ['name', 'version']), 'name', 'version'),
                static::valuesByName($services, 'name', 'version'),
            ],
            ScannerGuardAgentInventoryChange::SITE => [
                static::valuesByName($sites, 'domain', 'stack'),
                static::valuesByName($systems, 'domain', 'stack'),
            ],
        ];

        // Only between two snapshots that both carry them: the first one from an
        // updated agent is the baseline, not every name of the server showing up.
        $carried = fn (array $list, callable $has): bool => collect($list)->contains(fn (array $s): bool => filled($s['domain'] ?? null) && $has($s));
        if ($aliases
            && $carried($sites, fn (array $s): bool => $s['aliases'] !== null)
            && $carried($systems, fn (array $s): bool => array_key_exists('aliases', $s))) {
            $compare[ScannerGuardAgentInventoryChange::ALIAS] = [
                static::valuesByName(static::aliasRows($sites, decode: true), 'alias', 'domain'),
                static::valuesByName(static::aliasRows($systems), 'alias', 'domain'),
            ];
        }

        if ($containers !== null) {
            // "chatwoot/chatwoot v3.13.0": a new image or a new version is a change.
            $imageVersion = fn (array $list): array => array_map(fn (array $c): array => [
                'name' => $c['name'] ?? null,
                'image' => trim(($c['image'] ?? '').' '.($c['version'] ?? '')),
            ], $list);
            $compare[ScannerGuardAgentInventoryChange::CONTAINER] = [
                static::valuesByName($imageVersion($rows(ScannerGuardAgentContainer::class, ['name', 'image', 'version'])), 'name', 'image'),
                static::valuesByName($imageVersion($containers), 'name', 'image'),
            ];
        }

        $changes = [];
        foreach ($compare as $kind => [$before, $after]) {
            foreach (array_unique([...array_keys($before), ...array_keys($after)]) as $name) {
                $from = $before[$name] ?? null;
                $to = $after[$name] ?? null;

                if ($from !== $to) {
                    $changes[] = ['agent_id' => $agentId, 'kind' => $kind, 'name' => (string) $name, 'old_value' => $from, 'new_value' => $to, 'changed_at' => $at->format('Y-m-d H:i:s')];
                }
            }
        }

        foreach (array_chunk($changes, self::CHUNK) as $chunk) {
            ScannerGuardAgentInventoryChange::query()->insert($chunk);
        }
    }

    /**
     * One row per alias of a site: the alias and the site's domain.
     *
     * @param  array<array-key, array<string, mixed>>  $sites
     * @return list<array{alias: string, domain: string}>
     */
    protected static function aliasRows(array $sites, bool $decode = false): array
    {
        $out = [];
        foreach ($sites as $s) {
            $list = $decode && is_string($s['aliases'] ?? null) ? json_decode($s['aliases'], true) : ($s['aliases'] ?? null);
            foreach (filled($s['domain'] ?? null) && is_array($list) ? $list : [] as $alias) {
                $out[] = ['alias' => (string) $alias, 'domain' => (string) $s['domain']];
            }
        }

        return $out;
    }

    /**
     * Each name with its distinct values, sorted and joined (nginx on 80 and
     * 443 is one service). '' when it reports none: still there, so a null
     * keeps meaning "not on the server". Rows without a name are skipped.
     *
     * @param  array<array-key, array<string, mixed>>  $rows
     * @return array<string, string>
     */
    protected static function valuesByName(array $rows, string $nameKey, string $valueKey): array
    {
        $values = [];
        foreach ($rows as $row) {
            if (blank($row[$nameKey] ?? null)) {
                continue;
            }

            $name = Str::limit((string) $row[$nameKey], 255, '');
            $values[$name] ??= [];
            if (filled($row[$valueKey] ?? null)) {
                $values[$name][] = (string) $row[$valueKey];
            }
        }

        return array_map(function (array $list): string {
            $list = array_values(array_unique($list));
            sort($list);

            return Str::limit(implode(', ', $list), 255, '');
        }, $values);
    }

    /**
     * Replaces all of one agent's rows of a model.
     *
     * @param  class-string<ScannerGuardAgentIp|ScannerGuardAgentService|ScannerGuardAgentSystem|ScannerGuardAgentContainer|ScannerGuardAgentDependency|ScannerGuardAgentFinding>  $model
     * @param  list<array<string, mixed>>  $rows
     */
    protected function put(string $model, int $agentId, array $rows): void
    {
        $model::query()->where('agent_id', $agentId)->delete();

        foreach (array_chunk($rows, self::CHUNK) as $chunk) {
            $model::query()->insert(array_map(fn (array $row): array => ['agent_id' => $agentId] + $row, $chunk));
        }
    }

    /**
     * Points every dependency of the fleet at the server owning its IP: a
     * loopback address is the server itself, an IP only one server reports is
     * that server, and an IP several report (the same private range in two
     * networks) is the dependency's own server when it is one of them,
     * unknown otherwise. Unknown: null, an external node.
     */
    public static function resolveTargets(): void
    {
        /** @var array<string, list<int>> $owners */
        $owners = [];
        foreach (ScannerGuardAgentIp::query()->toBase()->get(['ip', 'agent_id']) as $row) {
            $owners[(string) $row->ip][] = (int) $row->agent_id;
        }

        // Its public IPs: inventory.public_ips (one or several), or where its requests come from.
        $scannerGuard = app(ScannerGuard::class);
        if ($scannerGuard->hasAgentColumn('public_ip')) {
            $panel = $scannerGuard->hasAgentColumn('public_ips');
            foreach (ScannerGuardAgent::query()->get(['id', 'source', 'public_ip', ...($panel ? ['public_ips'] : [])]) as $row) {
                foreach ($scannerGuard->agentPublicIps($row->source, $row->public_ip, $panel ? $row->public_ips : null) as $ip) {
                    $owners[$ip][] = (int) $row->id;
                }
            }
        }

        DB::transaction(function () use ($owners): void {
            $targets = ScannerGuardAgentDependency::query()->toBase()->distinct()->pluck('to_ip');

            foreach ($targets as $ip) {
                $ip = (string) $ip;
                $query = fn () => ScannerGuardAgentDependency::query()->where('to_ip', $ip);

                if (IpUtils::checkIp($ip, self::LOOPBACK)) {
                    $query()->update(['target_agent_id' => DB::raw('agent_id')]);

                    continue;
                }

                $ids = array_values(array_unique($owners[$ip] ?? []));

                if (count($ids) === 1) {
                    $query()->update(['target_agent_id' => $ids[0]]);

                    continue;
                }

                $query()->whereNotIn('agent_id', $ids)->update(['target_agent_id' => null]);

                if ($ids !== []) {
                    $query()->whereIn('agent_id', $ids)->update(['target_agent_id' => DB::raw('agent_id')]);
                }
            }
        });
    }
}
