<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard;

use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentDependency;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFinding;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFindingHistory;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentService;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSystem;

/**
 * The fleet map, from the normalized inventory: one node per server that sent
 * a snapshot (plus one "external" node per IP a dependency points to outside
 * the fleet), edges grouping the dependencies by source server, target, kind
 * and port, and every finding worst first. The same array the topology route
 * returns as JSON.
 *
 * Node ids: the server's source, or "external:<ip>".
 */
class Topology
{
    /** How far back the resolved findings go. */
    public const RESOLVED_DAYS = 30;

    /**
     * @return array{
     *     summary: array{servers: int, systems: int, exposed_services: int, severe_findings: int},
     *     nodes: list<array<string, mixed>>,
     *     edges: list<array{from: string, to: string, kind: string|null, port: int, systems_count: int, systems: list<string>}>,
     *     findings: list<array<string, mixed>>,
     *     resolved: list<array{server: string, key: string, severity: string, title: string, opened_at: string, closed_at: string}>,
     * }
     */
    public function build(?string $group = null, ?string $tag = null): array
    {
        $guard = app(ScannerGuard::class);
        $labels = $guard->hasAgentColumn('tags');

        $agents = ScannerGuardAgent::query()
            ->whereNotNull('inventory_at')
            ->when($labels && filled($group), fn ($q) => $q->where('group', $group))
            ->when($labels && filled($tag), fn ($q) => $q->scopes(['withTag' => [(string) $tag]]))
            ->with(['ips', 'services', 'systems', 'findings', 'dependencies'])
            ->orderBy('source')
            ->get();

        // Every server, so an edge to one the filter leaves out still names it.
        $ids = ScannerGuardAgent::query()->whereNotNull('inventory_at')->pluck('source', 'id')->all();
        $shown = $agents->pluck('source')->flip()->all();
        $nodes = [];
        $externals = []; // by node id, after the servers
        $edges = [];
        $findings = [];
        $summary = ['servers' => $agents->count(), 'systems' => 0, 'exposed_services' => 0, 'severe_findings' => 0];

        foreach ($agents as $agent) {
            $summary['systems'] += $agent->systems->count();
            $summary['exposed_services'] += $agent->services->filter(fn (ScannerGuardAgentService $s): bool => $s->isExposed())->count();
            $summary['severe_findings'] += $agent->findings->whereIn('severity', ScannerGuardAgentFinding::SEVERE)->count();

            $nodes[] = $this->node($agent);

            foreach ($agent->findings as $finding) {
                $findings[] = [
                    'server' => $agent->source,
                    'hostname' => $agent->hostname,
                    'key' => $finding->key,
                    'severity' => $finding->severity,
                    'title' => $finding->title,
                    'evidence' => $finding->evidence,
                    'first_seen_at' => $finding->first_seen_at->toIso8601String(),
                ];
            }

            foreach ($agent->dependencies as $dep) {
                $resolved = $dep->target_agent_id !== null && isset($ids[$dep->target_agent_id]);
                $to = $resolved ? $ids[$dep->target_agent_id] : 'external:'.$dep->to_ip;

                $key = implode("\0", [$agent->source, $to, $dep->kind, $dep->to_port]);
                $edges[$key] ??= ['from' => $agent->source, 'to' => $to, 'kind' => $dep->kind, 'port' => $dep->to_port, 'from_systems' => []];
                $edges[$key]['from_systems'][$dep->from] = true;

                if (! $resolved) {
                    $externals[$to] ??= $this->externalNode($dep);
                } elseif (! isset($shown[$to])) {
                    // A server of the fleet the filter leaves out: a plain node with its name.
                    $externals[$to] ??= ['type' => 'filtered', 'id' => $to, 'hostname' => $to] + $this->externalNode($dep);
                }
            }
        }

        usort($findings, fn (array $a, array $b): int => [ScannerGuardAgentFinding::rank($a['severity']), $a['server'], $a['key']]
            <=> [ScannerGuardAgentFinding::rank($b['severity']), $b['server'], $b['key']]);

        return [
            'summary' => $summary,
            'nodes' => [...$nodes, ...array_values($externals)],
            'edges' => array_values(array_map(fn (array $e): array => [
                'from' => $e['from'],
                'to' => $e['to'],
                'kind' => $e['kind'],
                'port' => $e['port'],
                'systems_count' => count($e['from_systems']),
                // Which sites or processes of the server use it (a site's domain, a process name).
                'systems' => array_map('strval', array_keys($e['from_systems'])),
            ], $edges)),
            'findings' => $findings,
            'resolved' => $this->resolved($agents->pluck('source', 'id')->all()),
        ];
    }

    /**
     * The findings of these servers that went away in the last RESOLVED_DAYS
     * days (create_finding_tables migration), latest first.
     *
     * @param  array<int, string>  $sources  by agent id
     * @return list<array{server: string, key: string, severity: string, title: string, opened_at: string, closed_at: string}>
     */
    protected function resolved(array $sources): array
    {
        if ($sources === [] || ! app(ScannerGuard::class)->hasTable(ScannerGuardAgentFindingHistory::class)) {
            return [];
        }

        return ScannerGuardAgentFindingHistory::query()
            ->whereIn('agent_id', array_keys($sources))
            ->where('closed_at', '>=', now()->subDays(self::RESOLVED_DAYS))
            ->latest('closed_at')->limit(200)->get()
            ->map(fn (ScannerGuardAgentFindingHistory $h): array => [
                'server' => $sources[$h->agent_id],
                'key' => $h->key,
                'severity' => $h->severity,
                'title' => $h->title,
                'opened_at' => $h->opened_at->toIso8601String(),
                'closed_at' => (string) $h->closed_at?->toIso8601String(),
            ])->values()->all();
    }

    /**
     * @return array<string, mixed>
     */
    protected function node(ScannerGuardAgent $agent): array
    {
        $worst = $agent->findings
            ->map(fn (ScannerGuardAgentFinding $f): int => ScannerGuardAgentFinding::rank($f->severity))
            ->min();

        return [
            'id' => $agent->source,
            'type' => 'server',
            'hostname' => $agent->hostname,
            'ip' => $agent->ips->first()?->ip,
            'ips' => $agent->ips->pluck('ip')->all(),
            'public_ip' => $agent->public_ip,
            'public_ips' => app(ScannerGuard::class)->agentPublicIps($agent->source, $agent->public_ip, $agent->public_ips),
            'egress_ip' => $agent->egress_ip,
            'group' => $agent->group,
            'tags' => $agent->tags ?? [],
            'role' => $agent->role,
            'os' => $agent->os,
            'cpu_cores' => $agent->cpu_cores,
            'mem_gb' => $agent->mem_gb !== null ? (float) $agent->mem_gb : null,
            'metrics' => $agent->metrics,
            'status' => $agent->isInventoryStale() ? 'stale' : 'online',
            'collected_at' => $agent->inventory_at?->toIso8601String(),
            'last_snapshot_at' => $agent->snapshot_at?->toIso8601String(),
            'agent_version' => $agent->version,
            'services' => $agent->services->map(fn (ScannerGuardAgentService $s): array => [
                'name' => $s->name,
                'protocol' => $s->protocol,
                'port' => $s->port,
                'bind' => $s->bind,
                'version' => $s->version,
                'manager' => $s->manager,
                'firewall' => $s->getAttribute('firewall'),
                'exposed' => $s->isExposed(),
            ])->values()->all(),
            'systems' => $agent->systems->map(fn (ScannerGuardAgentSystem $s): array => [
                'domain' => $s->domain,
                'root' => $s->root,
                'stack' => $s->stack,
                // Its other names, from agents that send them (add_aliases migration).
                'aliases' => (array) $s->getAttribute('aliases'),
            ])->values()->all(),
            'worst_severity' => $worst === null ? null : ScannerGuardAgentFinding::SEVERITIES[$worst],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    protected function externalNode(ScannerGuardAgentDependency $dep): array
    {
        return [
            'id' => 'external:'.$dep->to_ip,
            'type' => 'external',
            'hostname' => null,
            'ip' => $dep->to_ip,
            'ips' => [$dep->to_ip],
            'public_ip' => null,
            'public_ips' => [],
            'egress_ip' => null,
            'group' => null,
            'tags' => [],
            'role' => 'external',
            'os' => null,
            'cpu_cores' => null,
            'mem_gb' => null,
            'metrics' => null,
            'status' => 'external',
            'collected_at' => null,
            'last_snapshot_at' => null,
            'agent_version' => null,
            'services' => [],
            'systems' => [],
            'worst_severity' => null,
        ];
    }
}
