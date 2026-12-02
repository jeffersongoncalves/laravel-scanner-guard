<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Carbon;

/**
 * A server agent (scanner-guard-agent) as last reported by its heartbeat.
 * One row per source, updated on every heartbeat. With snapshots (agent
 * 2.11.0+) it is also the server of the inventory: host columns here, the
 * rest in the has-many relations.
 *
 * @property int $id
 * @property string $source
 * @property string|null $group set in the panel: production, a client...
 * @property list<string>|null $tags set in the panel
 * @property string|null $hostname
 * @property string|null $role app, worker, db, legacy...
 * @property string|null $version
 * @property string|null $update_to the release it is asked to update to (requestAgentUpdate())
 * @property string|null $update_error why its last update failed
 * @property string|null $os
 * @property int|null $cpu_cores
 * @property string|null $mem_gb decimal
 * @property array{cpu_pct?: float|int|null, mem_pct?: float|int|null, disk_pct?: float|int|null, uptime_days?: float|int|null}|null $metrics
 * @property int|null $snapshot_interval seconds
 * @property Carbon|null $snapshot_at collected_at of the newest snapshot received
 * @property Carbon|null $inventory_at collected_at of the snapshot the inventory comes from
 * @property list<string>|null $addresses
 * @property string|null $public_ip where it answers: inventory.public_ips, or where its requests come from
 * @property list<string>|null $public_ips set in the panel: every public IP it answers on, over inventory.public_ips
 * @property string|null $egress_ip where its requests come from (the NAT it leaves through)
 * @property list<string>|null $rules
 * @property int $active_bans
 * @property Carbon|null $started_at
 * @property Carbon $last_seen_at
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
class ScannerGuardAgent extends Model
{
    /** Seconds without a heartbeat before an agent counts as offline. */
    public const STALE_AFTER = 300;

    /** A scanner-guard-agent release, the only thing an update request may name. */
    public const RELEASE_VERSION = '/^\d{1,4}\.\d{1,4}\.\d{1,4}$/';

    protected $table = 'scanner_guard_agents';

    protected $fillable = [
        'source',
        'group',
        'tags',
        'hostname',
        'role',
        'version',
        'update_to',
        'update_error',
        'os',
        'cpu_cores',
        'mem_gb',
        'metrics',
        'snapshot_interval',
        'snapshot_at',
        'inventory_at',
        'addresses',
        'public_ip',
        'public_ips',
        'egress_ip',
        'rules',
        'active_bans',
        'started_at',
        'last_seen_at',
    ];

    protected static function booted(): void
    {
        // However they are typed, tags are stored one way, so filters and groups match.
        static::saving(function (self $agent): void {
            if ($agent->isDirty('tags')) {
                $agent->tags = $agent->tags === null ? null : (static::normalizeTags($agent->tags) ?: null);
            }
            if ($agent->isDirty('group')) {
                $agent->group = filled($group = trim((string) $agent->group)) ? mb_substr($group, 0, 100) : null;
            }
        });
    }

    protected function casts(): array
    {
        return [
            'rules' => 'array',
            'tags' => 'array',
            'public_ips' => 'array',
            'addresses' => 'array',
            'metrics' => 'array',
            'cpu_cores' => 'integer',
            'mem_gb' => 'decimal:2',
            'snapshot_interval' => 'integer',
            'snapshot_at' => 'datetime',
            'inventory_at' => 'datetime',
            'active_bans' => 'integer',
            'started_at' => 'datetime',
            'last_seen_at' => 'datetime',
        ];
    }

    /** @return HasMany<ScannerGuardAgentSnapshot, $this> */
    public function snapshots(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentSnapshot::class, 'agent_id');
    }

    /** @return HasMany<ScannerGuardAgentIp, $this> */
    public function ips(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentIp::class, 'agent_id');
    }

    /** @return HasMany<ScannerGuardAgentService, $this> */
    public function services(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentService::class, 'agent_id');
    }

    /** @return HasMany<ScannerGuardAgentContainer, $this> */
    public function containers(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentContainer::class, 'agent_id');
    }

    /** @return HasMany<ScannerGuardAgentInventoryChange, $this> */
    public function inventoryChanges(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentInventoryChange::class, 'agent_id');
    }

    /** @return HasMany<ScannerGuardAgentSystem, $this> */
    public function systems(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentSystem::class, 'agent_id');
    }

    /** @return HasMany<ScannerGuardAgentDependency, $this> */
    public function dependencies(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentDependency::class, 'agent_id');
    }

    /** @return HasMany<ScannerGuardAgentFinding, $this> */
    public function findings(): HasMany
    {
        return $this->hasMany(ScannerGuardAgentFinding::class, 'agent_id');
    }

    /**
     * Trimmed, lower-cased, without duplicates or empties, sorted: "Forge, legacy , forge" is ["forge", "legacy"].
     *
     * @param  iterable<mixed>|null  $tags
     * @return list<string>
     */
    public static function normalizeTags(?iterable $tags): array
    {
        $out = [];
        foreach ($tags ?? [] as $tag) {
            $tag = mb_strtolower(trim((string) $tag));
            if ($tag !== '') {
                $out[] = mb_substr($tag, 0, 50);
            }
        }
        $out = array_values(array_unique($out));
        sort($out);

        return $out;
    }

    /**
     * Every tag used by an agent, sorted.
     *
     * @return list<string>
     */
    public static function allTags(): array
    {
        return static::normalizeTags(static::query()->whereNotNull('tags')->pluck('tags')->flatten());
    }

    /**
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeWithTag(Builder $query, string $tag): Builder
    {
        return $query->whereJsonContains('tags', mb_strtolower($tag));
    }

    /**
     * Asked to update and not running that release yet.
     */
    public function isUpdatePending(): bool
    {
        return $this->update_to !== null && ($this->version === null || version_compare($this->version, $this->update_to, '<'));
    }

    /**
     * No snapshot for stale_after_intervals times the agent's interval. False
     * for an agent that never sent one (only heartbeats, older agents).
     */
    public function isInventoryStale(): bool
    {
        if ($this->snapshot_at === null) {
            return false;
        }

        $interval = $this->snapshot_interval ?: (int) config('scanner-guard.inventory.default_interval', 300);

        return $this->snapshot_at->lt(now()->subSeconds($interval * (int) config('scanner-guard.inventory.stale_after_intervals', 3)));
    }

    public function isOnline(int $staleAfter = self::STALE_AFTER): bool
    {
        return $this->last_seen_at->gt(now()->subSeconds($staleAfter));
    }

    /**
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeOnline(Builder $query, int $staleAfter = self::STALE_AFTER): Builder
    {
        return $query->where('last_seen_at', '>', now()->subSeconds($staleAfter));
    }

    /**
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeOffline(Builder $query, int $staleAfter = self::STALE_AFTER): Builder
    {
        return $query->where('last_seen_at', '<=', now()->subSeconds($staleAfter));
    }
}
