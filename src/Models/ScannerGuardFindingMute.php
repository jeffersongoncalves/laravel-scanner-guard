<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * A finding someone decided to live with, set in the panel (the config's
 * inventory.ignore_findings, with a reason and an end). While active, the
 * finding is never stored nor on the map; once it expires, the next snapshot
 * brings it back as a new finding, and alerts again.
 *
 * @property int $id
 * @property string $source a server's source, or * for every server
 * @property string $pattern a finding id, * wildcards allowed
 * @property string|null $reason
 * @property string|null $muted_by
 * @property Carbon|null $expires_at null: until removed
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
class ScannerGuardFindingMute extends Model
{
    public const EVERY_SERVER = '*';

    protected $table = 'scanner_guard_finding_mutes';

    protected $fillable = ['source', 'pattern', 'reason', 'muted_by', 'expires_at'];

    protected function casts(): array
    {
        return ['expires_at' => 'datetime'];
    }

    /**
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeActive(Builder $query): Builder
    {
        return $query->where(fn (Builder $q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()));
    }

    public function isActive(): bool
    {
        return $this->expires_at === null || $this->expires_at->isFuture();
    }

    /**
     * The patterns active for a server, its own and the ones for every server.
     *
     * @return list<string>
     */
    public static function patternsFor(string $source): array
    {
        return static::query()->active()
            ->whereIn('source', [self::EVERY_SERVER, $source])
            ->pluck('pattern')->map(fn ($p): string => (string) $p)->values()->all();
    }
}
