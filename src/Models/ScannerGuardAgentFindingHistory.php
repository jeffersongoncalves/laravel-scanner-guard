<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * When a finding of a server showed up and, once it no longer comes in the
 * snapshots (fixed, or muted), when it went away.
 *
 * @property int $id
 * @property int $agent_id
 * @property string $key
 * @property string $severity
 * @property string $title
 * @property Carbon $opened_at
 * @property Carbon|null $closed_at null: still open
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentFindingHistory extends Model
{
    public $timestamps = false;

    protected $table = 'scanner_guard_agent_finding_history';

    protected $fillable = ['agent_id', 'key', 'severity', 'title', 'opened_at', 'closed_at'];

    protected function casts(): array
    {
        return ['opened_at' => 'datetime', 'closed_at' => 'datetime'];
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }

    /**
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeOpen(Builder $query): Builder
    {
        return $query->whereNull('closed_at');
    }
}
