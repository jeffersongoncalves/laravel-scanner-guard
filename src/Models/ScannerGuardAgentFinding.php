<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * A security finding on a server (a public Redis, an expiring certificate...),
 * from its latest snapshot.
 *
 * @property int $id
 * @property int $agent_id
 * @property string $key the agent's id for it, stable across snapshots
 * @property string $severity one of SEVERITIES
 * @property string $title
 * @property string|null $evidence
 * @property Carbon $first_seen_at
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentFinding extends Model
{
    /** Worst first. */
    public const SEVERITIES = ['critical', 'high', 'medium', 'low'];

    /** What counts as a severe finding. */
    public const SEVERE = ['critical', 'high'];

    public $timestamps = false;

    protected $table = 'scanner_guard_agent_findings';

    protected $fillable = ['agent_id', 'key', 'severity', 'title', 'evidence', 'first_seen_at'];

    protected function casts(): array
    {
        return ['first_seen_at' => 'datetime'];
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }

    /**
     * 0 for critical up to 3 for low, for sorting worst first.
     */
    public static function rank(string $severity): int
    {
        $rank = array_search($severity, self::SEVERITIES, true);

        return $rank === false ? count(self::SEVERITIES) : $rank;
    }
}
