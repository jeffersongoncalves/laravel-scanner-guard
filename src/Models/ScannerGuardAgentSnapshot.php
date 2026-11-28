<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * A full snapshot of one server, as posted by scanner-guard-agent 2.13.0+.
 * Validated keys only; NormalizeAgentSnapshot turns it into the agent's
 * services, systems, dependencies and findings.
 *
 * @property int $id
 * @property int $agent_id
 * @property string $schema
 * @property Carbon $collected_at
 * @property array<string, mixed> $payload
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentSnapshot extends Model
{
    /** The snapshot formats this version understands. */
    public const SCHEMAS = ['scanner-guard/snapshot@1'];

    protected $table = 'scanner_guard_agent_snapshots';

    protected $fillable = ['agent_id', 'schema', 'collected_at', 'payload'];

    protected function casts(): array
    {
        return [
            'collected_at' => 'datetime',
            'payload' => 'array',
        ];
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }
}
