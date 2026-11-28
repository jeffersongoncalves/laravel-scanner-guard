<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * A connection a server's site or service makes (database, cache, http...),
 * from its latest snapshot. target_agent_id is the server that owns to_ip,
 * null while no server in the fleet reports it.
 *
 * @property int $id
 * @property int $agent_id
 * @property string $from the site or service that connects
 * @property string $to_ip
 * @property int $to_port
 * @property string|null $kind mysql, redis, http...
 * @property string|null $detected_by env, ss...
 * @property int|null $target_agent_id
 * @property-read ScannerGuardAgent $agent
 * @property-read ScannerGuardAgent|null $target
 */
class ScannerGuardAgentDependency extends Model
{
    public $timestamps = false;

    protected $table = 'scanner_guard_agent_dependencies';

    protected $fillable = ['agent_id', 'from', 'to_ip', 'to_port', 'kind', 'detected_by', 'target_agent_id'];

    protected function casts(): array
    {
        return [
            'to_port' => 'integer',
            'target_agent_id' => 'integer',
        ];
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function target(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'target_agent_id');
    }
}
