<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * One of a server's addresses, from its latest snapshot.
 *
 * @property int $id
 * @property int $agent_id
 * @property string $ip
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentIp extends Model
{
    public $timestamps = false;

    protected $table = 'scanner_guard_agent_ips';

    protected $fillable = ['agent_id', 'ip'];

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }
}
