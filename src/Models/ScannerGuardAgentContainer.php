<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * A Docker container of a server, running or not, from its latest snapshot
 * (agent 2.23.0+, the create_scanner_guard_agent_containers migration).
 *
 * @property int $id
 * @property int $agent_id
 * @property string $name
 * @property string|null $image without the tag: chatwoot/chatwoot
 * @property string|null $version the image tag, or its org.opencontainers.image.version label when the tag is latest
 * @property string|null $state running, exited, restarting...
 * @property string|null $status docker's own words: "Up 3 days"
 * @property string|null $ports the published ports, as docker lists them: "0.0.0.0:3000->3000/tcp"
 * @property string|null $project its docker compose project
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentContainer extends Model
{
    public $timestamps = false;

    protected $table = 'scanner_guard_agent_containers';

    protected $fillable = ['agent_id', 'name', 'image', 'version', 'state', 'status', 'ports', 'project'];

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }

    /** A port docker publishes on every address (0.0.0.0 or ::), reachable from outside unless a firewall says otherwise. */
    public function publishesOnEveryAddress(): bool
    {
        return preg_match('/(?:^|,\s*)(?:0\.0\.0\.0|\[::\]):\d+->/', (string) $this->ports) === 1;
    }
}
