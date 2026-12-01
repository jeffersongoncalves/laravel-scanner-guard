<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * A site (web server vhost) or worker on a server, from its latest snapshot.
 *
 * @property int $id
 * @property int $agent_id
 * @property string|null $domain null for a worker
 * @property string|null $root
 * @property string|null $stack laravel (php8.3), proxy, redirect, horizon...
 * @property list<string>|null $aliases its other names (add_aliases migration); null when the agent doesn't send them
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentSystem extends Model
{
    public $timestamps = false;

    protected $table = 'scanner_guard_agent_systems';

    protected $fillable = ['agent_id', 'domain', 'root', 'stack', 'aliases'];

    protected function casts(): array
    {
        return ['aliases' => 'array'];
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }
}
