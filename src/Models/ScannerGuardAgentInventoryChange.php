<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * A service or site of a server that showed up, changed or went away between
 * two snapshots. For a service, old_value/new_value are the distinct versions it reports
 * (on any port), sorted and joined by ", "; for a site (a web server vhost),
 * its stack; for an alias (www.shop.test), the site's domain. '' when present
 * but unknown.
 *
 * @property int $id
 * @property int $agent_id
 * @property string $kind service | site | alias | container
 * @property string $name the service, the site's domain, the alias or the container
 * @property string|null $old_value null: it wasn't there
 * @property string|null $new_value null: it's gone
 * @property Carbon $changed_at the snapshot it was seen in
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentInventoryChange extends Model
{
    public const SERVICE = 'service';

    public const SITE = 'site';

    public const ALIAS = 'alias';

    /** A Docker container (agent 2.23.0+): its image and version, "chatwoot/chatwoot v3.13.0". */
    public const CONTAINER = 'container';

    public $timestamps = false;

    protected $table = 'scanner_guard_agent_inventory_changes';

    protected $fillable = ['agent_id', 'kind', 'name', 'old_value', 'new_value', 'changed_at'];

    protected function casts(): array
    {
        return ['changed_at' => 'datetime'];
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }
}
