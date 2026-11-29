<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * A listening service on a server, from its latest snapshot.
 *
 * @property int $id
 * @property int $agent_id
 * @property string $name
 * @property string $protocol tcp or udp
 * @property int|null $port
 * @property string|null $bind the address it listens on
 * @property string|null $version
 * @property string|null $manager systemd, supervisor...
 * @property string|null $firewall who a firewall lets reach it ("ufw: 10.0.0.5"), when it restricts a public bind
 * @property-read ScannerGuardAgent $agent
 */
class ScannerGuardAgentService extends Model
{
    /** Ports a public bind is expected on. */
    public const WEB_PORTS = [80, 443];

    public $timestamps = false;

    protected $table = 'scanner_guard_agent_services';

    protected $fillable = ['agent_id', 'name', 'protocol', 'port', 'bind', 'version', 'manager', 'firewall'];

    protected function casts(): array
    {
        return ['port' => 'integer'];
    }

    /** @return BelongsTo<ScannerGuardAgent, $this> */
    public function agent(): BelongsTo
    {
        return $this->belongsTo(ScannerGuardAgent::class, 'agent_id');
    }

    /** Services meant to be reached from outside, on whatever port: how the server is administered. */
    public const REACHABLE_SERVICES = ['sshd'];

    /**
     * Listens on every address, on a port other than the web ones, and isn't
     * sshd (on 22 or any other port): as for the agent's findings, it is
     * meant to be reached, and the agent's ssh rule guards it. Nor a service a
     * firewall only lets chosen addresses reach (agent 2.18.0+, the
     * add_firewall migration).
     */
    public function isExposed(): bool
    {
        return in_array($this->bind, ['0.0.0.0', '::'], true)
            && $this->port !== null
            && ! in_array($this->port, self::WEB_PORTS, true)
            && ! in_array($this->name, self::REACHABLE_SERVICES, true)
            && blank($this->getAttribute('firewall'));
    }
}
