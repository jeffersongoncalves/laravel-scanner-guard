<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Support\Carbon;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Validator;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentFinding;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentSnapshot;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;

/**
 * A full server snapshot from scanner-guard-agent, signed exactly like a
 * forwarded ban (403 before any validation when it isn't). Every list is
 * required, even empty: the snapshot replaces the server's whole state, so a
 * missing key must not read as "nothing there".
 */
class RecordAgentSnapshotRequest extends FormRequest
{
    /** The verified X-Signature, for the replay check. */
    public string $signature = '';

    public function authorize(ScannerGuard $scannerGuard): bool
    {
        abort_unless($scannerGuard->hasTable(ScannerGuardAgentSnapshot::class), 404);

        $this->signature = $scannerGuard->verifyAgentRequest($this);

        return true;
    }

    /**
     * The signed JSON body only, never the unsigned query string.
     *
     * @return array<string, mixed>
     */
    public function validationData(): array
    {
        return $this->json()->all();
    }

    /**
     * @return array<string, mixed>
     */
    public function rules(): array
    {
        $tolerance = (int) config('scanner-guard.http.tolerance', 300);
        $name = ['nullable', 'string', 'max:100'];

        return [
            'schema' => ['required', 'string', Rule::in(ScannerGuardAgentSnapshot::SCHEMAS)],
            'source' => ['required', 'string', 'max:100'],
            'agent' => ['nullable', 'array'],
            'agent.name' => $name,
            'agent.version' => ['nullable', 'string', 'max:50'],
            // Seconds until the next snapshot, for the stale check.
            'interval' => ['nullable', 'integer', 'min:10', 'max:86400'],
            // Not ahead of this clock: a skewed one would make every later snapshot "older".
            'collected_at' => ['required', 'date', 'before_or_equal:'.now()->addSeconds($tolerance)->toIso8601String()],

            'host' => ['required', 'array'],
            'host.hostname' => ['required', 'string', 'max:255'],
            'host.ips' => ['present', 'array', 'max:64'],
            'host.ips.*' => ['ip'],
            'host.role' => ['nullable', 'string', 'max:30', 'regex:/^[a-z0-9_-]+$/'],
            'host.os' => $name,
            'host.cpu_cores' => ['nullable', 'integer', 'min:0', 'max:100000'],
            'host.mem_gb' => ['nullable', 'numeric', 'min:0', 'max:99999999'],

            'metrics' => ['nullable', 'array'],
            'metrics.cpu_pct' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'metrics.mem_pct' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'metrics.disk_pct' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'metrics.uptime_days' => ['nullable', 'numeric', 'min:0', 'max:100000'],

            'services' => ['present', 'array', 'max:1000'],
            'services.*' => ['array'],
            'services.*.name' => ['required', 'string', 'max:100'],
            'services.*.protocol' => ['nullable', Rule::in(['tcp', 'udp'])],
            'services.*.port' => ['nullable', 'integer', 'min:0', 'max:65535'],
            'services.*.bind' => ['nullable', 'ip'],
            'services.*.version' => $name,
            'services.*.manager' => ['nullable', 'string', 'max:50'],
            // Agent 2.18.0+: bound to every address, but a firewall only lets these in ("ufw: 10.0.0.5").
            'services.*.firewall' => ['nullable', 'string', 'max:255'],

            'systems' => ['present', 'array', 'max:1000'],
            'systems.*' => ['array'],
            'systems.*.domain' => ['nullable', 'string', 'max:255'],
            'systems.*.root' => ['nullable', 'string', 'max:500'],
            'systems.*.stack' => $name,
            // Newer agents: the site's other names (www.shop.test, *.shop.test), null when none.
            'systems.*.aliases' => ['nullable', 'array', 'max:100'],
            'systems.*.aliases.*' => ['string', 'max:255'],

            // Agent 2.23.0+: always sent ([] without docker); older agents leave it out.
            'containers' => ['sometimes', 'array', 'max:500'],
            'containers.*' => ['array'],
            'containers.*.name' => ['required', 'string', 'max:255'],
            'containers.*.image' => ['nullable', 'string', 'max:255'],
            'containers.*.version' => $name,
            'containers.*.state' => ['nullable', 'string', 'max:30'],
            'containers.*.status' => $name,
            'containers.*.ports' => ['nullable', 'string', 'max:500'],
            'containers.*.project' => $name,

            'dependencies' => ['present', 'array', 'max:5000'],
            'dependencies.*' => ['array'],
            'dependencies.*.from' => ['required', 'string', 'max:255'],
            'dependencies.*.to_ip' => ['required', 'ip'],
            'dependencies.*.to_port' => ['required', 'integer', 'min:1', 'max:65535'],
            'dependencies.*.kind' => ['nullable', 'string', 'max:50'],
            'dependencies.*.detected_by' => ['nullable', 'string', 'max:20'],

            'findings' => ['present', 'array', 'max:1000'],
            'findings.*' => ['array'],
            'findings.*.id' => ['required', 'string', 'max:150', 'distinct'],
            'findings.*.severity' => ['required', Rule::in(ScannerGuardAgentFinding::SEVERITIES)],
            'findings.*.title' => ['required', 'string', 'max:255'],
            'findings.*.evidence' => ['nullable', 'string', 'max:2000'],
        ];
    }

    /**
     * @return list<callable(Validator): void>
     */
    public function after(): array
    {
        return [function (Validator $validator): void {
            if ($validator->errors()->isNotEmpty()) {
                return;
            }

            $last = ScannerGuardAgent::query()->where('source', $this->json('source'))->value('snapshot_at');

            // The same one again (a retry after a lost answer) is fine, it's idempotent.
            if ($last !== null && $this->collectedAt()->lt(Carbon::parse($last))) {
                $validator->errors()->add('collected_at', 'A newer snapshot of this server was already received.');
            }
        }];
    }

    /**
     * collected_at in the app timezone (agents may run another one).
     */
    public function collectedAt(): Carbon
    {
        return Carbon::parse((string) $this->json('collected_at'))->setTimezone(config('app.timezone'));
    }
}
