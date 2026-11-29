<?php

declare(strict_types=1);

namespace JeffersonGoncalves\ScannerGuard\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardBan;
use JeffersonGoncalves\ScannerGuard\ScannerGuard;
use JeffersonGoncalves\VisitorFingerprint\Contracts\GeoIpDriver;
use Symfony\Component\HttpFoundation\Response;

/**
 * Not auto-registered globally — attach it yourself to whichever route
 * group should get scanner protection, e.g. in bootstrap/app.php:
 *
 *   ->withMiddleware(fn ($middleware) => $middleware->appendToGroup('web', BlockScannerRequests::class))
 *
 * or via the `scanner-guard` route alias this package registers.
 */
class BlockScannerRequests
{
    public function __construct(protected ScannerGuard $scannerGuard) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! config('scanner-guard.enabled', true)) {
            return $next($request);
        }

        $ip = $request->ip();

        if (! $ip) {
            return $next($request);
        }

        if ($this->scannerGuard->isIpIgnored($ip)) {
            return $next($request);
        }

        $status = (int) config('scanner-guard.response_status', 404);

        // Cheapest checks first: config-only static blocklist, then already banned.
        if ($this->scannerGuard->isIpBlocked($ip)) {
            return response('', $status);
        }

        if ($this->scannerGuard->isBanned($ip)) {
            $this->scannerGuard->recoverRawIp($ip);

            return response('', $status);
        }

        $userAgentMatch = $this->scannerGuard->matchUserAgent($request->userAgent());

        if ($userAgentMatch !== null) {
            if (config('scanner-guard.user_agent_blocklist.action', 'ban') === 'ban') {
                $this->scannerGuard->ban($ip, ScannerGuardBan::REASON_USER_AGENT, $userAgentMatch, 1, $request->path(), $request->getHost());
            }

            return response('', $status);
        }

        $blocklist = (array) config('scanner-guard.asn_blocklist', []);

        if ($blocklist !== []) {
            $asn = app(GeoIpDriver::class)->resolve($ip)->asn;

            if ($this->scannerGuard->isAsnBlocked($asn)) {
                $this->scannerGuard->ban($ip, ScannerGuardBan::REASON_ASN, (string) $asn, 1, $request->path(), $request->getHost());

                return response('', $status);
            }
        }

        $matched = $this->scannerGuard->matchScannerPath($request->path());

        if ($matched === null) {
            return $this->countNotFound($request, $ip, $next($request));
        }

        $hits = $this->scannerGuard->registerHit($ip);

        if ($hits >= (int) config('scanner-guard.ban_threshold', 3)) {
            $this->scannerGuard->ban($ip, ScannerGuardBan::REASON_SCANNER_PATH, $matched, $hits, $request->path(), $request->getHost());

            return response('', $status);
        }

        return $this->countNotFound($request, $ip, $next($request));
    }

    /**
     * Opt-in 404-flood rule (not_found_threshold). Only sees responses from
     * the app itself — scanner-guard's own early returns never get here, so a
     * ban can't extend itself. The ban applies from the next request.
     */
    protected function countNotFound(Request $request, string $ip, Response $response): Response
    {
        $threshold = (int) config('scanner-guard.not_found_threshold');

        if ($threshold < 1 || $response->getStatusCode() !== 404) {
            return $response;
        }

        $hits = $this->scannerGuard->registerNotFoundHit($ip);

        if ($hits >= $threshold) {
            $this->scannerGuard->ban($ip, ScannerGuardBan::REASON_NOT_FOUND_FLOOD, '404', $hits, $request->path(), $request->getHost());
        }

        return $response;
    }
}
