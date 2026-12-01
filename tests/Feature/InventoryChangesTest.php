<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentInventoryChange;

function service(string $name, ?string $version, int $port = 80): array
{
    return ['name' => $name, 'port' => $port, 'bind' => '0.0.0.0', 'version' => $version];
}

function site(?string $domain, string $stack): array
{
    return ['domain' => $domain, 'root' => '/var/www', 'stack' => $stack];
}

/** @return list<array{string, string, string|null, string|null, string}> */
function changes(): array
{
    // Sorted in PHP: the database collation orders '*' differently (pgsql).
    return ScannerGuardAgent::query()->sole()->inventoryChanges()->get()
        ->map(fn (ScannerGuardAgentInventoryChange $c): array => [$c->kind, $c->name, $c->old_value, $c->new_value, $c->changed_at->toDateTimeString()])
        ->sort()->values()->all();
}

it('keeps an audit trail of the services and sites of a server', function () {
    $before = [
        'services' => [service('nginx', '1.24.0'), service('nginx', '1.24.0', 443), service('mysqld', '8.0.36', 3306)],
        'systems' => [site('shop.test', 'laravel (php8.1)'), site('old.test', 'php (php7.4)'), site(null, 'horizon')],
    ];

    // The first inventory is the baseline; the same one again (and a rerun) changes nothing.
    normalize('web-01', $before, '2026-11-01 10:00:00');
    normalize('web-01', $before, '2026-11-01 10:05:00');
    normalize('web-01', $before, '2026-11-01 10:05:00');
    expect(ScannerGuardAgentInventoryChange::query()->count())->toBe(0);

    // nginx upgraded, mysqld gone, redis (reporting no version) installed;
    // shop.test moved to PHP 8.3, old.test removed, api.shop.test added.
    normalize('web-01', [
        'services' => [service('nginx', '1.26.2'), service('nginx', '1.26.2', 443), service('redis-server', null, 6379)],
        'systems' => [site('shop.test', 'laravel (php8.3)'), site('api.shop.test', 'laravel (php8.3)'), site(null, 'horizon')],
    ], '2026-11-01 10:10:00');

    // An older snapshot arriving late changes nothing.
    normalize('web-01', ['services' => [], 'systems' => []], '2026-11-01 10:07:00');

    expect(changes())->toBe([
        ['service', 'mysqld', '8.0.36', null, '2026-11-01 10:10:00'],
        ['service', 'nginx', '1.24.0', '1.26.2', '2026-11-01 10:10:00'],
        ['service', 'redis-server', null, '', '2026-11-01 10:10:00'],
        ['site', 'api.shop.test', null, 'laravel (php8.3)', '2026-11-01 10:10:00'],
        ['site', 'old.test', 'php (php7.4)', null, '2026-11-01 10:10:00'],
        ['site', 'shop.test', 'laravel (php8.1)', 'laravel (php8.3)', '2026-11-01 10:10:00'],
    ]);
});

it('logs the aliases of the sites, from the second snapshot that carries them', function () {
    // An older agent, then the updated one: its names are the baseline, not news.
    normalize('web-01', ['systems' => [site('shop.test', 'laravel (php8.3)')]], '2026-11-01 10:00:00');
    normalize('web-01', ['systems' => [site('shop.test', 'laravel (php8.3)') + ['aliases' => ['www.shop.test', 'old.shop.test']], site(null, 'horizon') + ['aliases' => null]]], '2026-11-01 10:05:00');
    expect(ScannerGuardAgentInventoryChange::query()->count())->toBe(0)
        ->and(ScannerGuardAgent::query()->sole()->systems()->whereNotNull('domain')->sole()->aliases)->toBe(['www.shop.test', 'old.shop.test']);

    // old.shop.test dropped, api.shop.test a proxy of its own with no alias.
    normalize('web-01', ['systems' => [
        site('shop.test', 'laravel (php8.3)') + ['aliases' => ['www.shop.test', '*.shop.test']],
        ['domain' => 'api.shop.test', 'root' => null, 'stack' => 'proxy', 'aliases' => null],
    ]], '2026-11-01 10:10:00');

    expect(changes())->toBe([
        ['alias', '*.shop.test', null, 'shop.test', '2026-11-01 10:10:00'],
        ['alias', 'old.shop.test', 'shop.test', null, '2026-11-01 10:10:00'],
        ['site', 'api.shop.test', null, 'proxy', '2026-11-01 10:10:00'],
    ]);
});

it('joins the versions of a service running several at once', function () {
    normalize('app-01', ['services' => [service('php-fpm', '8.3.14', 9000)]], '2026-11-01 10:00:00');
    normalize('app-01', ['services' => [service('php-fpm', '8.3.14', 9000), service('php-fpm', '7.4.33', 9001)]], '2026-11-01 10:05:00');

    expect(changes())->toBe([['service', 'php-fpm', '8.3.14', '7.4.33, 8.3.14', '2026-11-01 10:05:00']]);
});
