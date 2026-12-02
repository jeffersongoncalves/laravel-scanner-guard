<?php

declare(strict_types=1);

use JeffersonGoncalves\ScannerGuard\Http\Requests\RecordAgentSnapshotRequest;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgent;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentContainer;
use JeffersonGoncalves\ScannerGuard\Models\ScannerGuardAgentInventoryChange;

function container(string $name, string $image, ?string $version, string $ports = ''): array
{
    return ['name' => $name, 'image' => $image, 'version' => $version, 'state' => 'running', 'status' => 'Up 3 days', 'ports' => $ports, 'project' => 'chatwoot'];
}

it('stores the docker containers of a server, replaced whole with each snapshot', function () {
    normalize('ocr', ['containers' => [
        container('chatwoot-rails-1', 'chatwoot/chatwoot', 'v3.13.0', '0.0.0.0:3000->3000/tcp, [::]:3000->3000/tcp'),
        container('portainer', 'portainer/portainer-ce', '2.21.4', '127.0.0.1:9443->9443/tcp'),
    ]], '2026-12-02 10:00:00');

    $rows = ScannerGuardAgent::query()->sole()->containers()->orderBy('name')->get();

    expect($rows->pluck('name')->all())->toBe(['chatwoot-rails-1', 'portainer'])
        ->and($rows[0]->only(['image', 'version', 'state', 'status', 'project']))->toBe(['image' => 'chatwoot/chatwoot', 'version' => 'v3.13.0', 'state' => 'running', 'status' => 'Up 3 days', 'project' => 'chatwoot'])
        ->and($rows[0]->publishesOnEveryAddress())->toBeTrue()
        ->and($rows[1]->publishesOnEveryAddress())->toBeFalse();

    // Docker removed: [] empties the list.
    normalize('ocr', ['containers' => []], '2026-12-02 10:05:00');
    expect(ScannerGuardAgentContainer::query()->count())->toBe(0);
});

it('keeps the containers when an older agent sends no containers key', function () {
    normalize('ocr', ['containers' => [container('evolution_api', 'atendai/evolution-api', '2.1.1')]], '2026-12-02 10:00:00');
    normalize('ocr', [], '2026-12-02 10:05:00');

    expect(ScannerGuardAgentContainer::query()->pluck('name')->all())->toBe(['evolution_api']);
});

it('logs a container that showed up, changed version or went away, from the second snapshot that carries them', function () {
    // An older agent, then the updated one: its containers are the baseline, not news.
    normalize('ocr', [], '2026-12-02 10:00:00');
    normalize('ocr', ['containers' => [
        container('chatwoot-rails-1', 'chatwoot/chatwoot', 'v3.13.0'),
        container('evolution_api', 'atendai/evolution-api', '2.1.1'),
    ]], '2026-12-02 10:05:00');
    expect(ScannerGuardAgentInventoryChange::query()->count())->toBe(0);

    normalize('ocr', ['containers' => [
        container('chatwoot-rails-1', 'chatwoot/chatwoot', 'v3.14.0'),
        container('portainer', 'portainer/portainer-ce', null),
    ]], '2026-12-02 10:10:00');

    $changes = ScannerGuardAgentInventoryChange::query()->orderBy('name')->get()
        ->map(fn ($c): array => [$c->kind, $c->name, $c->old_value, $c->new_value])->all();

    expect($changes)->toBe([
        ['container', 'chatwoot-rails-1', 'chatwoot/chatwoot v3.13.0', 'chatwoot/chatwoot v3.14.0'],
        ['container', 'evolution_api', 'atendai/evolution-api 2.1.1', null],
        ['container', 'portainer', null, 'portainer/portainer-ce'],
    ]);
});

it('accepts the containers of an agent snapshot and refuses a bad one', function () {
    $rules = (new RecordAgentSnapshotRequest)->rules();
    $validate = fn (array $containers) => validator(['containers' => $containers], array_intersect_key($rules, array_flip(array_filter(array_keys($rules), fn (string $k): bool => str_starts_with($k, 'containers')))));

    expect($validate([container('a', 'nginx', '1.27')])->passes())->toBeTrue()
        ->and($validate([['image' => 'nginx']])->passes())->toBeFalse() // no name
        ->and($validate([container(str_repeat('x', 256), 'nginx', null)])->passes())->toBeFalse();
});
