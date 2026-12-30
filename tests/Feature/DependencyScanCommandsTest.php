<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Testing\Scanners\AdvisoryClient;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;

beforeEach(function (): void {
    $this->dir = sys_get_temp_dir().'/dependency-commands-'.bin2hex(random_bytes(4));
    File::makeDirectory($this->dir);
    File::put($this->dir.'/composer.lock', json_encode(['packages' => [
        ['name' => 'livewire/livewire', 'version' => 'v3.6.3', 'notification-url' => 'https://packagist.org/downloads/'],
    ]]));

    config([
        'artisanpack.security.testing.scanners.dependencies.composerLock' => $this->dir.'/composer.lock',
        'artisanpack.security.testing.scanners.dependencies.packageLock' => $this->dir.'/package-lock.json',
    ]);

    Http::preventStrayRequests();
});

afterEach(function (): void {
    File::deleteDirectory($this->dir);
});

function fakePackagist(string $severity = 'critical', int $status = 200): void
{
    Http::fake([AdvisoryClient::PACKAGIST_URL => Http::response(['advisories' => ['livewire/livewire' => [
        ['title' => 'RCE via <script>', 'cve' => 'CVE-2025-54068', 'affectedVersions' => '<3.6.4', 'severity' => $severity],
    ]]], $status)]);
}

it('fails on a published vulnerability', function (string $command, array $options): void {
    fakePackagist();

    expect(Artisan::call($command, $options))->toBe(1)
        ->and(Artisan::output())->not->toContain('passed');
})->with([
    'scan-dependencies' => ['security:scan-dependencies', []],
    'scan' => ['security:scan', ['--type' => 'dependencies']],
    'audit' => ['security:audit', ['--scanners' => 'dependencies']],
]);

it('passes when the installed version has no vulnerability', function (string $command, array $options): void {
    Http::fake([AdvisoryClient::PACKAGIST_URL => Http::response(['advisories' => ['livewire/livewire' => []]])]);

    expect(Artisan::call($command, $options))->toBe(0)
        ->and(Artisan::output())->toContain('passed');
})->with([
    'scan-dependencies' => ['security:scan-dependencies', []],
    'scan' => ['security:scan', ['--type' => 'dependencies']],
    'audit' => ['security:audit', ['--scanners' => 'dependencies']],
]);

it('never reports a failed lookup as passed', function (string $command, array $options, int $exitCode): void {
    fakePackagist(status: 500);

    expect(Artisan::call($command, $options))->toBe($exitCode)
        ->and(Artisan::output())->not->toContain('passed');
})->with([
    'scan-dependencies' => ['security:scan-dependencies', [], 2],
    'scan-dependencies, critical only' => ['security:scan-dependencies', ['--severity' => 'critical', '--fail-on' => 'critical'], 2],
    'scan-dependencies, never failing' => ['security:scan-dependencies', ['--fail-on' => 'none'], 0],
    'scan' => ['security:scan', ['--type' => 'dependencies'], 1],
    'scan, critical only' => ['security:scan', ['--type' => 'dependencies', '--fail-on' => 'critical'], 1],
    'audit' => ['security:audit', ['--scanners' => 'dependencies'], 1],
    'audit, critical only' => ['security:audit', ['--scanners' => 'dependencies', '--severity' => 'critical'], 1],
]);

it('says that vulnerabilities were not checked when offline', function (string $command, array $options): void {
    config(['artisanpack.security.testing.scanners.dependencies.online' => false]);

    expect(Artisan::call($command, $options))->toBe(0)
        ->and(Artisan::output())->not->toContain('passed')->toContain('checked for vulnerabilities');
})->with([
    'scan-dependencies' => ['security:scan-dependencies', []],
    'scan-dependencies, critical only' => ['security:scan-dependencies', ['--severity' => 'critical']],
    'scan' => ['security:scan', ['--type' => 'dependencies']],
    'audit' => ['security:audit', ['--scanners' => 'dependencies']],
]);

it('uses the local advisories given on the command line without going online', function (): void {
    File::put($this->dir.'/advisories.json', json_encode(['livewire/livewire' => [['cve' => 'CVE-1', 'affected_versions' => '<3.6.4', 'severity' => 'high']]]));

    $this->artisan('security:scan-dependencies', ['--advisories' => $this->dir.'/advisories.json'])
        ->expectsOutputToContain('CVE-1')
        ->assertExitCode(1);
});

it('stops when the local advisories are missing', function (): void {
    $this->artisan('security:scan-dependencies', ['--advisories' => $this->dir.'/nope.json'])
        ->expectsOutputToContain('Advisory database not found')
        ->assertExitCode(1);
});

it('scans only Composer packages with --composer', function (): void {
    File::put($this->dir.'/package-lock.json', json_encode(['packages' => ['node_modules/a' => ['version' => '1.0.0', 'resolved' => 'https://registry.npmjs.org/a/-/a.tgz']]]));
    Http::fake([AdvisoryClient::PACKAGIST_URL => Http::response(['advisories' => ['livewire/livewire' => []]])]);

    $this->artisan('security:scan-dependencies', ['--composer' => true])->assertExitCode(0);

    Http::assertSentCount(1);
});

it('leaves failed lookups out of a baseline', function (): void {
    fakePackagist(status: 500);

    $this->artisan('security:baseline', ['action' => 'create', '--path' => $this->dir.'/baseline.json'])
        ->expectsOutputToContain('lookup failed')
        ->assertSuccessful();

    expect(File::get($this->dir.'/baseline.json'))->not->toContain('Not Checked');
});

it('fails the audit when a scanner stops with an error', function (): void {
    config(['cors.allowed_origins' => 'not-a-list']);

    expect(Artisan::call('security:audit', ['--scanners' => 'owasp', '--severity' => 'critical']))->toBe(1)
        ->and(Artisan::output())->toContain('Security audit failed');
});

it('reports a scan that stops with an error as incomplete', function (array $options, int $exitCode): void {
    app()->bind(AdvisoryClient::class, fn () => throw new TypeError('Something broke'));

    expect(Artisan::call('security:scan-dependencies', $options))->toBe($exitCode)
        ->and(Artisan::output())
        ->toContain('Something broke')
        ->toContain('Scan incomplete')
        ->not->toContain('passed')
        ->not->toContain('No vulnerabilities found');
})->with([
    'default' => [[], 2],
    'critical only' => [['--severity' => 'critical', '--fail-on' => 'critical'], 2],
    'never failing' => [['--fail-on' => 'none'], 0],
]);
