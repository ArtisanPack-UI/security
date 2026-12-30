<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Testing\Reporting\SecurityFinding;
use ArtisanPackUI\Security\Testing\Scanners\AdvisoryClient;
use ArtisanPackUI\Security\Testing\Scanners\DependencyScanner;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;

beforeEach(function (): void {
    $this->dir = sys_get_temp_dir().'/dependency-scanner-'.bin2hex(random_bytes(4));
    File::makeDirectory($this->dir);
    Http::preventStrayRequests();
});

afterEach(function (): void {
    File::deleteDirectory($this->dir);
});

/**
 * Reads the paths a scanner ended up with.
 *
 * @return array{0: string, 1: string}
 */
function dependencyScannerPaths(DependencyScanner $scanner): array
{
    return (fn (): array => [$this->composerLockPath, $this->packageLockPath])->call($scanner);
}

/**
 * Writes a JSON file into the test's directory and returns its path.
 */
function dependencyFile(string $name, mixed $data): string
{
    $path = test()->dir.'/'.$name;
    File::put($path, is_string($data) ? $data : json_encode($data));

    return $path;
}

/**
 * @param  array<string, mixed>  $extra
 * @return array<string, mixed>
 */
function packagistPackage(string $name, string $version, array $extra = []): array
{
    return $extra + ['name' => $name, 'version' => $version, 'dist' => ['type' => 'zip'], 'notification-url' => 'https://packagist.org/downloads/'];
}

/**
 * @param  list<array<string, mixed>>  $packages
 */
function composerScanner(array $packages): DependencyScanner
{
    return (new DependencyScanner(dependencyFile('composer.lock', ['packages' => $packages, 'packages-dev' => []])))->only(true, false);
}

/**
 * @param  array<string, mixed>  $lock
 */
function npmScanner(array $lock): DependencyScanner
{
    return (new DependencyScanner(packageLockPath: dependencyFile('package-lock.json', $lock)))->only(false, true);
}

/**
 * @return array<string, mixed>
 */
function npmEntry(string $name, string $version): array
{
    return ['version' => $version, 'resolved' => "https://registry.npmjs.org/{$name}/-/x-{$version}.tgz"];
}

/**
 * @param  array<SecurityFinding>  $findings
 * @return list<string>
 */
function findingTitles(array $findings): array
{
    return array_map(fn (SecurityFinding $finding): string => $finding->title, array_values($findings));
}

it('resolves relative lock file paths from the base path', function (): void {
    expect(dependencyScannerPaths(new DependencyScanner('sub/composer.lock', 'package-lock.json')))
        ->toBe([base_path('sub/composer.lock'), base_path('package-lock.json')]);
});

it('uses absolute lock file paths as they are', function (string $path): void {
    expect(dependencyScannerPaths(new DependencyScanner($path, $path)))->toBe([$path, $path]);
})->with([
    'unix' => '/srv/app/composer.lock',
    'windows backslash' => 'C:\\app\\composer.lock',
    'windows slash' => 'd:/app/composer.lock',
    'unc' => '\\\\server\\share\\composer.lock',
]);

it('takes its lock files from the config', function (): void {
    config([
        'artisanpack.security.testing.scanners.dependencies.composerLock' => '/srv/a.lock',
        'artisanpack.security.testing.scanners.dependencies.packageLock' => 'b.json',
    ]);

    expect(dependencyScannerPaths(DependencyScanner::fromConfig()))->toBe(['/srv/a.lock', base_path('b.json')]);
});

it('finds Composer packages with published advisories', function (): void {
    Http::fake([AdvisoryClient::PACKAGIST_URL => Http::response(['advisories' => [
        'livewire/livewire' => [
            ['advisoryId' => 'PKSA-1', 'title' => "Remote code\nexecution", 'link' => 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', 'cve' => 'CVE-2025-54068', 'affectedVersions' => '>=3.0.0,<3.6.4|>=4.0.0,<4.0.1', 'severity' => 'critical'],
            ['advisoryId' => 'PKSA-2', 'title' => 'Old', 'link' => '', 'cve' => null, 'affectedVersions' => '<3.0', 'severity' => 'low'],
            ['advisoryId' => 'PKSA-3', 'title' => 'Unrated', 'link' => 'https://github.com/advisories/GHSA-dddd-eeee-ffff', 'cve' => null, 'affectedVersions' => '<4', 'severity' => null],
        ],
        'laravel/framework' => [],
    ]])]);

    $findings = composerScanner([packagistPackage('livewire/livewire', 'v3.6.3'), packagistPackage('laravel/framework', 'v12.0.0')])->scan();

    expect($findings)->toHaveCount(2)
        ->and($findings[0]->id)->toBe('CVE-2025-54068')
        ->and($findings[0]->severity)->toBe('critical')
        ->and($findings[0]->location)->toBe('livewire/livewire@v3.6.3')
        ->and($findings[0]->description)->toBe('Remote code execution')
        ->and($findings[1]->id)->toBe('GHSA-dddd-eeee-ffff')
        ->and($findings[1]->severity)->toBe('high');

    Http::assertSent(fn (Request $request): bool => $request->method() === 'POST'
        && $request->isForm()
        && $request['packages'] === ['livewire/livewire', 'laravel/framework']);
});

it('sends only packages that come from Packagist and reports the others', function (): void {
    Http::fake([AdvisoryClient::PACKAGIST_URL => Http::response(['advisories' => ['a/public' => []]])]);

    $findings = composerScanner([
        packagistPackage('a/public', '1.0.0'),
        packagistPackage('a/unknown', '1.0.0'),
        packagistPackage('a/branch', 'dev-main'),
        packagistPackage('acme/path', '1.0.0', ['dist' => ['type' => 'path']]),
        packagistPackage('acme/private', '1.0.0', ['notification-url' => 'https://repo.packagist.com/acme/downloads/']),
        packagistPackage('acme/fake', '1.0.0', ['notification-url' => 'https://packagist.org.evil.test/downloads/']),
        ['name' => 'acme/vcs', 'version' => '1.0.0', 'dist' => ['type' => 'zip']],
    ])->scan();

    Http::assertSent(fn (Request $request): bool => $request['packages'] === ['a/public', 'a/unknown']);

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->severity)->toBe('info')
        ->and($findings[0]->description)->toStartWith('6 Composer package(s) were not checked')
        ->and($findings[0]->metadata['packages'])->toEqualCanonicalizing(['a/unknown', 'a/branch', 'acme/path', 'acme/private', 'acme/fake', 'acme/vcs'])
        ->and(DependencyScanner::lookupFailed($findings))->toBeFalse()
        ->and(DependencyScanner::lookupSkipped($findings))->toBeFalse();
});

it('makes no request when no package is public', function (): void {
    Http::fake();

    composerScanner([['name' => 'acme/vcs', 'version' => '1.0.0']])->scan();
    npmScanner(['packages' => ['' => [], 'packages/ui' => ['version' => '1.0.0'], 'node_modules/ui' => ['resolved' => 'packages/ui', 'link' => true]]])->scan();

    Http::assertNothingSent();
});

it('reports a failed Composer lookup as a high finding', function (Closure $response): void {
    Http::fake([AdvisoryClient::PACKAGIST_URL => $response]);

    $findings = composerScanner([packagistPackage('a/b', '1.0.0')])->scan();

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->title)->toBe('Composer Vulnerabilities Not Checked')
        ->and($findings[0]->severity)->toBe('high')
        ->and(DependencyScanner::lookupFailed($findings))->toBeTrue();
})->with([
    'server error' => fn () => fn () => Http::response('', 503),
    'timeout' => fn () => fn () => throw new ConnectionException('timed out'),
    'html' => fn () => fn () => Http::response('<html>'),
    'no advisories key' => fn () => fn () => Http::response(['status' => 'error']),
    'advisories of a wrong type' => fn () => fn () => Http::response(['advisories' => ['a/b' => 'none']]),
    'advisory without versions' => fn () => fn () => Http::response(['advisories' => ['a/b' => [['title' => 'x']]]]),
]);

it('reports a version range it cannot read instead of hiding it', function (): void {
    Http::fake([AdvisoryClient::PACKAGIST_URL => Http::response(['advisories' => ['a/b' => [['title' => 'x', 'affectedVersions' => 'all of them', 'severity' => 'low']]]])]);

    expect(findingTitles(composerScanner([packagistPackage('a/b', '1.0.0')])->scan()))->toBe(['Vulnerable Package: a/b']);
});

it('finds npm packages with published advisories at every path', function (): void {
    Http::fake([AdvisoryClient::NPM_URL => Http::response([
        'lodash' => [['id' => 1, 'url' => 'https://github.com/advisories/GHSA-29mw-wpgm-hmr9', 'title' => 'ReDoS', 'severity' => 'moderate', 'vulnerable_versions' => '>=4.0.0 <4.17.21']],
        '@scope/b' => [['id' => 2, 'url' => '', 'title' => 'Bad', 'severity' => 'critical', 'vulnerable_versions' => '<1.0.0 || >=2.0.0 <2.1.0']],
    ])]);

    $findings = npmScanner(['lockfileVersion' => 3, 'packages' => [
        '' => ['name' => 'my-secret-app', 'version' => '1.0.0'],
        'node_modules/lodash' => npmEntry('lodash', '4.17.21'),
        'node_modules/a/node_modules/lodash' => npmEntry('lodash', '4.17.20'),
        'node_modules/a/node_modules/@scope/b' => npmEntry('@scope/b', '2.0.5'),
        'node_modules/alias' => ['name' => 'real-name'] + npmEntry('real-name', '1.0.0'),
        'node_modules/a' => npmEntry('a', '1.0.0'),
        'node_modules/a/node_modules/bundled' => ['version' => '3.0.0', 'inBundle' => true],
        'node_modules/@acme/private' => ['version' => '1.0.0', 'resolved' => 'https://npm.acme.test/private.tgz'],
        'node_modules/@acme/private/node_modules/secret-bundled' => ['version' => '1.0.0', 'inBundle' => true],
        'node_modules/from-git' => ['version' => '1.0.0', 'resolved' => 'git+ssh://git@github.com/acme/x.git#abc'],
        'node_modules/ui' => ['resolved' => 'packages/ui', 'link' => true],
        'packages/ui' => ['name' => '@acme/ui', 'version' => '1.0.0'],
    ]])->scan();

    Http::assertSent(fn (Request $request): bool => $request->data() === [
        'lodash' => ['4.17.21', '4.17.20'],
        '@scope/b' => ['2.0.5'],
        'real-name' => ['1.0.0'],
        'a' => ['1.0.0'],
        'bundled' => ['3.0.0'],
    ]);

    expect(array_map(fn (SecurityFinding $finding): array => [$finding->id, $finding->severity, $finding->location], array_slice($findings, 0, 2)))->toBe([
        ['GHSA-29mw-wpgm-hmr9', 'medium', 'lodash@4.17.20 (npm)'],
        ['NPM-2', 'critical', '@scope/b@2.0.5 (npm)'],
    ])
        ->and($findings)->toHaveCount(3)
        ->and($findings[2]->metadata['packages'])->toBe(['@acme/private', 'secret-bundled', 'from-git', '@acme/ui']);
});

it('reads version 1 npm lock files', function (): void {
    Http::fake([AdvisoryClient::NPM_URL => Http::response([])]);

    npmScanner(['lockfileVersion' => 1, 'dependencies' => [
        'a' => npmEntry('a', '1.0.0') + ['dependencies' => ['@scope/b' => npmEntry('@scope/b', '2.0.0')]],
        'c' => ['version' => 'git+https://github.com/acme/c.git'],
    ]])->scan();

    Http::assertSent(fn (Request $request): bool => $request->data() === ['a' => ['1.0.0'], '@scope/b' => ['2.0.0']]);
});

it('reports a failed npm lookup as a high finding', function (mixed $body, int $status): void {
    Http::fake([AdvisoryClient::NPM_URL => Http::response($body, $status)]);

    $findings = npmScanner(['packages' => ['node_modules/a' => npmEntry('a', '1.0.0')]])->scan();

    expect(findingTitles($findings))->toBe(['npm Vulnerabilities Not Checked'])
        ->and(DependencyScanner::lookupFailed($findings))->toBeTrue();
})->with([
    'rate limited' => ['', 429],
    'error object' => [['error' => 'Bad Request'], 200],
    'not json' => ['oops', 200],
]);

it('reports lock files it cannot read', function (string $content): void {
    $findings = (new DependencyScanner(dependencyFile('composer.lock', $content), dependencyFile('package-lock.json', $content === '{}' ? '[1' : $content)))->scan();

    expect(findingTitles($findings))->toBe(['Invalid composer.lock', 'Invalid package-lock.json'])
        ->and(DependencyScanner::lookupFailed($findings))->toBeTrue();
})->with(['truncated' => '{"packages": [', 'a string' => '"x"', 'no packages' => '{}']);

it('stays offline with local advisories', function (): void {
    Http::fake();

    $advisories = dependencyFile('advisories.json', [
        'acme/private' => [['cve' => 'CVE-1', 'title' => 'Bug', 'affected_versions' => '<2.0', 'severity' => 'high']],
        'lodash' => [['cve' => 'CVE-2', 'title' => 'Bug', 'affected_versions' => '<4.17.21', 'severity' => 'high']],
    ]);
    $composer = dependencyFile('composer.lock', ['packages' => [['name' => 'acme/private', 'version' => 'v1.5.0'], packagistPackage('a/b', '1.0.0')]]);
    $npm = dependencyFile('package-lock.json', ['packages' => ['node_modules/a/node_modules/lodash' => npmEntry('lodash', '4.17.20')]]);

    $findings = (new DependencyScanner($composer, $npm))->useLocalAdvisories($advisories)->scan();

    expect(array_map(fn (SecurityFinding $finding): string => $finding->id, $findings))->toBe(['CVE-1', 'CVE-2']);
    Http::assertNothingSent();
});

it('says so when the local advisories have no npm packages', function (): void {
    $findings = npmScanner(['packages' => ['node_modules/a' => npmEntry('a', '1.0.0')]])
        ->useLocalAdvisories(dependencyFile('advisories.json', ['a/b' => []]))
        ->scan();

    expect(findingTitles($findings))->toBe(['npm Vulnerabilities Not Checked'])
        ->and(DependencyScanner::lookupSkipped($findings))->toBeTrue();
});

it('reports local advisories it cannot read once', function (string $content): void {
    $findings = (new DependencyScanner(
        dependencyFile('composer.lock', ['packages' => [packagistPackage('a/b', '1.0.0')]]),
        dependencyFile('package-lock.json', ['packages' => ['node_modules/a' => npmEntry('a', '1.0.0')]]),
    ))->useLocalAdvisories(dependencyFile('advisories.json', $content))->scan();

    expect(findingTitles($findings))->toBe(['Vulnerabilities Not Checked'])
        ->and(DependencyScanner::lookupFailed($findings))->toBeTrue();
})->with(['not json' => '{', 'wrong shape' => '{"a/b": "x"}', 'entry of a wrong type' => '{"a/b": ["CVE-1"]}']);

it('says that nothing was checked when offline', function (): void {
    Http::fake();
    config(['artisanpack.security.testing.scanners.dependencies.online' => false]);

    $findings = (new DependencyScanner(
        dependencyFile('composer.lock', ['packages' => [packagistPackage('a/b', '1.0.0')]]),
        dependencyFile('package-lock.json', ['packages' => ['node_modules/a' => npmEntry('a', '1.0.0')]]),
    ))->scan();

    expect(findingTitles($findings))->toBe(['Composer Vulnerabilities Not Checked', 'npm Vulnerabilities Not Checked'])
        ->and($findings[0]->description)->toContain('were not checked for vulnerabilities')
        ->and(DependencyScanner::lookupSkipped($findings))->toBeTrue()
        ->and(DependencyScanner::lookupFailed($findings))->toBeFalse();
    Http::assertNothingSent();
});

it('mentions npm packages without a package-lock.json only when there is a package.json', function (): void {
    $scanner = (new DependencyScanner(packageLockPath: $this->dir.'/package-lock.json'))->only(false, true);

    expect($scanner->scan())->toBe([]);

    dependencyFile('package.json', []);

    expect(findingTitles($scanner->scan()))->toBe(['package-lock.json Not Found']);
});

it('still reports abandoned and old Composer packages', function (): void {
    Http::fake([AdvisoryClient::PACKAGIST_URL => Http::response(['advisories' => ['a/b' => []]])]);

    $findings = composerScanner([packagistPackage('a/b', '1.0.0', ['abandoned' => 'c/d', 'time' => '2015-01-01T00:00:00+00:00'])])->scan();

    expect(findingTitles($findings))->toBe(['Abandoned Package', 'Outdated Package']);
});

it('rates local advisories like published ones', function (mixed $severity, string $expected): void {
    $findings = composerScanner([packagistPackage('a/b', '1.0.0')])
        ->useLocalAdvisories(dependencyFile('advisories.json', ['a/b' => [['affected_versions' => '<2.0', 'severity' => $severity]]]))
        ->scan();

    expect(array_column($findings, 'severity'))->toBe([$expected]);
})->with([
    'capitalized' => ['High', 'high'],
    'moderate' => ['moderate', 'medium'],
    'unknown' => ['severe', 'high'],
    'missing' => [null, 'high'],
    'a list' => [['low'], 'high'],
]);

it('reports a local advisory without a usable range', function (array $advisory): void {
    $findings = composerScanner([packagistPackage('a/b', '1.0.0')])
        ->useLocalAdvisories(dependencyFile('advisories.json', ['a/b' => [$advisory + ['cve' => 'CVE-1']]]))
        ->scan();

    expect(array_column($findings, 'id'))->toBe(['CVE-1']);
})->with([
    'missing' => [['title' => 'Bug']],
    'empty' => [['affected_versions' => ' ']],
    'a list' => [['affected_versions' => ['<0.1']]],
    'a number' => [['affected_versions' => 2]],
]);

it('compares npm versions the way npm does', function (string $version, string $range, bool $affected): void {
    Http::fake([AdvisoryClient::NPM_URL => Http::response(['a' => [['title' => 'Bug', 'severity' => 'low', 'vulnerable_versions' => $range]]])]);

    $findings = npmScanner(['packages' => ['node_modules/a' => npmEntry('a', $version)]])->scan();

    expect(findingTitles($findings))->toBe($affected ? ['Vulnerable NPM Package: a'] : []);
})->with([
    'prerelease between two bounds' => ['1.2.3-beta.3', '>=1.2.3-beta.1 <1.2.3', true],
    'prerelease of the fixed version' => ['1.2.3-rc.1', '< 1.2.3', true],
    'the fixed version' => ['1.2.3', '>=1.2.3-beta.1 <1.2.3', false],
    'fixed in an earlier prerelease' => ['1.2.3-beta.3', '<1.2.3-beta.2', false],
    'prerelease of a later version' => ['1.3.0-beta.1', '<1.2.3', false],
    'second range' => ['2.0.0-beta.1', '<1.0.0 || >=1.5.0 <2.0.0', true],
    'prerelease name that has no order in Composer' => ['1.2.3-patch.1', '<1.2.3', true],
    'partial upper bound' => ['1.2.9', '<=1.2', true],
    'after a partial upper bound' => ['1.3.0', '<=1.2', false],
    'partial version' => ['1.2.9', '1.2', true],
    'hyphen range' => ['1.2.9', '1.0 - 1.2', true],
    'after a hyphen range' => ['1.3.0', '1.0 - 1.2', false],
    'every version' => ['1.0.0', '*', true],
]);
