<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Testing\Scanners\DependencyScanner;

/**
 * Reads the paths a scanner ended up with.
 *
 * @return array{0: string, 1: string}
 */
function dependencyScannerPaths(DependencyScanner $scanner): array
{
    return (fn (): array => [$this->composerLockPath, $this->packageLockPath])->call($scanner);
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
