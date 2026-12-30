<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Testing\Reporting\SecurityFinding;
use ArtisanPackUI\Security\Testing\Scanners\ConfigurationScanner;
use ArtisanPackUI\Security\Testing\Scanners\OwaspScanner;
use Illuminate\Support\Facades\Artisan;

it('reports disabled rate limiting', function (?string $key, bool $reported): void {
    if ($key !== null) {
        config([$key => false]);
    }

    foreach ([new ConfigurationScanner, new OwaspScanner(['A04'])] as $scanner) {
        $titles = array_map(fn (SecurityFinding $finding): string => $finding->title, $scanner->scan());

        expect(in_array('Rate Limiting Disabled', $titles, true))->toBe($reported);
    }
})->with([
    'enabled' => [null, false],
    'the shipped key' => ['artisanpack.security.rateLimiting.enabled', true],
    'the old key' => ['artisanpack.security.rateLimit.enabled', true],
]);

it('uses the configured baseline path', function (): void {
    config(['artisanpack.security.testing.baseline.path' => '/srv/baseline.json']);
    Artisan::call('security:baseline', ['action' => 'clear']);
    expect(Artisan::output())->toContain('No baseline file to clear');

    $path = tempnam(sys_get_temp_dir(), 'baseline');
    file_put_contents($path, '{"findings": []}');
    config(['artisanpack.security.testing.baseline.path' => $path]);

    $this->artisan('security:baseline', ['action' => 'show'])->expectsOutputToContain($path)->assertSuccessful();
    unlink($path);
});
