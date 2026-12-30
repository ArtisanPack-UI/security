<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Livewire\CspDashboard;
use ArtisanPackUI\Security\Models\CspViolationReport;
use Illuminate\Foundation\Auth\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Gate;
use Livewire\Livewire;

uses(RefreshDatabase::class);

it('renders with recorded violations', function (): void {
    Gate::define('viewSecurityDashboard', fn (): bool => true);
    CspViolationReport::query()->create([
        'document_uri' => 'https://example.com',
        'blocked_uri' => 'https://evil.example/<script>',
        'violated_directive' => 'font-src',
        'fingerprint' => 'abc',
        'occurrence_count' => 1234,
        'first_seen_at' => now(),
        'last_seen_at' => now(),
    ]);

    Livewire::actingAs((new User)->forceFill(['id' => 1]))
        ->test(CspDashboard::class)
        ->assertOk()
        ->assertSee('1,234')
        ->assertSee('font-src')
        ->assertSee('https://evil.example/<script>')
        ->set('days', 1)
        ->assertSee('font-src');
});

it('renders without violations', function (): void {
    Gate::define('viewSecurityDashboard', fn (): bool => true);

    Livewire::actingAs((new User)->forceFill(['id' => 1]))
        ->test('csp-dashboard')
        ->assertSee('No violations recorded.');
});

it('is refused without the viewSecurityDashboard ability', function (): void {
    Livewire::test(CspDashboard::class)->assertForbidden();
});

it('renders a blocked address that is a number', function (): void {
    Gate::define('viewSecurityDashboard', fn (): bool => true);

    foreach (['123', str_repeat('é', 70)] as $index => $uri) {
        CspViolationReport::query()->create([
            'document_uri' => 'https://example.com',
            'blocked_uri' => $uri,
            'violated_directive' => 'font-src',
            'fingerprint' => "abc{$index}",
            'occurrence_count' => 2 - $index,
            'first_seen_at' => now(),
            'last_seen_at' => now(),
            'source_file' => $uri,
        ]);
    }

    $component = Livewire::actingAs((new User)->forceFill(['id' => 1]))->test(CspDashboard::class)->assertOk();

    expect(array_column($component->get('topBlockedUris'), 'uri'))->toBe(['123', str_repeat('é', 47).'...'])
        ->and(array_column($component->get('recentViolations'), 'blocked_uri'))
        ->toEqualCanonicalizing(['123', str_repeat('é', 27).'...']);

    expect(Artisan::call('security:csp:stats', ['--detailed' => true]))->toBe(0)
        ->and(Artisan::output())->toContain('| 123 ')
        ->toContain('| '.str_repeat('é', 57).'...')
        ->toContain('| ...'.str_repeat('é', 47).' ');
});
