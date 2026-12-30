<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Livewire\CspDashboard;
use ArtisanPackUI\Security\Models\CspViolationReport;
use Illuminate\Foundation\Auth\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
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
