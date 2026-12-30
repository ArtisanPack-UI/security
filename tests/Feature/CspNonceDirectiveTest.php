<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Services\Csp\CspNonceGenerator;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Route;

it('renders @csp_nonce as a nonce attribute', function (): void {
    $nonce = app(CspNonceGenerator::class)->get();

    expect(Blade::render('<script @csp_nonce></script>'))->toBe("<script nonce=\"{$nonce}\"></script>")
        ->and(Blade::render('<x-csp-nonce />'))->toBe($nonce);
});

it('still works in views compiled by 2.2.0', function (): void {
    $generator = app(CspNonceGenerator::class);

    expect($generator->getNonce())->toBe($generator->get());
});

it('renders the nonce the header allows', function (): void {
    Route::get('/page', fn () => Blade::render('<script @csp_nonce></script>'))->middleware('csp');

    $response = $this->get('/page')->assertOk();
    preg_match('/nonce="([^"]+)"/', $response->getContent(), $match);

    expect($response->headers->get('Content-Security-Policy'))->toContain("'nonce-{$match[1]}'");
});
