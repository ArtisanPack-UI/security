<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Console\Commands\TestSecurityHeaders;
use ArtisanPackUI\Security\Http\Middleware\SecurityHeadersMiddleware;
use ArtisanPackUI\Security\SecurityServiceProvider;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Route;

beforeEach(function (): void {
    Route::get('/headers', fn () => 'ok')->middleware('security.headers');
});

it('sends safe headers with the shipped config', function (): void {
    $this->get('https://localhost/headers')
        ->assertOk()
        ->assertHeader('Strict-Transport-Security', 'max-age=86400')
        ->assertHeader('X-Frame-Options', 'SAMEORIGIN')
        ->assertHeader('X-Content-Type-Options', 'nosniff')
        ->assertHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
        ->assertHeaderMissing('Content-Security-Policy');
});

it('does not send HSTS over plain HTTP', function (): void {
    $this->get('http://localhost/headers')
        ->assertHeaderMissing('Strict-Transport-Security')
        ->assertHeader('X-Frame-Options', 'SAMEORIGIN');
});

it('sends the defaults to apps whose published config lacks the key', function (): void {
    $published = config('artisanpack.security');
    unset($published['security-headers']);
    config(['artisanpack.security' => $published]);

    (new SecurityServiceProvider($this->app))->register();

    $this->get('/headers')->assertHeader('X-Frame-Options', 'SAMEORIGIN');
});

it('ships the same defaults in the config and the middleware', function (): void {
    $defaults = (new ReflectionClassConstant(SecurityHeadersMiddleware::class, 'DEFAULTS'))->getValue();

    expect(config('artisanpack.security.security-headers'))->toBe($defaults);
});

it('leaves a header the app set alone unless the config was changed', function (): void {
    Route::get('/own', fn () => (new Response('ok'))->header('X-Frame-Options', 'DENY'))->middleware('security.headers');

    $this->get('/own')->assertHeader('X-Frame-Options', 'DENY');

    config(['artisanpack.security.security-headers.X-Frame-Options' => 'ALLOWALL']);

    $this->get('/own')->assertHeader('X-Frame-Options', 'ALLOWALL');
});

it('works next to the csp middleware', function (): void {
    Route::get('/both', fn () => 'ok')->middleware(['csp', 'security.headers']);

    expect($this->get('/both')->headers->get('Content-Security-Policy'))->toContain("script-src 'self' 'nonce-");
});

it('keeps routes working when the middleware is turned off', function (string $alias, string $setting, string $header): void {
    $router = $this->app['router'];
    (fn () => $this->middleware = [])->call($router);
    config([$setting => false]);

    (fn () => $this->registerMiddleware())->call(new SecurityServiceProvider($this->app));
    Route::get('/off', fn () => 'ok')->middleware($alias);

    $this->get('/off')->assertOk()->assertHeaderMissing($header);
})->with([
    'security.headers' => ['security.headers', 'artisanpack.security.headers.enabled', 'X-Frame-Options'],
    'csp' => ['csp', 'artisanpack.security.csp.enabled', 'Content-Security-Policy'],
]);

it('advises raising the default HSTS max-age in steps', function () {
    $command = new TestSecurityHeaders;
    $result = (new ReflectionMethod($command, 'validateHsts'))->invoke($command, config('artisanpack.security.security-headers')['Strict-Transport-Security']);

    expect($result['status'])->toBe('pass')
        ->and($result['grade'])->toBe('B')
        ->and($result['message'])->toContain('in steps');
});
