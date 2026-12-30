<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Contracts\CspPolicyInterface;
use ArtisanPackUI\Security\Services\Csp\CspPolicyBuilder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

/**
 * Gets the policy for a request as a list of values by directive.
 *
 * @return array<string, list<string>>
 */
function cspDirectives(?string $middleware = 'csp'): array
{
    Route::get('/csp-sources', fn () => 'ok')->middleware($middleware);
    $directives = [];

    foreach (explode('; ', (string) test()->get('/csp-sources')->headers->get('Content-Security-Policy')) as $part) {
        $values = explode(' ', $part);
        $directives[array_shift($values)] = $values;
    }

    return $directives;
}

it('adds the configured sources to the policy', function (string $script, string $connect, string $frame): void {
    config(['artisanpack.security.csp.additionalSources' => [
        $script => ['https://cdn.example.com'],
        $connect => ['https://api.example.com'],
        $frame => 'https://video.example.com',
    ]]);

    $directives = cspDirectives();

    expect($directives['script-src'])->toContain('https://cdn.example.com')
        ->and($directives['script-src-elem'])->toContain('https://cdn.example.com')
        ->and($directives['connect-src'])->toContain('https://api.example.com')
        ->and($directives['frame-src'])->toBe(['https://video.example.com']);
})->with([
    'camelCase' => ['scriptSrc', 'connectSrc', 'frameSrc'],
    'kebab-case' => ['script-src', 'connect-src', 'frame-src'],
    'snake_case' => ['script_src', 'connect_src', 'frame_src'],
]);

it('applies the shipped font sources but does not open images to every host', function (): void {
    $directives = cspDirectives();

    expect($directives['style-src-elem'])->toContain('https://fonts.googleapis.com')
        ->and($directives['font-src'])->toContain('https://fonts.gstatic.com')
        ->and($directives['img-src'])->toBe(["'self'", 'data:', 'blob:']);
});

it('adds the configured sources to a preset chosen on the route', function (): void {
    config(['artisanpack.security.csp.additionalSources' => ['scriptSrc' => ['https://cdn.example.com']]]);

    $directives = cspDirectives('csp:strict');

    expect($directives['default-src'])->toBe(["'none'"])
        ->and($directives['script-src'])->toContain('https://cdn.example.com')
        ->and($directives)->toHaveKey('report-uri')
        ->and($directives)->not->toHaveKey('script-src-elem');
});

it('adds sources allowed at runtime to the element directives', function (): void {
    $csp = app(CspPolicyInterface::class)->forRequest(Request::create('/'));
    $csp->addDirective('script-src', ['https://js.example.com', "'strict-dynamic'"]);

    expect($csp->getBuilder()->getDirective('script-src-elem'))
        ->toContain('https://js.example.com')
        ->not->toContain("'strict-dynamic'");
});

it('lets hashed inline scripts through the element directive', function (): void {
    $builder = CspPolicyBuilder::create()->scriptSrc("'self'")->scriptSrcElem("'self'")->hashScript('alert(1)');

    expect($builder->getDirective('script-src-elem'))->toBe($builder->getDirective('script-src'))->toHaveCount(2);
});

it('can stop upgrading insecure requests', function (): void {
    config(['artisanpack.security.csp.upgradeInsecureRequests' => false]);

    expect(cspDirectives())->not->toHaveKey('upgrade-insecure-requests');
});

it('can block mixed content', function (): void {
    config(['artisanpack.security.csp.blockAllMixedContent' => true]);

    expect(cspDirectives())->toHaveKey('block-all-mixed-content');
});

it('shows the configured policy in security:csp:test', function (): void {
    config(['artisanpack.security.csp.additionalSources' => ['scriptSrc' => ['https://cdn.example.com']]]);

    $this->artisan('security:csp:test', ['--show-policy' => true])
        ->expectsOutputToContain('https://cdn.example.com')
        ->assertSuccessful();
});
