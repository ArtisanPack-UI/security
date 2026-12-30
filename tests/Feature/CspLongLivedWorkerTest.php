<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Facades\Csp;
use ArtisanPackUI\Security\Services\Csp\CspNonceGenerator;
use ArtisanPackUI\Security\Services\Csp\CspPolicyBuilder;
use ArtisanPackUI\Security\Services\Csp\CspPolicyService;
use ArtisanPackUI\Security\Services\Csp\Presets\CspPresetInterface;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;

function headerNonce(TestResponse $response): string
{
    preg_match("/'nonce-([^']+)'/", (string) $response->headers->get('Content-Security-Policy'), $match);

    return $match[1] ?? '';
}

it('sends each request its own nonce in a long-lived worker', function (): void {
    Route::get('/nonce', fn () => app(CspNonceGenerator::class)->get())->middleware('csp');

    $first = $this->get('/nonce');
    $this->app->forgetScopedInstances();
    $second = $this->get('/nonce');

    expect(headerNonce($first))->toBe($first->getContent())
        ->and(headerNonce($second))->toBe($second->getContent())
        ->and($second->getContent())->not->toBe($first->getContent());
});

it('does not carry sources or a cached facade over to the next request', function (): void {
    Csp::addDirective('script-src', 'https://js.example.com');
    $nonce = Csp::getNonce();

    $this->app->forgetScopedInstances();

    expect(Csp::getPolicy())->not->toContain('https://js.example.com')
        ->and(Csp::getNonce())->not->toBe($nonce);
});

it('keeps presets registered at boot', function (): void {
    app(CspPolicyService::class)->registerPreset('embed', new class implements CspPresetInterface
    {
        public function apply(CspPolicyBuilder $builder, string $nonce): CspPolicyBuilder
        {
            return $builder->defaultSrc("'self'")->frameAncestors('https://partner.example.com');
        }

        public function getName(): string
        {
            return 'embed';
        }

        public function getDescription(): string
        {
            return '';
        }
    });
    $this->app->forgetScopedInstances();

    Route::get('/embed', fn () => 'ok')->middleware('csp:embed');

    expect($this->get('/embed')->headers->get('Content-Security-Policy'))->toContain('frame-ancestors https://partner.example.com');
});

it('uses one nonce for a nested request and the page around it', function (): void {
    Route::get('/inner', fn () => Blade::render('<script @csp_nonce></script>'))->middleware('csp');
    Route::get('/outer', fn () => app('router')->dispatch(Request::create('/inner'))->getContent().Blade::render('<style @csp_nonce></style>'))->middleware('csp');

    $response = $this->get('/outer')->assertOk();
    preg_match_all('/nonce="([^"]+)"/', $response->getContent(), $matches);

    expect($matches[1])->toBe([headerNonce($response), headerNonce($response)]);
});

it('sends the policy with an error page', function (): void {
    $views = sys_get_temp_dir().'/csp-errors-'.bin2hex(random_bytes(4));
    File::ensureDirectoryExists($views.'/errors');
    File::put($views.'/errors/503.blade.php', '<script @csp_nonce></script>');
    config(['view.paths' => [$views]]);
    Route::get('/broken', fn () => abort(503))->middleware('csp');

    $response = $this->get('/broken')->assertStatus(503);
    File::deleteDirectory($views);

    expect(headerNonce($response))->not->toBe('')
        ->and($response->getContent())->toContain('nonce="'.headerNonce($response).'"');
});

it('makes nonces of the configured length', function (array $config, int $bytes): void {
    config(['artisanpack.security.csp' => $config + config('artisanpack.security.csp')]);

    expect(strlen(base64_decode(app(CspNonceGenerator::class)->get(), true)))->toBe($bytes);
})->with([
    'shipped' => [[], 16],
    'nonceLength' => [['nonceLength' => 32], 32],
    'the old key' => [['nonce' => ['length' => 24]], 24],
    'too short' => [['nonceLength' => 4], 16],
]);
