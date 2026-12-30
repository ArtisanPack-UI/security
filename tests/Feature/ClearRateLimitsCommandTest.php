<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

beforeEach(function (): void {
    Route::get('/login-limited', fn () => 'ok')->middleware('throttle:login');
});

function exhaustLoginLimit(): void
{
    foreach (range(1, 5) as $_) {
        test()->get('/login-limited')->assertOk();
    }

    test()->get('/login-limited')->assertTooManyRequests();
}

it('clears the named limiters for an IP address', function (): void {
    exhaustLoginLimit();

    $this->artisan('security:rate-limit:clear', ['--ip' => '127.0.0.1'])
        ->expectsOutputToContain('Cleared rate limits for IP: 127.0.0.1: login')
        ->assertSuccessful();

    $this->get('/login-limited')->assertOk();
});

it('clears the named limiters for a user', function (): void {
    $this->actingAs((new User)->forceFill(['id' => 7]));
    exhaustLoginLimit();

    $this->artisan('security:rate-limit:clear', ['--user' => '7'])
        ->expectsOutputToContain('login')
        ->assertSuccessful();

    $this->get('/login-limited')->assertOk();
});

it('clears the API limits', function (): void {
    Schema::create('personal_access_tokens', function (Blueprint $table): void {
        $table->id();
        $table->string('tokenable_type');
        $table->unsignedBigInteger('tokenable_id');
    });
    DB::table('personal_access_tokens')->insert([
        ['id' => 3, 'tokenable_type' => 'user', 'tokenable_id' => 7],
        ['id' => 4, 'tokenable_type' => 'user', 'tokenable_id' => 8],
    ]);

    foreach (['api_guest_127.0.0.1', 'api_auth_7_3', 'api_auth_8_4'] as $key) {
        RateLimiter::hit($key);
    }

    $this->artisan('security:rate-limit:clear', ['--ip' => '127.0.0.1', '--user' => '7'])->assertSuccessful();

    expect(RateLimiter::attempts('api_guest_127.0.0.1'))->toBe(0)
        ->and(RateLimiter::attempts('api_auth_7_3'))->toBe(0)
        ->and(RateLimiter::attempts('api_auth_8_4'))->toBe(1);
});

it('does not claim to have cleared anything when there was nothing to clear', function (): void {
    Artisan::call('security:rate-limit:clear', ['--ip' => '10.9.8.7', '--user' => '7']);

    expect(Artisan::output())
        ->toContain('No active rate limits found for IP: 10.9.8.7')
        ->toContain('The API tokens could not be read')
        ->not->toContain('Cleared');
});

it('needs an IP address or a user', function (): void {
    $this->artisan('security:rate-limit:clear')->assertFailed();
});
