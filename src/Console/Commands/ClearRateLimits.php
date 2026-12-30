<?php

/**
 * `ClearRateLimits` Artisan command.
 *
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      2.0.0
 */

declare(strict_types=1);

namespace ArtisanPackUI\Security\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\RateLimiter;
use Laravel\Sanctum\Sanctum;
use Throwable;

/**
 * Clears the counters of the package's own rate limiters.
 *
 * Laravel stores the counters of named limiters under a hash of the limiter's
 * name and key, so each limiter has to be cleared by name.
 */
class ClearRateLimits extends Command
{
    protected $signature = 'security:rate-limit:clear {--ip=} {--user=}';

    protected $description = 'Clear the rate limiter cache for a given IP address or user ID';

    public function handle(): int
    {
        $ip = (string) $this->option('ip');
        $user = (string) $this->option('user');

        if ($ip === '' && $user === '') {
            $this->error('You must provide either an --ip or a --user option.');

            return self::FAILURE;
        }

        if ($ip !== '') {
            $this->clear("IP: {$ip}", $this->limiterKeys($ip, ['artisanpack-csp-reports']) + [
                "api_guest_{$ip}" => 'api.rate_limit (guest)',
            ]);
        }

        if ($user !== '') {
            $this->clear("User ID: {$user}", $this->limiterKeys($user) + $this->tokenKeys($user));
        }

        $this->line('Limiters your application defines itself with another key are not included.');

        return self::SUCCESS;
    }

    /**
     * Clear the counters that exist and say which ones those were.
     *
     * @param  array<string, string>  $keys  Limiter names by cache key.
     */
    protected function clear(string $target, array $keys): void
    {
        $cleared = [];

        foreach ($keys as $key => $limiter) {
            $key = (string) $key;

            if (RateLimiter::attempts($key) > 0) {
                $cleared[] = $limiter;
            }

            RateLimiter::clear($key);
        }

        if ($cleared === []) {
            $this->warn("No active rate limits found for {$target}");

            return;
        }

        $this->info("Cleared rate limits for {$target}: ".implode(', ', array_unique($cleared)));
    }

    /**
     * Get the cache keys the `throttle` middleware uses for the configured limiters.
     *
     * @param  list<string>  $limiters  Limiters to add to the configured ones.
     * @return array<string, string>
     */
    protected function limiterKeys(string $key, array $limiters = []): array
    {
        // The plain key is for code that calls the RateLimiter itself.
        $keys = [$key => 'plain key'];

        foreach ([...array_keys((array) config('artisanpack.security.rateLimiting.limiters', [])), ...$limiters] as $name) {
            $keys[md5($name.$key)] = (string) $name;
            // Used after ThrottleRequests::shouldHashKeys(false).
            $keys["{$name}:{$key}"] = (string) $name;
        }

        return $keys;
    }

    /**
     * Get the cache keys the `api.rate_limit` middleware uses for a user's tokens.
     *
     * @return array<string, string>
     */
    protected function tokenKeys(string $user): array
    {
        try {
            $ids = Sanctum::personalAccessTokenModel()::query()->where('tokenable_id', $user)->pluck('id');
        } catch (Throwable) {
            $this->warn('The API tokens could not be read, so the limits of api.rate_limit were not cleared for this user.');

            return [];
        }

        return $ids->mapWithKeys(fn ($id): array => ["api_auth_{$user}_{$id}" => 'api.rate_limit'])->all();
    }
}
