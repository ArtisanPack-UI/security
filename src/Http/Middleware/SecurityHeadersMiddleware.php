<?php

/**
 * SecurityHeadersMiddleware route middleware.
 *
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      2.0.0
 */

declare(strict_types=1);

namespace ArtisanPackUI\Security\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class SecurityHeadersMiddleware
{
    /**
     * The values shipped in the config.
     *
     * @since 2.2.1
     *
     * @var array<string, string>
     */
    protected const DEFAULTS = [
        'Strict-Transport-Security' => 'max-age=31536000',
        'X-Frame-Options' => 'SAMEORIGIN',
        'X-Content-Type-Options' => 'nosniff',
        'Referrer-Policy' => 'strict-origin-when-cross-origin',
    ];

    /**
     * Add the headers in `artisanpack.security.security-headers` to the response.
     *
     * A header still at its shipped value never replaces one the application
     * set on the response itself. Any other configured value does.
     *
     * @since 2.0.0
     * @since 2.2.1 Sends Strict-Transport-Security over HTTPS only.
     */
    public function handle(Request $request, Closure $next): Response
    {
        /** @var Response $response */
        $response = $next($request);

        if (! config('artisanpack.security.headers.enabled', true)) {
            return $response;
        }

        $headers = config('artisanpack.security.security-headers', self::DEFAULTS);

        foreach ((array) $headers as $key => $value) {
            if ($value === null || $value === '') {
                continue;
            }

            if (strcasecmp($key, 'Strict-Transport-Security') === 0 && ! $request->isSecure()) {
                continue;
            }

            if ($response->headers->has($key) && $value === (self::DEFAULTS[$key] ?? null)) {
                continue;
            }

            $response->headers->set($key, $value);
        }

        return $response;
    }
}
