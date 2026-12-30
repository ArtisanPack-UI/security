<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Http\Controllers\CspViolationController;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Support\Facades\Route;

/*
|--------------------------------------------------------------------------
| CSP Routes
|--------------------------------------------------------------------------
|
| These routes handle Content Security Policy violation reporting.
|
*/

if (config('artisanpack.security.csp.reporting.enabled', true)) {
    Route::post(
        config('artisanpack.security.csp.reporting.uri', '/csp-violation'),
        [CspViolationController::class, 'report'],
    )->middleware(ThrottleRequests::class.':artisanpack-csp-reports')
        ->name('csp.violation.report');
}
