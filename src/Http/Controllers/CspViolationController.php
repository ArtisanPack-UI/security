<?php

/**
 * CspViolationController controller.
 *
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      2.0.0
 */

declare(strict_types=1);

namespace ArtisanPackUI\Security\Http\Controllers;

use ArtisanPackUI\Security\Services\Csp\CspViolationHandler;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;

class CspViolationController extends Controller
{
    /**
     * Larger bodies are ignored. A report is a few kilobytes at most.
     */
    protected const MAX_BODY_BYTES = 65536;

    /**
     * Create a new controller instance.
     */
    public function __construct(
        protected CspViolationHandler $handler,
    ) {}

    /**
     * Handle a CSP violation report.
     *
     * Always answers 204: browsers ignore the answer, and anyone else has no
     * need to know what became of a report.
     */
    public function report(Request $request): Response
    {
        try {
            if ((int) $request->header('Content-Length') <= self::MAX_BODY_BYTES) {
                // A request can leave out its length, so never read more than one byte over the limit.
                $content = (string) stream_get_contents($request->getContent(true), self::MAX_BODY_BYTES + 1);

                if (strlen($content) <= self::MAX_BODY_BYTES) {
                    $this->handler->handlePayload(json_decode($content, true, 32));
                }
            }
        } catch (Throwable $e) {
            // Limited, because reports can be sent by anyone, any number of times.
            RateLimiter::attempt('artisanpack-csp-report-error', 1, fn () => report($e));
        }

        return response()->noContent();
    }
}
