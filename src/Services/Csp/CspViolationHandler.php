<?php

/**
 * CspViolationHandler CSP service.
 *
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      2.0.0
 */

declare(strict_types=1);

namespace ArtisanPackUI\Security\Services\Csp;

use ArtisanPackUI\Security\Contracts\SecurityEventLoggerInterface;
use ArtisanPackUI\Security\Events\CspViolationReceived;
use ArtisanPackUI\Security\Models\CspViolationReport;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;

/**
 * Handles CSP violation reports from browsers.
 */
class CspViolationHandler
{
    protected const MAX_REPORTS_PER_REQUEST = 20;

    protected const VIOLATED_DIRECTIVE_KEYS = ['violated-directive', 'violatedDirective'];

    protected const EFFECTIVE_DIRECTIVE_KEYS = ['effective-directive', 'effectiveDirective'];

    /**
     * Create a new violation handler instance.
     */
    public function __construct(
        protected ?SecurityEventLoggerInterface $logger = null,
    ) {}

    /**
     * Handle the decoded body of a report request.
     *
     * Browsers send either one `{"csp-report": {...}}` object (`report-uri`)
     * or a list of `{"type": "csp-violation", "body": {...}}` objects
     * (Reporting API, `report-to`). Such a list can hold reports of other
     * types, which are ignored.
     *
     * @since 2.2.1
     */
    public function handlePayload(mixed $payload): void
    {
        $reports = is_array($payload) && $payload !== [] && array_is_list($payload)
            ? array_slice($payload, 0, self::MAX_REPORTS_PER_REQUEST)
            : [$payload];

        foreach ($reports as $report) {
            if (is_array($report) && isset($report['type']) && ! isset($report['csp-report']) && $report['type'] !== 'csp-violation') {
                continue;
            }

            $this->handle(is_array($report) ? $report : []);
        }
    }

    /**
     * Handle a CSP violation report.
     *
     * @param  array<string, mixed>  $report
     */
    public function handle(array $report): ?CspViolationReport
    {
        $cspReport = $this->unwrap($report);

        // Validate the report has required fields
        if (! $this->validateReport($cspReport)) {
            // Anyone can send these, so log one a minute and none of what was sent.
            RateLimiter::attempt(
                'artisanpack-csp-invalid-report',
                1,
                fn () => Log::warning('CSP: Invalid violation report received. Further ones are not logged for a minute.'),
            );

            return null;
        }

        // Normalize the report data
        $data = $this->normalizeReport($cspReport);

        // Check if we should store violations
        if (! config('artisanpack.security.csp.reporting.storeViolations', true)) {
            // Just log and dispatch event without storing
            $this->logViolation($data);

            return null;
        }

        $violation = $this->store($data);

        // Dispatch event for real-time monitoring
        event(new CspViolationReceived($violation));

        // Log to security events if enabled
        if (config('artisanpack.security.csp.reporting.logToSecurityEvents', true)) {
            $this->logSecurityEvent($violation);
        }

        doAction('ap.security.csp.violationHandled', $violation);

        return $violation;
    }

    /**
     * Get the report itself out of either wrapper.
     *
     * @param  array<string, mixed>  $report
     * @return array<string, mixed>
     */
    protected function unwrap(array $report): array
    {
        if (isset($report['csp-report'])) {
            return is_array($report['csp-report']) ? $report['csp-report'] : [];
        }

        if (is_array($report['body'] ?? null)) {
            return $report['body'] + ['documentURL' => $report['url'] ?? null];
        }

        return $report;
    }

    /**
     * Count a violation, creating its record the first time it is seen.
     *
     * @param  array<string, mixed>  $data
     */
    protected function store(array $data): CspViolationReport
    {
        // The values are cleaned first, so pages that differ only in their query string count as one.
        $fingerprint = CspViolationReport::generateFingerprint([
            'document-uri' => $data['document_uri'],
            'blocked-uri' => $data['blocked_uri'],
            'violated-directive' => $data['violated_directive'],
            'source-file' => $data['source_file'],
            'line-number' => $data['line_number'],
        ]);

        // createOrFirst() relies on the unique index, so two requests can't both create the record.
        $violation = CspViolationReport::query()->where('fingerprint', $fingerprint)->first()
            ?? CspViolationReport::query()->createOrFirst(['fingerprint' => $fingerprint], array_merge($data, [
                'occurrence_count' => 1,
                'first_seen_at' => now(),
                'last_seen_at' => now(),
            ]));

        if ($violation->wasRecentlyCreated) {
            $this->enforceStorageLimit($violation);
        } else {
            // Adds one in the database, so simultaneous reports are all counted.
            $violation->increment('occurrence_count', 1, ['last_seen_at' => now()]);
        }

        return $violation;
    }

    /**
     * Delete the records seen longest ago when there are more than `maxStoredViolations`.
     */
    protected function enforceStorageLimit(CspViolationReport $newest): void
    {
        $limit = (int) config('artisanpack.security.csp.reporting.maxStoredViolations', 10000);

        if ($limit < 1) {
            return;
        }

        $excess = CspViolationReport::query()->count() - $limit;

        if ($excess < 1) {
            return;
        }

        // A table that is far over the limit shrinks over several requests.
        $ids = CspViolationReport::query()
            ->whereKeyNot($newest->getKey())
            ->orderBy('last_seen_at')
            ->orderBy('id')
            ->limit(min($excess, 500))
            ->pluck('id');

        CspViolationReport::query()->whereKey($ids)->delete();
    }

    /**
     * Validate that the report contains required fields.
     *
     * @param  array<string, mixed>  $report
     */
    protected function validateReport(array $report): bool
    {
        // At minimum, we need a violated directive
        return $this->getDirective($report, self::VIOLATED_DIRECTIVE_KEYS) !== null
            || $this->getDirective($report, self::EFFECTIVE_DIRECTIVE_KEYS) !== null;
    }

    /**
     * Normalize report data from different CSP report formats.
     *
     * Everything in a report can be made up by whoever sends it, so each value
     * is cut to the size of its column.
     *
     * @param  array<string, mixed>  $report
     * @return array<string, mixed>
     */
    protected function normalizeReport(array $report): array
    {
        $violated = $this->getDirective($report, self::VIOLATED_DIRECTIVE_KEYS);
        $effective = $this->getDirective($report, self::EFFECTIVE_DIRECTIVE_KEYS);

        return [
            'document_uri' => $this->getUri($report, ['document-uri', 'documentUri', 'documentURL']) ?? '',
            'blocked_uri' => $this->getUri($report, ['blocked-uri', 'blockedUri', 'blockedURL']),
            'violated_directive' => $violated ?? $effective ?? '',
            'effective_directive' => $effective,
            'original_policy' => $this->getPolicy($report),
            'disposition' => $this->getValue($report, ['disposition']) === 'report' ? 'report' : 'enforce',
            'referrer' => $this->getUri($report, ['referrer']),
            'script_sample' => $this->getValue($report, ['script-sample', 'scriptSample', 'sample'], 255),
            'source_file' => $this->getUri($report, ['source-file', 'sourceFile']),
            'line_number' => $this->getIntValue($report, ['line-number', 'lineNumber']),
            'column_number' => $this->getIntValue($report, ['column-number', 'columnNumber']),
            'status_code' => $this->getValue($report, ['status-code', 'statusCode'], 10),
            'user_agent' => $this->getValue(['user-agent' => request()->userAgent()], ['user-agent'], 1000),
            'ip_address' => config('artisanpack.security.csp.reporting.storeIpAddress', false)
                ? request()->ip()
                : null,
        ];
    }

    /**
     * Get a value from the report using multiple possible keys.
     *
     * @param  array<string, mixed>  $report
     * @param  array<string>  $keys
     * @param  int  $maxLength  Number of characters to keep.
     */
    protected function getValue(array $report, array $keys, int $maxLength = 255): ?string
    {
        foreach ($keys as $key) {
            if (! is_scalar($report[$key] ?? null)) {
                continue;
            }

            // Control characters could forge log lines, and PostgreSQL refuses null bytes.
            $value = trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', mb_scrub((string) $report[$key], 'UTF-8')));

            if ($value !== '') {
                return mb_substr($value, 0, $maxLength, 'UTF-8');
            }
        }

        return null;
    }

    /**
     * Get an address from the report, without the parts that can hold secrets.
     *
     * Password reset and login links carry tokens in their query string or
     * fragment. Those are dropped, and so are user names and passwords.
     *
     * @param  array<string, mixed>  $report
     * @param  array<string>  $keys
     */
    protected function getUri(array $report, array $keys): ?string
    {
        $uri = $this->getValue($report, $keys, PHP_INT_MAX);

        if ($uri === null) {
            return null;
        }

        // The rest of these is content, not an address. Browsers send just the name.
        if (preg_match('/^(data|blob|javascript|filesystem):/i', $uri, $match) === 1) {
            return strtolower($match[1]);
        }

        $uri = substr($uri, 0, strcspn($uri, '?#'));
        $uri = (string) preg_replace('#^([a-z][a-z0-9+.\-]*://)[^/]*@#i', '$1', $uri);

        return $uri === '' ? null : mb_substr($uri, 0, 2048, 'UTF-8');
    }

    /**
     * Get the policy from the report, without its nonces. Hashes are kept.
     *
     * @param  array<string, mixed>  $report
     */
    protected function getPolicy(array $report): ?string
    {
        $policy = $this->getValue($report, ['original-policy', 'originalPolicy'], PHP_INT_MAX);

        // Before cutting, so that no half nonce is left at the end.
        return $policy === null
            ? null
            : mb_substr((string) preg_replace("/'nonce-[^'\s;,]*'?/i", "'nonce-REDACTED'", $policy), 0, 10000, 'UTF-8');
    }

    /**
     * Get a directive name from the report.
     *
     * Older browsers send the directive with all its sources, including the
     * nonce of that one request. Only the name is kept.
     *
     * @param  array<string, mixed>  $report
     * @param  array<string>  $keys
     */
    protected function getDirective(array $report, array $keys): ?string
    {
        $value = strtolower((string) $this->getValue($report, $keys));

        return preg_match('/^[a-z][a-z-]{0,62}(?=\s|$)/', $value, $match) === 1 ? $match[0] : null;
    }

    /**
     * Get an integer value from the report using multiple possible keys.
     *
     * @param  array<string, mixed>  $report
     * @param  array<string>  $keys
     */
    protected function getIntValue(array $report, array $keys): ?int
    {
        $value = $this->getValue($report, $keys);

        // 2147483647 is the largest number the column holds on every database.
        return is_numeric($value) ? (int) max(0, min(2147483647, (float) $value)) : null;
    }

    /**
     * Log the violation for debugging.
     *
     * @param  array<string, mixed>  $data
     */
    protected function logViolation(array $data): void
    {
        Log::info('CSP Violation', [
            'directive' => $data['violated_directive'],
            'blocked_uri' => $data['blocked_uri'],
            'document_uri' => $data['document_uri'],
            'source_file' => $data['source_file'],
            'line_number' => $data['line_number'],
        ]);
    }

    /**
     * Log to the security event logger.
     */
    protected function logSecurityEvent(CspViolationReport $violation): void
    {
        if (! $this->logger) {
            return;
        }

        $this->logger->logSecurityViolation(
            'csp_violation',
            "CSP violation: {$violation->violated_directive}",
            [
                'blocked_uri' => $violation->blocked_uri,
                'document_uri' => $violation->document_uri,
                'source_file' => $violation->source_file,
                'line_number' => $violation->line_number,
                'occurrence_count' => $violation->occurrence_count,
            ],
        );
    }
}
