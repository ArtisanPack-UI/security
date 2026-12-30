<?php

declare(strict_types=1);

use ArtisanPackUI\Security\Events\CspViolationReceived;
use ArtisanPackUI\Security\Http\Controllers\CspViolationController;
use ArtisanPackUI\Security\Models\CspViolationReport;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;

uses(RefreshDatabase::class);

function sendReport(mixed $body, string $contentType = 'application/csp-report', array $server = []): TestResponse
{
    return test()->call('POST', '/csp-violation', [], [], [], $server + ['CONTENT_TYPE' => $contentType], is_string($body) ? $body : json_encode($body));
}

/**
 * @param  array<string, mixed>  $fields
 */
function sendLegacyReport(array $fields = []): TestResponse
{
    return sendReport(['csp-report' => $fields + [
        'document-uri' => 'https://example.com/page',
        'blocked-uri' => 'https://evil.example/x.js',
        'violated-directive' => 'script-src',
    ]]);
}

it('limits the number of reports per IP address', function (): void {
    config(['artisanpack.security.csp.reporting.maxReportsPerMinute' => 2]);

    sendLegacyReport()->assertNoContent();
    sendLegacyReport()->assertNoContent();
    sendLegacyReport()->assertTooManyRequests();
    sendReport('', server: ['REMOTE_ADDR' => '10.0.0.2'])->assertNoContent();

    expect(CspViolationReport::query()->sole()->occurrence_count)->toBe(2);
});

it('has a limit when the published config has no such key', function (): void {
    $reporting = config('artisanpack.security.csp.reporting');
    unset($reporting['maxReportsPerMinute']);
    config(['artisanpack.security.csp.reporting' => $reporting]);

    sendReport('')->assertNoContent()->assertHeader('X-RateLimit-Limit', '60');
});

it('stores no more violations than configured', function (): void {
    config(['artisanpack.security.csp.reporting.maxStoredViolations' => 3]);

    foreach (range(1, 5) as $page) {
        $this->travel(1)->seconds();
        sendLegacyReport(['document-uri' => "https://example.com/{$page}"]);

        if ($page === 3) {
            $this->travel(1)->seconds();
            sendLegacyReport(['document-uri' => 'https://example.com/1']);
        }
    }

    expect(CspViolationReport::query()->orderBy('id')->pluck('document_uri')->all())
        ->toBe(['https://example.com/1', 'https://example.com/4', 'https://example.com/5']);
});

it('counts repeated violations in one record', function (): void {
    Event::fake([CspViolationReceived::class]);

    sendLegacyReport();
    // Another worker counts a violation this one has not seen.
    DB::table('csp_violation_reports')->increment('occurrence_count', 10);
    sendLegacyReport();

    expect(CspViolationReport::query()->sole()->occurrence_count)->toBe(12);
    Event::assertDispatchedTimes(CspViolationReceived::class, 2);
});

it('counts a violation that another request stored at the same moment', function (): void {
    $raced = false;

    DB::listen(function (QueryExecuted $query) use (&$raced): void {
        if (! $raced && str_starts_with($query->sql, 'select') && str_contains($query->sql, 'fingerprint')) {
            $raced = true;
            DB::table('csp_violation_reports')->insert([
                'fingerprint' => $query->bindings[0],
                'document_uri' => 'https://example.com/page',
                'violated_directive' => 'script-src',
                'first_seen_at' => now(),
                'last_seen_at' => now(),
            ]);
        }
    });

    sendLegacyReport()->assertNoContent();

    expect(CspViolationReport::query()->sole()->occurrence_count)->toBe(2);
});

it('drops the parts of addresses that can hold secrets', function (): void {
    Log::spy();

    $fields = [
        'document-uri' => 'https://example.com/reset?token=SECRET',
        'blocked-uri' => 'https://user:SECRET@evil.example/x.js#SECRET',
        'referrer' => 'https://example.com/login?next=SECRET',
        'source-file' => 'https://example.com/app.js?v=SECRET',
    ];

    sendLegacyReport($fields);
    sendLegacyReport(['document-uri' => 'https://example.com/reset?token=SECRET2'] + $fields);
    sendLegacyReport(['blocked-uri' => 'data:text/html;base64,SECRET']);

    $reports = CspViolationReport::query()->orderBy('id')->get();

    expect($reports)->toHaveCount(2)
        ->and($reports[0]->document_uri)->toBe('https://example.com/reset')
        ->and($reports[0]->blocked_uri)->toBe('https://evil.example/x.js')
        ->and($reports[0]->occurrence_count)->toBe(2)
        ->and($reports[1]->blocked_uri)->toBe('data')
        ->and($reports->toJson())->not->toContain('SECRET');

    config(['artisanpack.security.csp.reporting.storeViolations' => false]);
    sendLegacyReport($fields);

    Log::shouldHaveReceived('info')->once()->withArgs(fn (string $message, array $context): bool => ! str_contains(json_encode($context), 'SECRET'));
});

it('answers 204 to anything', function (string $body): void {
    sendReport($body)->assertNoContent();
    sendReport($body, 'application/json')->assertNoContent();

    expect(CspViolationReport::query()->count())->toBe(0);
})->with([
    'empty' => '',
    'not json' => '{oops',
    'null' => 'null',
    'a string' => '"x"',
    'a number' => '1',
    'an empty object' => '{}',
    'an empty list' => '[]',
    'a list of strings' => '["x", 1, null]',
    'a wrapped string' => '{"csp-report": "x"}',
    'a directive that is a list' => '{"csp-report": {"violated-directive": ["script-src"]}}',
    'a directive that is no directive' => '{"csp-report": {"violated-directive": "<script>"}}',
    'invalid UTF-8' => "{\"csp-report\": {\"violated-directive\": \"\xff\"}}",
    'deep nesting' => str_repeat('[', 100).str_repeat(']', 100),
]);

it('ignores bodies that are too large', function (): void {
    sendLegacyReport(['original-policy' => str_repeat('x', 70000)])->assertNoContent();

    expect(CspViolationReport::query()->count())->toBe(0);
});

it('cuts values to the size of their columns', function (): void {
    sendReport(['csp-report' => [
        'violated-directive' => "script-src 'self' 'nonce-abc'",
        'effective-directive' => str_repeat('a', 300),
        'document-uri' => 'https://example.com/'.str_repeat('é', 3000),
        'blocked-uri' => ['a', 'b'],
        'disposition' => str_repeat('x', 100),
        'status-code' => 12345678901,
        'line-number' => 99999999999999,
        'column-number' => -5,
        'script-sample' => "a\u{0}\nb".str_repeat('x', 500),
    ]], server: ['HTTP_USER_AGENT' => "Bad\xffAgent"])->assertNoContent();

    $report = CspViolationReport::query()->sole();

    expect($report->violated_directive)->toBe('script-src')
        ->and($report->effective_directive)->toBeNull()
        ->and(mb_strlen($report->document_uri))->toBe(2048)
        ->and($report->blocked_uri)->toBeNull()
        ->and($report->disposition)->toBe('enforce')
        ->and($report->status_code)->toBe('1234567890')
        ->and($report->line_number)->toBe(2147483647)
        ->and($report->column_number)->toBe(0)
        ->and($report->script_sample)->toStartWith('a bx')->toHaveLength(255)
        ->and($report->user_agent)->toBe('Bad?Agent');
});

it('understands Reporting API reports', function (): void {
    $violation = fn (string $url): array => ['type' => 'csp-violation', 'age' => 10, 'url' => $url, 'user_agent' => 'x', 'body' => [
        'documentURL' => $url,
        'blockedURL' => 'inline',
        'effectiveDirective' => 'script-src-elem',
        'originalPolicy' => "default-src 'self'",
        'disposition' => 'report',
        'statusCode' => 200,
        'lineNumber' => 12,
        'columnNumber' => 3,
        'sourceFile' => 'https://example.com/app.js',
        'sample' => 'alert(1)',
    ]];

    sendReport([
        $violation('https://example.com/a?token=SECRET'),
        ['type' => 'deprecation', 'url' => 'https://example.com', 'body' => ['id' => 'x', 'message' => 'y']],
        $violation('https://example.com/b'),
    ], 'application/reports+json')->assertNoContent();

    $reports = CspViolationReport::query()->orderBy('id')->get();

    expect($reports)->toHaveCount(2)
        ->and($reports[0]->only(['document_uri', 'blocked_uri', 'violated_directive', 'effective_directive', 'disposition', 'status_code', 'line_number', 'script_sample']))->toBe([
            'document_uri' => 'https://example.com/a',
            'blocked_uri' => 'inline',
            'violated_directive' => 'script-src-elem',
            'effective_directive' => 'script-src-elem',
            'disposition' => 'report',
            'status_code' => '200',
            'line_number' => 12,
            'script_sample' => 'alert(1)',
        ]);
});

it('handles only the first reports of a long list', function (): void {
    sendReport(array_map(fn (int $page): array => ['type' => 'csp-violation', 'body' => [
        'documentURL' => "https://example.com/{$page}", 'effectiveDirective' => 'img-src',
    ]], range(1, 50)), 'application/reports+json')->assertNoContent();

    expect(CspViolationReport::query()->count())->toBe(20);
});

it('logs invalid reports once a minute and without their content', function (): void {
    Log::spy();

    foreach (range(1, 5) as $_) {
        sendReport(['csp-report' => ['document-uri' => 'https://example.com/?token=SECRET']]);
    }

    Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message, array $context = []): bool => ! str_contains($message.json_encode($context), 'SECRET'));
});

it('answers 204 when the violation cannot be stored', function (): void {
    Schema::drop('csp_violation_reports');

    sendLegacyReport()->assertNoContent();
});

it('prunes with the configured retention by default', function (): void {
    config(['artisanpack.security.csp.reporting.retentionDays' => 5]);
    sendLegacyReport();
    $this->travel(6)->days();

    $this->artisan('security:csp:prune', ['--force' => true])->assertSuccessful();

    expect(CspViolationReport::query()->count())->toBe(0);
});

it('stores the policy without its nonces', function (): void {
    sendLegacyReport(['original-policy' => "script-src 'self' 'nonce-SECRET+/=' 'sha256-abc='; style-src 'NONCE-SECRET'"]);
    sendLegacyReport(['blocked-uri' => 'inline', 'original-policy' => str_repeat('x', 9990)." 'nonce-SECRET'"]);

    $policies = CspViolationReport::query()->orderBy('id')->pluck('original_policy');

    expect($policies[0])->toBe("script-src 'self' 'nonce-REDACTED' 'sha256-abc='; style-src 'nonce-REDACTED'")
        ->and(mb_strlen($policies[1]))->toBe(10000)
        ->and($policies[1])->not->toContain('SEC');
});

it('reads no more of a body than the limit', function (): void {
    $body = fopen('php://temp', 'r+');
    fwrite($body, str_repeat(' ', 200000));
    $request = Request::create('/csp-violation', 'POST', content: $body);

    expect($request->headers->has('Content-Length'))->toBeFalse()
        ->and(app(CspViolationController::class)->report($request)->getStatusCode())->toBe(204)
        ->and(ftell($body))->toBeLessThan(80000);
});

it('reads a body that was read before', function (): void {
    $request = Request::create('/csp-violation', 'POST', content: json_encode(['csp-report' => ['violated-directive' => 'script-src']]));
    $request->getContent();

    app(CspViolationController::class)->report($request);

    expect(CspViolationReport::query()->count())->toBe(1);
});
