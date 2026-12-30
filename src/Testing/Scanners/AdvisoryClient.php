<?php

/**
 * AdvisoryClient security scanner support class.
 *
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      2.2.1
 */

declare(strict_types=1);

namespace ArtisanPackUI\Security\Testing\Scanners;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use UnexpectedValueException;

/**
 * Looks up published advisories on Packagist and the npm registry.
 *
 * Every method throws when an answer can't be trusted (HTTP error, timeout,
 * unexpected format), so a failed lookup is never mistaken for "no advisories".
 *
 * @phpstan-type Advisory array{id: string, title: string, affected: string, severity: string, link: string}
 */
class AdvisoryClient
{
    /**
     * @see https://packagist.org/apidoc#list-security-advisories
     */
    public const PACKAGIST_URL = 'https://packagist.org/api/security-advisories/';

    /**
     * @see https://docs.npmjs.com/cli/commands/npm-audit#bulk-advisory-endpoint
     */
    public const NPM_URL = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk';

    /**
     * Get the advisories for Composer packages on Packagist.
     *
     * Names Packagist has no data on are missing from the result.
     *
     * @param  list<string>  $names
     * @return array<string, list<Advisory>>
     */
    public function packagist(array $names): array
    {
        $body = $this->decode($this->request()->asForm()->post(self::PACKAGIST_URL, ['packages' => $names]), 'Packagist');

        if (! is_array($body['advisories'] ?? null)) {
            throw new UnexpectedValueException('Packagist sent an answer in an unknown format.');
        }

        return $this->normalize($body['advisories'], 'affectedVersions', 'Packagist');
    }

    /**
     * Get the advisories for npm packages on the npm registry.
     *
     * Names without advisories are missing from the result.
     *
     * @param  array<string, list<string>>  $versions  Installed versions by package name.
     * @return array<string, list<Advisory>>
     */
    public function npm(array $versions): array
    {
        $body = $this->decode($this->request()->asJson()->post(self::NPM_URL, $versions), 'The npm registry');

        return $this->normalize($body, 'vulnerable_versions', 'The npm registry');
    }

    /**
     * Build the HTTP request.
     */
    protected function request(): PendingRequest
    {
        $timeout = max(1, (int) config('artisanpack.security.testing.scanners.dependencies.timeout', 15));

        return Http::withHeaders(['User-Agent' => 'artisanpack-ui/security dependency scanner'])
            ->acceptJson()
            ->connectTimeout(min(5, $timeout))
            ->timeout($timeout)
            ->retry(2, 200, throw: false);
    }

    /**
     * Read a response as a JSON object.
     *
     * @return array<array-key, mixed>
     */
    protected function decode(Response $response, string $source): array
    {
        if (! $response->successful()) {
            throw new UnexpectedValueException("{$source} answered with HTTP status {$response->status()}.");
        }

        $body = json_decode($response->body(), true);

        if (! is_array($body)) {
            throw new UnexpectedValueException("{$source} sent an answer that is not valid JSON.");
        }

        return $body;
    }

    /**
     * Bring both advisory formats into one shape.
     *
     * @param  array<array-key, mixed>  $packages
     * @return array<string, list<Advisory>>
     */
    protected function normalize(array $packages, string $rangeKey, string $source): array
    {
        $normalized = [];

        foreach ($packages as $name => $advisories) {
            if (! is_array($advisories)) {
                throw new UnexpectedValueException("{$source} sent an answer in an unknown format.");
            }

            $normalized[(string) $name] = [];

            foreach ($advisories as $advisory) {
                if (! is_array($advisory) || ! is_string($advisory[$rangeKey] ?? null) || trim($advisory[$rangeKey]) === '') {
                    throw new UnexpectedValueException("{$source} sent an advisory for {$name} in an unknown format.");
                }

                $link = self::text($advisory['link'] ?? $advisory['url'] ?? '');

                $normalized[(string) $name][] = [
                    'id' => $this->id($advisory, $link),
                    'title' => self::text($advisory['title'] ?? '') ?: 'Known vulnerability in package',
                    'affected' => self::text($advisory[$rangeKey]),
                    'severity' => self::severity($advisory['severity'] ?? null),
                    'link' => $link,
                ];
            }
        }

        return $normalized;
    }

    /**
     * Pick the ID people can search for: the CVE, else the GitHub advisory, else the source's own ID.
     *
     * @param  array<array-key, mixed>  $advisory
     */
    protected function id(array $advisory, string $link): string
    {
        $cve = self::text($advisory['cve'] ?? '');

        if ($cve !== '') {
            return $cve;
        }

        if (preg_match('/GHSA(?:-[a-z0-9]{4}){3}/i', $link, $match) === 1) {
            return $match[0];
        }

        return self::text($advisory['advisoryId'] ?? '')
            ?: 'NPM-'.(self::text($advisory['id'] ?? '') ?: 'UNKNOWN');
    }

    /**
     * Translate a severity. An unrated advisory counts as high, so it can't slip under a threshold.
     *
     * @internal
     */
    public static function severity(mixed $severity): string
    {
        return match (strtolower(self::text($severity))) {
            'critical' => 'critical',
            'medium', 'moderate' => 'medium',
            'low' => 'low',
            'info', 'none' => 'info',
            default => 'high',
        };
    }

    /**
     * Turn a value from an advisory into one line of plain text, safe to print in a terminal.
     *
     * @internal
     */
    public static function text(mixed $value): string
    {
        if (! is_scalar($value)) {
            return '';
        }

        return trim((string) preg_replace('/[\p{C}\s]+/u', ' ', mb_scrub((string) $value, 'UTF-8')));
    }
}
