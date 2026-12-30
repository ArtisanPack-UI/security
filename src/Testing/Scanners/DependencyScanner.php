<?php

/**
 * DependencyScanner security scanner.
 *
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      2.0.0
 */

declare(strict_types=1);

namespace ArtisanPackUI\Security\Testing\Scanners;

use ArtisanPackUI\Security\Testing\Reporting\SecurityFinding;
use Composer\Semver\Semver;
use Exception;
use Illuminate\Support\Facades\File;
use Throwable;

/**
 * Checks composer.lock and package-lock.json against published advisories.
 *
 * Advisories come from Packagist and the npm registry, or from a local file
 * (see useLocalAdvisories()), in which case nothing is sent anywhere. Findings
 * with a `notChecked` metadata key say what could not be checked.
 */
class DependencyScanner implements ScannerInterface
{
    /**
     * `notChecked` value: a lookup was attempted and failed.
     *
     * @since 2.2.1
     */
    public const NOT_CHECKED_FAILED = 'failed';

    /**
     * `notChecked` value: there was nothing to check with, such as in offline mode.
     *
     * @since 2.2.1
     */
    public const NOT_CHECKED_SKIPPED = 'skipped';

    /**
     * `notChecked` value: some packages were left out, such as private ones.
     *
     * @since 2.2.1
     */
    public const NOT_CHECKED_PARTIAL = 'partial';

    protected const CATEGORY = 'A06:2021-Vulnerable and Outdated Components';

    /**
     * Number of packages per request.
     */
    protected const CHUNK_SIZE = 250;

    /**
     * @var array<SecurityFinding>
     */
    protected array $findings = [];

    /**
     * Path to advisory database (optional).
     */
    protected ?string $advisoryDatabase = null;

    protected bool $scanComposer = true;

    protected bool $scanNpm = true;

    /**
     * Create a new scanner.
     *
     * Relative paths are resolved from the application's base path. Absolute
     * paths are used as they are.
     */
    public function __construct(
        protected string $composerLockPath = 'composer.lock',
        protected string $packageLockPath = 'package-lock.json',
    ) {
        $this->composerLockPath = $this->resolvePath($composerLockPath);
        $this->packageLockPath = $this->resolvePath($packageLockPath);
    }

    /**
     * Create a scanner from `artisanpack.security.testing.scanners.dependencies`.
     *
     * @since 2.2.1
     */
    public static function fromConfig(): self
    {
        $config = (array) config('artisanpack.security.testing.scanners.dependencies', []);

        $scanner = new self(
            (string) (($config['composerLock'] ?? null) ?: 'composer.lock'),
            (string) (($config['packageLock'] ?? null) ?: 'package-lock.json'),
        );

        if (! empty($config['advisories'])) {
            $scanner->useLocalAdvisories($scanner->resolvePath((string) $config['advisories']));
        }

        return $scanner;
    }

    /**
     * Whether any finding says that a vulnerability lookup failed.
     *
     * @since 2.2.1
     *
     * @param  array<SecurityFinding>  $findings
     */
    public static function lookupFailed(array $findings): bool
    {
        return self::hasNotChecked($findings, self::NOT_CHECKED_FAILED);
    }

    /**
     * Whether any finding says that dependencies were not checked for vulnerabilities at all.
     *
     * @since 2.2.1
     *
     * @param  array<SecurityFinding>  $findings
     */
    public static function lookupSkipped(array $findings): bool
    {
        return self::hasNotChecked($findings, self::NOT_CHECKED_SKIPPED);
    }

    public function scan(): array
    {
        $this->findings = [];

        if ($this->scanComposer) {
            $this->scanComposerDependencies();
        }

        if ($this->scanNpm) {
            $this->scanNpmDependencies();
        }

        return $this->findings;
    }

    public function getName(): string
    {
        return 'Dependency Scanner';
    }

    public function getDescription(): string
    {
        return 'Scans composer and npm dependencies for known vulnerabilities';
    }

    /**
     * Set a local advisory database path. The scan then makes no network requests.
     */
    public function useLocalAdvisories(string $path): self
    {
        $this->advisoryDatabase = $path;

        return $this;
    }

    /**
     * Choose which dependencies to scan.
     *
     * @since 2.2.1
     */
    public function only(bool $composer, bool $npm): self
    {
        $this->scanComposer = $composer;
        $this->scanNpm = $npm;

        return $this;
    }

    /**
     * Whether the composer.lock file exists.
     *
     * @since 2.2.1
     */
    public function hasComposerLock(): bool
    {
        return File::exists($this->composerLockPath);
    }

    /**
     * Whether the package-lock.json file exists.
     *
     * @since 2.2.1
     */
    public function hasPackageLock(): bool
    {
        return File::exists($this->packageLockPath);
    }

    /**
     * @param  array<SecurityFinding>  $findings
     */
    protected static function hasNotChecked(array $findings, string $reason): bool
    {
        foreach ($findings as $finding) {
            if (($finding->metadata['notChecked'] ?? null) === $reason) {
                return true;
            }
        }

        return false;
    }

    /**
     * Resolve a lock file path, leaving absolute Unix, Windows and UNC paths alone.
     */
    protected function resolvePath(string $path): string
    {
        if (preg_match('#^(?:[/\\\\]|[A-Za-z]:[/\\\\])#', $path) === 1) {
            return $path;
        }

        return base_path($path);
    }

    /**
     * Scan Composer dependencies for vulnerabilities.
     */
    protected function scanComposerDependencies(): void
    {
        if (! $this->hasComposerLock()) {
            $this->notChecked(
                self::NOT_CHECKED_SKIPPED,
                'composer.lock Not Found',
                'Cannot scan Composer dependencies without composer.lock',
                $this->composerLockPath,
                'Run composer install to generate composer.lock',
            );

            return;
        }

        $lock = $this->readLock($this->composerLockPath);

        if ($lock === null || ! is_array($lock['packages'] ?? null) || ! is_array($lock['packages-dev'] ?? [])) {
            $this->invalidLock('composer.lock', $this->composerLockPath);

            return;
        }

        $packages = array_values(array_filter(
            array_merge($lock['packages'], $lock['packages-dev'] ?? []),
            fn ($package): bool => is_array($package) && is_string($package['name'] ?? null) && is_string($package['version'] ?? null),
        ));

        $this->checkComposerVulnerabilities($packages);

        foreach ($packages as $package) {
            // Check for abandoned packages
            if (! empty($package['abandoned'])) {
                $replacement = is_string($package['abandoned']) ? $package['abandoned'] : null;
                $this->findings[] = SecurityFinding::medium(
                    'Abandoned Package',
                    "Package '{$package['name']}' is abandoned".($replacement !== null ? ", suggested replacement: {$replacement}" : ''),
                    self::CATEGORY,
                    $this->composerLockPath,
                    "Replace '{$package['name']}' with an actively maintained alternative",
                );
            }
        }

        // Check for outdated packages (based on version constraints)
        $this->checkOutdatedPackages($packages);
    }

    /**
     * Scan NPM dependencies for vulnerabilities.
     */
    protected function scanNpmDependencies(): void
    {
        if (! $this->hasPackageLock()) {
            // NPM dependencies are optional
            if (File::exists(dirname($this->packageLockPath).'/package.json')) {
                $this->notChecked(
                    self::NOT_CHECKED_SKIPPED,
                    'package-lock.json Not Found',
                    'Cannot scan npm dependencies without package-lock.json. Lock files of other package managers are not supported.',
                    $this->packageLockPath,
                    "Run npm install to generate package-lock.json, or use your package manager's own audit command",
                );
            }

            return;
        }

        $lock = $this->readLock($this->packageLockPath);

        if ($lock === null || ! is_array($lock['packages'] ?? []) || ! is_array($lock['dependencies'] ?? [])) {
            $this->invalidLock('package-lock.json', $this->packageLockPath);

            return;
        }

        // Lock file v2 and v3 list packages by path. Version 1 nests them.
        $entries = isset($lock['packages'])
            ? array_filter($lock['packages'], 'is_array')
            : $this->flattenNpmDependencies($lock['dependencies'] ?? []);

        $this->checkNpmVulnerabilities($entries);
    }

    /**
     * Check Composer packages against the local or published advisories.
     *
     * @param  list<array<string, mixed>>  $packages
     */
    protected function checkComposerVulnerabilities(array $packages): void
    {
        if ($this->advisoryDatabase !== null) {
            $advisories = $this->loadAdvisories();

            foreach ($advisories === null ? [] : $packages as $package) {
                $this->reportVulnerabilities($package['name'], $package['version'], $advisories[$package['name']] ?? []);
            }

            return;
        }

        if (! $this->isOnline()) {
            $this->offline('Composer', $this->composerLockPath);

            return;
        }

        $unchecked = [];
        $versions = [];

        foreach ($packages as $package) {
            // A branch has no version number to compare with an advisory.
            if ($this->isFromPackagist($package) && ! str_starts_with($package['version'], 'dev-')) {
                $versions[strtolower($package['name'])] = $package['version'];
            } else {
                $unchecked[] = $package['name'];
            }
        }

        $client = app(AdvisoryClient::class);

        foreach (array_chunk($versions, self::CHUNK_SIZE, true) as $chunk) {
            try {
                $advisories = $client->packagist(array_keys($chunk));
            } catch (Throwable $e) {
                $this->failed('Composer', $this->composerLockPath, $e);

                break;
            }

            foreach ($chunk as $name => $version) {
                if (! isset($advisories[$name])) {
                    $unchecked[] = $name;
                }

                $this->reportVulnerabilities($name, $version, $advisories[$name] ?? []);
            }
        }

        $this->partial('Composer', $unchecked, 'they are branches, are unknown to Packagist, or come from a path, VCS or private repository', $this->composerLockPath);
    }

    /**
     * Check npm packages against the local or published advisories.
     *
     * @param  array<string, array<string, mixed>>  $entries  Lock file entries by path.
     */
    protected function checkNpmVulnerabilities(array $entries): void
    {
        $installed = [];
        $unchecked = [];

        foreach ($entries as $path => $entry) {
            $path = (string) $path;

            // The root package, and links to packages listed under their own path.
            if ($path === '' || ! empty($entry['link'])) {
                continue;
            }

            $name = $this->npmName($path, $entry);
            $version = $entry['version'] ?? null;

            if ($this->advisoryDatabase === null && ! $this->isFromNpmRegistry($path, $entries)) {
                $unchecked[] = $name ?? $path;

                continue;
            }

            if ($name === null || ! is_string($version) || preg_match('/^\d/', $version) !== 1) {
                $unchecked[] = $name ?? $path;

                continue;
            }

            $installed[$name][$version] = $version;
        }

        $installed = array_map('array_values', $installed);

        if ($installed === [] && $unchecked === []) {
            return;
        }

        if ($this->advisoryDatabase !== null) {
            $this->checkNpmLocally($installed);

            return;
        }

        if (! $this->isOnline()) {
            $this->offline('npm', $this->packageLockPath);

            return;
        }

        $client = app(AdvisoryClient::class);

        foreach (array_chunk($installed, self::CHUNK_SIZE, true) as $chunk) {
            try {
                $advisories = $client->npm($chunk);
            } catch (Throwable $e) {
                $this->failed('npm', $this->packageLockPath, $e);

                break;
            }

            foreach ($chunk as $name => $versions) {
                foreach ($versions as $version) {
                    $this->reportVulnerabilities((string) $name, $version, $advisories[$name] ?? [], true);
                }
            }
        }

        $this->partial('npm', $unchecked, 'they do not come from the public npm registry', $this->packageLockPath);
    }

    /**
     * Check npm packages against the local advisory file.
     *
     * @param  array<string, list<string>>  $installed
     */
    protected function checkNpmLocally(array $installed): void
    {
        $advisories = $this->loadAdvisories();

        if ($advisories === null) {
            return;
        }

        // Composer names always have a slash. Only scoped npm names do, and those start with an @.
        $npmAdvisories = array_filter(
            $advisories,
            fn ($name): bool => str_starts_with((string) $name, '@') || ! str_contains((string) $name, '/'),
            ARRAY_FILTER_USE_KEY,
        );

        if ($npmAdvisories === []) {
            $this->notChecked(
                self::NOT_CHECKED_SKIPPED,
                'npm Vulnerabilities Not Checked',
                'The npm packages were not checked for vulnerabilities, because the local advisory file has no npm packages in it.',
                $this->packageLockPath,
                'Add npm advisories to the local file, or run npm audit',
            );

            return;
        }

        foreach ($installed as $name => $versions) {
            foreach ($versions as $version) {
                $this->reportVulnerabilities((string) $name, $version, $npmAdvisories[$name] ?? [], true);
            }
        }
    }

    /**
     * Load security advisories from the local file.
     *
     * Format: `{"vendor/package": [{"cve": "", "title": "", "affected_versions": "", "severity": ""}]}`.
     *
     * An entry without a range counts for every version, and one without a
     * known severity counts as high, so neither can go unnoticed.
     *
     * @return array<string, list<array<string, mixed>>>|null Null when the file can't be used, which is reported as a finding.
     */
    protected function loadAdvisories(): ?array
    {
        $data = $this->readLock((string) $this->advisoryDatabase);

        $valid = $data !== null && array_filter(
            $data,
            fn ($advisories): bool => ! is_array($advisories) || array_filter($advisories, 'is_array') !== $advisories,
        ) === [];

        if (! $valid) {
            // Composer and npm share the file, so report it once.
            if (! self::lookupFailed($this->findings)) {
                $this->notChecked(
                    self::NOT_CHECKED_FAILED,
                    'Vulnerabilities Not Checked',
                    'The dependencies were not checked for vulnerabilities, because the local advisory file is missing or not valid.',
                    (string) $this->advisoryDatabase,
                    'Check the path and the format of the local advisory file',
                );
            }

            return null;
        }

        return array_map(fn (array $advisories): array => array_values(array_map(
            fn (array $advisory): array => [
                'id' => AdvisoryClient::text($advisory['cve'] ?? '') ?: 'UNKNOWN',
                'title' => AdvisoryClient::text($advisory['title'] ?? '') ?: 'Known vulnerability in package',
                'affected' => is_string($range = $advisory['affected_versions'] ?? $advisory['affected'] ?? null) ? AdvisoryClient::text($range) : '',
                'severity' => AdvisoryClient::severity($advisory['severity'] ?? null),
            ],
            $advisories,
        )), $data);
    }

    /**
     * Add a finding for each advisory that affects the installed version.
     *
     * @param  list<array<string, mixed>>  $advisories
     */
    protected function reportVulnerabilities(string $name, string $version, array $advisories, bool $npm = false): void
    {
        foreach ($advisories as $advisory) {
            $affected = $npm
                ? $this->npmVersionMatches($version, $advisory['affected'])
                : $this->versionMatchesConstraint($version, $advisory['affected']);

            if (! $affected) {
                continue;
            }

            $this->findings[] = SecurityFinding::fromVulnerability([
                'id' => $advisory['id'],
                'title' => ($npm ? 'Vulnerable NPM Package: ' : 'Vulnerable Package: ').$name,
                'description' => $advisory['title'],
                'severity' => $advisory['severity'],
                'category' => self::CATEGORY,
                'location' => "{$name}@{$version}".($npm ? ' (npm)' : ''),
                'remediation' => 'Update to a patched version',
                'metadata' => array_filter([
                    'affectedVersions' => $advisory['affected'],
                    'link' => $advisory['link'] ?? null,
                ]),
            ]);
        }
    }

    /**
     * Whether a locked Composer package was installed from Packagist.
     *
     * Composer writes the notification URL of the repository a package came
     * from. Path and VCS repositories have none, private ones have their own.
     *
     * @param  array<string, mixed>  $package
     */
    protected function isFromPackagist(array $package): bool
    {
        return is_string($package['notification-url'] ?? null)
            && preg_match('#^https?://packagist\.org/#i', $package['notification-url']) === 1
            && ($package['dist']['type'] ?? null) !== 'path';
    }

    /**
     * Whether an npm lock file entry was installed from the public registry.
     *
     * @param  array<string, array<string, mixed>>  $entries
     */
    protected function isFromNpmRegistry(string $path, array $entries): bool
    {
        $entry = $entries[$path] ?? [];

        if (is_string($entry['resolved'] ?? null)) {
            return preg_match('#^https?://registry\.(?:npmjs\.org|yarnpkg\.com)/#i', $entry['resolved']) === 1;
        }

        // A bundled package ships inside its parent's tarball and has no URL of its own.
        $parent = strrpos($path, '/node_modules/');

        return ! empty($entry['inBundle']) && $parent !== false
            && $this->isFromNpmRegistry(substr($path, 0, $parent), $entries);
    }

    /**
     * Get the package name of an npm lock file entry.
     *
     * `node_modules/a/node_modules/@scope/b` is the package `@scope/b`. An entry
     * installed under an alias carries its real name. Null for local folders.
     *
     * @param  array<string, mixed>  $entry
     */
    protected function npmName(string $path, array $entry): ?string
    {
        if (is_string($entry['name'] ?? null) && $entry['name'] !== '') {
            return $entry['name'];
        }

        $position = strrpos('/'.$path, '/node_modules/');

        return $position === false ? null : substr($path, $position + strlen('node_modules/'));
    }

    /**
     * Bring the nested packages of a version 1 lock file into the shape of later versions.
     *
     * @param  array<string, mixed>  $dependencies
     * @return array<string, array<string, mixed>>
     */
    protected function flattenNpmDependencies(array $dependencies, string $prefix = ''): array
    {
        $entries = [];

        foreach (array_filter($dependencies, 'is_array') as $name => $dependency) {
            $path = "{$prefix}node_modules/{$name}";
            $entries[$path] = [
                'version' => $dependency['version'] ?? null,
                'resolved' => $dependency['resolved'] ?? null,
                'inBundle' => $dependency['bundled'] ?? false,
            ];

            if (is_array($dependency['dependencies'] ?? null)) {
                $entries += $this->flattenNpmDependencies($dependency['dependencies'], "{$path}/");
            }
        }

        return $entries;
    }

    /**
     * Whether advisories may be looked up online.
     */
    protected function isOnline(): bool
    {
        return (bool) config('artisanpack.security.testing.scanners.dependencies.online', true);
    }

    /**
     * Read a JSON file. Null when it can't be read or isn't a JSON object.
     *
     * @return array<array-key, mixed>|null
     */
    protected function readLock(string $path): ?array
    {
        try {
            $data = json_decode(File::get($path), true);
        } catch (Throwable) {
            return null;
        }

        return is_array($data) ? $data : null;
    }

    protected function invalidLock(string $file, string $path): void
    {
        $this->notChecked(
            self::NOT_CHECKED_FAILED,
            "Invalid {$file}",
            "{$file} could not be read, so its packages were not checked for vulnerabilities",
            $path,
        );
    }

    protected function failed(string $type, string $path, Throwable $e): void
    {
        $this->notChecked(
            self::NOT_CHECKED_FAILED,
            "{$type} Vulnerabilities Not Checked",
            "The {$type} packages were not all checked for vulnerabilities, because the advisory lookup failed: {$e->getMessage()}",
            $path,
            'Run the scan again, or scan with a local advisory file',
        );
    }

    protected function offline(string $type, string $path): void
    {
        $this->notChecked(
            self::NOT_CHECKED_SKIPPED,
            "{$type} Vulnerabilities Not Checked",
            "The {$type} packages were not checked for vulnerabilities, because online lookups are turned off and there is no local advisory file.",
            $path,
            'Set SECURITY_SCAN_ONLINE=true, or scan with a local advisory file',
        );
    }

    /**
     * @param  list<string>  $packages
     */
    protected function partial(string $type, array $packages, string $reason, string $path): void
    {
        $packages = array_values(array_unique($packages));

        if ($packages === []) {
            return;
        }

        $names = implode(', ', array_slice($packages, 0, 10)).(count($packages) > 10 ? ', …' : '');

        $this->notChecked(
            self::NOT_CHECKED_PARTIAL,
            "{$type} Packages Left Out",
            count($packages)." {$type} package(s) were not checked for vulnerabilities, because {$reason}: {$names}",
            $path,
            null,
            ['packages' => $packages],
        );
    }

    /**
     * Report something that was not checked. A failure counts as a high finding, so it blocks by default.
     *
     * The ID is random on purpose: a baseline must never hide these findings.
     *
     * @param  array<string, mixed>  $metadata
     */
    protected function notChecked(string $reason, string $title, string $description, string $location, ?string $remediation = null, array $metadata = []): void
    {
        $this->findings[] = SecurityFinding::fromVulnerability([
            'title' => $title,
            'description' => $description,
            'severity' => $reason === self::NOT_CHECKED_FAILED ? SecurityFinding::SEVERITY_HIGH : SecurityFinding::SEVERITY_INFO,
            'category' => self::CATEGORY,
            'location' => $location,
            'remediation' => $remediation,
            'metadata' => ['notChecked' => $reason] + $metadata,
        ]);
    }

    /**
     * Check for outdated packages.
     *
     * @param  array<array<string, mixed>>  $packages
     */
    protected function checkOutdatedPackages(array $packages): void
    {
        foreach ($packages as $package) {
            $name = $package['name'] ?? '';
            $version = $package['version'] ?? '';
            $time = $package['time'] ?? null;

            if ($time) {
                $packageDate = strtotime($time);
                $twoYearsAgo = strtotime('-2 years');

                if ($packageDate && $packageDate < $twoYearsAgo) {
                    $this->findings[] = SecurityFinding::low(
                        'Outdated Package',
                        "Package '{$name}' version {$version} is over 2 years old",
                        'A06:2021-Vulnerable and Outdated Components',
                        $this->composerLockPath,
                        'Consider updating to a newer version',
                    );
                }
            }
        }
    }

    /**
     * Check if a version matches a constraint using Composer's Semver library.
     *
     * A version or range it can't read, or an empty range, counts as a match:
     * better one finding too many than a hidden one.
     */
    protected function versionMatchesConstraint(string $version, string $constraint): bool
    {
        // Normalize version
        $version = ltrim($version, 'v');

        if (trim($constraint) === '') {
            return true;
        }

        try {
            return Semver::satisfies($version, $constraint);
        } catch (Exception) {
            return true;
        }
    }

    /**
     * Check if an npm version matches an npm range.
     *
     * Composer reads two things differently, so the range is translated first.
     * For npm, `1.2.3-beta.1` is lower than `1.2.3`, so `<1.2.3` includes it
     * (as in npm audit), and `=1.2` and `<=1.2` include every 1.2.x version.
     */
    protected function npmVersionMatches(string $version, string $range): bool
    {
        // Composer orders other prerelease names (`-canary.1`, `-patch.1`) differently or not at all.
        if (preg_match('/\d-(?!(?:alpha|beta|rc)(?:[.\d]|\+|\s|$))/', "{$version} {$range}") === 1) {
            return true;
        }

        foreach (explode('||', $range) as $part) {
            // Composer reads hyphen ranges the way npm does.
            if (! str_contains($part, ' - ')) {
                $part = (string) preg_replace_callback(
                    '/(?<![\w.+*-])([<>]=?|=|\^|~)?\s*v?(\d+)(?:\.(\d+))?(\.\d+)?(?:\+[\w.-]+)?(?![\w.+*-])/',
                    function (array $match): string {
                        [$all, $operator, $major, $minor, $patch] = $match + ['', '', '', '', ''];
                        $number = $minor === '' ? $major : "{$major}.{$minor}";

                        return match (true) {
                            $operator === '<' => "<{$number}{$patch}-stable",
                            $patch !== '' => $all,
                            $operator === '<=' => '<'.($minor === '' ? (int) $major + 1 : $major.'.'.((int) $minor + 1)),
                            $operator === '=', $operator === '' => "{$number}.*",
                            default => $all,
                        };
                    },
                    $part,
                );
            }

            if ($this->versionMatchesConstraint($version, trim($part))) {
                return true;
            }
        }

        return false;
    }
}
