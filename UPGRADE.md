# Upgrade Guide

## Upgrading to 2.2.1

2.2.1 has no API changes. It repairs protections that did nothing before, so some sites will see a difference.

**What to check:**

1. **Security headers.** Routes with the `security.headers` middleware now send four headers. Look at these two:
   - `X-Frame-Options: SAMEORIGIN` stops other sites from showing your pages in a frame. If a partner embeds a page, set the header to `null` in `security-headers` and use the CSP directive `frame-ancestors` instead.
   - `Strict-Transport-Security: max-age=86400` makes browsers refuse plain HTTP for this host for a day after each visit. Once every page works over HTTPS, raise it in steps, for example to a month (`2592000`) and then a year (`31536000`). The header checks report anything shorter than a year with low severity. Set it to `null` before you update if the site must stay reachable over HTTP. Browsers that already received the header keep refusing HTTP until its `max-age` runs out; to end that sooner, send `max-age=0` over HTTPS for a while (see [Strict-Transport-Security](docs/usage/security-headers.md#strict-transport-security)). Behind a proxy, it is only sent when Laravel's trusted proxies are configured.
2. **CSP sources.** The hosts in your published `csp.additionalSources` now count. Older configs contain `https:` under `imgSrc`, which allows images from every host. Remove it if you don't want that.
3. **Dependency scans.** `security:scan-dependencies` sends the names of your public packages (for npm also the versions) to Packagist and npm, and can find vulnerabilities it missed before. Exit code `2` means the lookup or the scan failed.
   - In CI without internet access, pass a local file with `--advisories`. This needs no config change.
   - `SECURITY_SCAN_ONLINE=false` keeps the scan offline. On its own it **skips the vulnerability check**: the command warns that the dependencies were not checked and exits with `0`.
   - If you published the config before 2.2.1, `SECURITY_SCAN_ONLINE` and `SECURITY_SCAN_ADVISORIES` do nothing until you add the new keys to `config/artisanpack/security.php`:

     ```php
     'testing' => [
         'scanners' => [
             'dependencies' => [
                 // keep your existing keys
                 'online' => env('SECURITY_SCAN_ONLINE', true),
                 'advisories' => env('SECURITY_SCAN_ADVISORIES'),
                 'timeout' => 15,
             ],
         ],
     ],
     ```
4. **Stored CSP violations.** Older records can still contain tokens in their query strings. Empty the `csp_violation_reports` table once: `CspViolationReport::query()->delete()`. If you have more than `csp.reporting.maxStoredViolations` records (10,000 by default), the oldest are deleted as new ones come in.

## Upgrading to 2.2

2.2 has no API removals, but `kses()` now filters HTML by default. Before 2.2 the default `$config = 1` ran htmLawed with no filtering, so `<script>`, `on*` handlers and `javascript:` URLs survived. That default now applies `Security::KSES_SAFE_CONFIG`, which affects `kses()`, `Security::kses()`, the `html` sanitization rule (`Security::sanitize()`, `BaseFormRequest`) and the `XssProtection` middleware.

Content run through the default config now loses:

- `<script>`, `<iframe>`, `<object>`, `<embed>` and other executable elements;
- `<style>`, `<link>`, `<meta>`, `<base>`, `<form>` and form controls, and `<frame>`/`<frameset>`;
- custom (hyphenated) elements, such as `<x-alert>`;
- `on*`, `style`, `class` and `ping` attributes, plus Alpine/Livewire directives (`x-*`, `@*`, `:*`, `wire:*`) and `is`;
- URL schemes other than `http`/`https` (and `mailto`/`tel` for `href`), which are rewritten to `denied:…`.

It also gains a `user-content-` prefix on `id`/`name` values (with matching `#fragment` links and ID references), and `rel="noopener"` on links with a `target`.

**What to check:**

1. Search for `kses(` calls and `'html'` sanitization rules whose output relies on any of the markup above, such as CSS classes from a rich-text editor, embedded forms, or in-page anchors targeted by your own CSS or JavaScript.
2. For those, pass your own `$config`. To keep the other safe rules, start from `Security::KSES_SAFE_CONFIG` and change one key:

   ```php
   use ArtisanPackUI\Security\Security;

   $config = Security::KSES_SAFE_CONFIG;
   $config['deny_attribute'] = 'on*, ping, style'; // allow class

   $html = kses( $html, $config );
   ```

3. If you passed `$config` or `$spec` to the global `kses()` helper, they were silently dropped before 2.2. The helper now forwards them like `Security::kses()` does, so check those calls still give the output you expect.
4. The `XssProtection` middleware now skips the keys in `artisanpack.security.xss.except` (`password`, `password_confirmation` and `current_password` by default). If you published the config, add the `except` key to keep credentials unfiltered.
5. `ap.security.ksesAllowedTags` subscribers can no longer re-enable unsafe elements (`script`, `style`, `iframe`, forms, frames, …) or custom elements, and wildcard or htmLawed `+`/`-` entries are ignored. Return a plain list of element names.

Any `$config` other than `1` keeps its 2.1 behavior. See [HTML filtering](docs/usage/html-filtering.md) for the full rule set.

## Upgrading from artisanpack-ui/security 1.x to 2.0

Security 2.0 is a **major repackaging**. The monolithic 1.x package has been split into a small core (this package) plus six sibling packages. Functionality is preserved — most of the migration is dependency installation + namespace tweaks.

### TL;DR

1. Bump `artisanpack-ui/security` to `^2.0`.
2. Add the sibling packages you actually use (table below).
3. Update namespaces (`ArtisanPackUI\Security\…` → sibling namespace) for moved classes.
4. Update config paths — sibling packages publish their own config files.
5. Re-run `php artisan migrate`. Sibling migrations are guarded by `Schema::hasTable()` so they're safe to re-run.

### What stays in `artisanpack-ui/security`

The core security toolkit:

- Sanitization helpers + facade methods
- Escaping helpers (Laminas Escaper)
- KSES HTML filtering
- `NoHtml` and `SecureUrl` validation rules
- Middleware: `csp`, `security.headers`, `xss.protection`, `api.security`, `api.rate_limit`
- Content Security Policy (nonce generator, policy service, presets, violation report endpoint, dashboard, commands)
- Security audit + scan + baseline + benchmark Artisan commands
- Testing infrastructure (OWASP/configuration scanners, penetration testing helpers, report generators)

If your application only used these features, no namespace changes are required.

### What moved out

| 1.x feature | New package | New namespace prefix |
|---|---|---|
| Email + TOTP 2FA, password complexity, HIBP breach check, account lockout, advanced session manager | `artisanpack-ui/security-auth` | `ArtisanPackUI\SecurityAuth\` |
| WebAuthn / FIDO2, SAML / OIDC SSO, social auth, biometric, device fingerprinting | `artisanpack-ui/security-advanced-auth` | `ArtisanPackUI\SecurityAdvancedAuth\` |
| Roles, permissions, `HasRoles` trait, `@role` / `@permission` Blade directives | `artisanpack-ui/rbac` | `ArtisanPackUI\Rbac\` |
| Secure file uploads, validation, malware scanning, `HasSecureFiles` trait, `SecureFile` rule, `PasswordPolicy` rule | `artisanpack-ui/secure-uploads` (uploads) / `artisanpack-ui/security-auth` (`PasswordPolicy`) | `ArtisanPackUI\SecureUploads\` / `ArtisanPackUI\SecurityAuth\` |
| Security event logging, anomaly detection, threat intel, SIEM export, incident response, alerting, dashboards | `artisanpack-ui/security-analytics` | `ArtisanPackUI\SecurityAnalytics\` |
| GDPR / CCPA / LGPD — consent, DSR (erasure / portability), DPIA, retention, `PrivacyByDesign` + `Auditable` traits | `artisanpack-ui/compliance` | `ArtisanPackUI\Compliance\` |

### Step-by-step

#### 1. Update `composer.json`

```diff
 "require": {
-    "artisanpack-ui/security": "^1.0"
+    "artisanpack-ui/security": "^2.0",
+    "artisanpack-ui/security-auth": "^1.0",
+    "artisanpack-ui/rbac": "^1.0",
+    "artisanpack-ui/secure-uploads": "^1.0",
+    "artisanpack-ui/security-analytics": "^1.0",
+    "artisanpack-ui/compliance": "^1.0"
 }
```

Only require the siblings you actually use.

#### 2. Update namespaces

Search-and-replace per the table above. Examples:

```diff
-use ArtisanPackUI\Security\Concerns\HasRoles;
+use ArtisanPackUI\Rbac\Concerns\HasRoles;

-use ArtisanPackUI\Security\Rules\PasswordPolicy;
+use ArtisanPackUI\SecurityAuth\Rules\PasswordPolicy;

-use ArtisanPackUI\Security\Rules\SecureFile;
+use ArtisanPackUI\SecureUploads\Rules\SecureFile;

-use ArtisanPackUI\Security\TwoFactor\TwoFactorAuthenticatable;
+use ArtisanPackUI\SecurityAuth\TwoFactor\TwoFactorAuthenticatable;

-use ArtisanPackUI\Security\Concerns\PrivacyByDesign;
+use ArtisanPackUI\Compliance\Traits\PrivacyByDesign;
```

#### 3. Update config references

Each sibling package publishes its own config. The 1.x config keys stayed under `artisanpack.security.*`; sibling configs now live under their own namespace. For example:

```diff
-config('artisanpack.security.compliance.consent.…')
+config('artisanpack.compliance.consent.…')

-config('artisanpack.security.analytics.…')
+config('artisanpack.security_analytics.…')
```

Re-run `php artisan vendor:publish --tag=…-config` for each sibling you install.

#### 4. Migrations

Sibling migrations are **idempotent** — they all wrap `Schema::create()` in `Schema::hasTable()` checks, so running them against a database that was previously migrated by `artisanpack-ui/security` 1.x will simply skip existing tables. Run:

```bash
php artisan migrate
```

#### 5. Removed config sections

The `artisanpack.security` config has been slimmed to core only. The following sections moved into sibling configs:

- `auth.*`, `password.*`, `2fa.*` → `artisanpack.security_auth`
- `roles.*`, `permissions.*` → `artisanpack.rbac`
- `fileUpload.*`, `scanners.*` → `artisanpack.secure_uploads`
- `events.*`, `analytics.*`, `siem.*`, `threatIntel.*` → `artisanpack.security_analytics`
- `compliance.*` → `artisanpack.compliance`

#### 6. Service provider auto-discovery

Sibling providers register themselves via Laravel's package discovery — no manual registration required.

### Common gotchas

- **`HasRoles` / `@role` / `@permission` no longer ship with `artisanpack-ui/security`.** Add `artisanpack-ui/rbac`.
- **`TwoFactor` facade no longer ships with `artisanpack-ui/security`.** Add `artisanpack-ui/security-auth`.
- **`SecureFile` validation rule moved.** Add `artisanpack-ui/secure-uploads`.
- **API token management** (`HasApiTokens` concern, token CRUD endpoints) moved to `artisanpack-ui/security-auth`. The `api.security` and `api.rate_limit` middleware remain core.

### Help

- [Changelog](CHANGELOG.md)
- File issues at the package's repository.
