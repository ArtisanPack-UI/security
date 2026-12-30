---
title: CSP Framework Guide
---

# CSP Framework Guide

This guide covers the Content Security Policy (CSP) framework including policy configuration, nonce-based scripts, report-only mode, and violation reporting.

## Overview

The ArtisanPack Security package provides a comprehensive CSP implementation:

- **Policy Builder**: Fluent API for building CSP policies
- **Nonce Generation**: Automatic nonce generation for inline scripts/styles
- **Report-Only Mode**: Test policies without breaking functionality
- **Violation Reporting**: Collect and analyze CSP violations
- **Environment Profiles**: Different policies for development/production

## What is CSP?

Content Security Policy is an HTTP header that helps prevent cross-site scripting (XSS), clickjacking, and other code injection attacks by specifying which sources of content are allowed to load on your pages.

## Configuration

Configure CSP in `config/artisanpack/security.php`:

```php
'csp' => [
    'enabled' => env('SECURITY_CSP_ENABLED', true),
    'reportOnly' => env('SECURITY_CSP_REPORT_ONLY', false),

    // livewire, strict or relaxed
    'preset' => env('SECURITY_CSP_PRESET', 'livewire'),

    // Bytes, at least 16
    'nonceLength' => 16,

    // Added to the preset
    'additionalSources' => [
        'scriptSrc' => ['https://cdn.example.com'],
        'styleSrc' => ['https://fonts.googleapis.com'],
        'fontSrc' => ['https://fonts.gstatic.com'],
        'imgSrc' => ['https://images.example.com'],
    ],

    'excludedRoutes' => ['api/*', 'livewire/*'],

    'upgradeInsecureRequests' => env('SECURITY_CSP_UPGRADE_INSECURE', true),
    'blockAllMixedContent' => false,

    'reporting' => [
        // See "Violation Reporting" below
    ],
],
```

### Additional Sources

`additionalSources` adds hosts to a preset. Name the directives in camelCase or as in the header (`scriptSrc` or `script-src`). They also apply to routes that choose a preset themselves, such as `csp:strict`.

When a preset sets `script-src-elem` or `style-src-elem`, browsers use those for `<script>`, `<style>` and `<link>` elements instead of `script-src` and `style-src`. Sources for scripts and styles are added to both.

The relaxed preset uses `'strict-dynamic'`. Browsers that know it ignore host names for scripts, so scripts from your additional sources also need the nonce there.

## Basic Usage

### Applying CSP Middleware

```php
// Apply to all web routes
Route::middleware(['csp'])->group(function () {
    Route::get('/', [HomeController::class, 'index']);
});

// Or in app/Http/Kernel.php for global application
protected $middlewareGroups = [
    'web' => [
        // ... other middleware
        \ArtisanPackUI\Security\Http\Middleware\ContentSecurityPolicy::class,
    ],
];
```

### Using Nonces in Blade Templates

```blade
{{-- Inline script with nonce --}}
<script @csp_nonce>
    console.log('This script is allowed');
</script>

{{-- Inline style with nonce --}}
<style @csp_nonce>
    .custom-class { color: blue; }
</style>
```

### JavaScript Framework Integration

For frameworks like Alpine.js or Vue.js:

```blade
<script @csp_nonce>
    window.Alpine = Alpine;
    Alpine.start();
</script>
```

For Livewire:

```php
// In config/livewire.php
'inject_assets' => true,

// CSP is automatically handled when using nonces
```

## Policy Builder

### Fluent API

```php
use ArtisanPackUI\Security\Services\CspPolicyService;

$csp = app(CspPolicyService::class);

$policy = $csp->policy()
    ->defaultSrc("'self'")
    ->scriptSrc("'self'", "'nonce'", 'https://cdn.example.com')
    ->styleSrc("'self'", "'unsafe-inline'")
    ->imgSrc("'self'", 'data:', 'https:')
    ->fontSrc("'self'", 'https://fonts.gstatic.com')
    ->connectSrc("'self'", 'https://api.example.com')
    ->frameSrc("'none'")
    ->objectSrc("'none'")
    ->baseUri("'self'")
    ->formAction("'self'")
    ->frameAncestors("'self'")
    ->upgradeInsecureRequests()
    ->build();
```

### Route-Specific Policies

```php
Route::get('/embed', [EmbedController::class, 'show'])
    ->middleware('csp:embed');

// Define the 'embed' policy in config
'csp' => [
    'policies' => [
        'default' => [
            // Default policy
        ],
        'embed' => [
            'directives' => [
                'frame-ancestors' => ['https://partner.example.com'],
            ],
        ],
    ],
],
```

### Dynamic Policy Modification

```php
use ArtisanPackUI\Security\Facades\Csp;

class PaymentController extends Controller
{
    public function checkout()
    {
        // Add payment provider to CSP for this request
        Csp::addSource('script-src', 'https://js.stripe.com');
        Csp::addSource('frame-src', 'https://js.stripe.com');
        Csp::addSource('connect-src', 'https://api.stripe.com');

        return view('checkout');
    }
}
```

## CSP Directives Reference

| Directive | Purpose | Common Values |
|-----------|---------|---------------|
| `default-src` | Fallback for other directives | `'self'` |
| `script-src` | JavaScript sources | `'self'`, `'nonce'`, domains |
| `style-src` | CSS sources | `'self'`, `'unsafe-inline'` |
| `img-src` | Image sources | `'self'`, `data:`, `https:` |
| `font-src` | Font sources | `'self'`, Google Fonts |
| `connect-src` | AJAX/WebSocket sources | `'self'`, API domains |
| `media-src` | Audio/Video sources | `'self'` |
| `object-src` | Plugin sources (Flash, etc.) | `'none'` |
| `frame-src` | iframe sources | `'self'`, embed domains |
| `frame-ancestors` | Who can embed this page | `'self'` |
| `form-action` | Form submission targets | `'self'` |
| `base-uri` | Base URL restrictions | `'self'` |
| `worker-src` | Web Worker sources | `'self'` |
| `manifest-src` | Manifest file sources | `'self'` |

### Source Values

| Value | Meaning |
|-------|---------|
| `'self'` | Same origin only |
| `'none'` | Block all sources |
| `'unsafe-inline'` | Allow inline (not recommended) |
| `'unsafe-eval'` | Allow eval() (not recommended) |
| `'nonce'` | Allow nonce-matched content |
| `'strict-dynamic'` | Trust scripts loaded by trusted scripts |
| `data:` | Allow data: URIs |
| `https:` | Allow any HTTPS source |
| `domain.com` | Specific domain |
| `*.domain.com` | Wildcard subdomain |

## Nonce-Based CSP

### How Nonces Work

A nonce is a random value generated per-request that allows specific inline scripts/styles to execute:

```html
<!-- This script will execute (nonce matches) -->
<script nonce="abc123">
    console.log('Allowed');
</script>

<!-- This script will be blocked (no nonce) -->
<script>
    console.log('Blocked');
</script>
```

### Configuration

```php
'csp' => [
    'nonceLength' => 16, // Bytes. Lower values are raised to 16.
],
```

### Accessing the Nonce

```blade
{{-- The whole attribute: nonce="..." --}}
<script @csp_nonce>
    console.log('Allowed');
</script>

{{-- Only the value --}}
<meta name="csp-nonce" content="<x-csp-nonce />">
```

```php
use ArtisanPackUI\Security\Facades\Csp;

$nonce = Csp::getNonce();
```

### Nonce with Third-Party Scripts

For scripts that need to dynamically load other scripts:

```php
'directives' => [
    'script-src' => ["'self'", "'nonce'", "'strict-dynamic'"],
],
```

With `'strict-dynamic'`, scripts loaded by a nonced script are automatically trusted.

## Report-Only Mode

Test your CSP without breaking functionality:

### Configuration

```php
'csp' => [
    'report_only' => true,  // Use Content-Security-Policy-Report-Only header
],
```

### Gradual Rollout

```php
// Start in report-only mode
'report_only' => env('CSP_REPORT_ONLY', true),

// In production, gradually enable enforcement
// .env
CSP_REPORT_ONLY=false
```

### Environment-Based Policies

```php
'csp' => [
    'profiles' => [
        'development' => [
            'report_only' => true,
            'directives' => [
                'default-src' => ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
            ],
        ],
        'production' => [
            'report_only' => false,
            'directives' => [
                'default-src' => ["'self'"],
                'script-src' => ["'self'", "'nonce'"],
            ],
        ],
    ],
    'active_profile' => env('CSP_PROFILE', 'production'),
],
```

## Violation Reporting

### Enable Reporting

```php
'reporting' => [
    'enabled' => env('SECURITY_CSP_REPORTING_ENABLED', true),
    'uri' => '/csp-violation',
    'storeViolations' => env('SECURITY_CSP_STORE_VIOLATIONS', true),
    'maxReportsPerMinute' => 60,    // requests per IP address, 0 = no limit
    'maxStoredViolations' => 10000, // 0 = no limit
    'retentionDays' => 30,          // used by security:csp:prune
],
```

### Report Endpoint

The package registers `POST /csp-violation` and adds it to the policy as `report-uri`. The endpoint is public, because browsers send reports without signing in. It accepts `report-uri` reports (`application/csp-report`) and Reporting API reports (`application/reports+json`).

It answers `204` to every request, or `429` once an IP address has sent more than `maxReportsPerMinute` requests in a minute. One request can hold up to 20 reports. Bodies over 64 KB are ignored.

### What Is Stored

- The same violation on the same page is one record with a counter.
- Query strings, fragments, user names and passwords are removed from addresses, because they can hold tokens. **Paths are kept.** If your application puts secrets in paths, such as `/reset-password/{token}`, add those routes to `excludedRoutes`, so that their pages send no reports. A report from the next page can still name such a page as its referrer. To collect nothing at all, set `reporting.enabled` to `false`.
- Setting `storeViolations` to `false` only turns off the database. The addresses, with their paths, are then written to the application log instead.
- Nonces are removed from the stored policy.
- Above `maxStoredViolations` records, the ones seen longest ago are deleted.

### Viewing Violations

```php
use ArtisanPackUI\Security\Models\CspViolationReport;

$latest = CspViolationReport::query()->latest('last_seen_at')->limit(20)->get();

$scripts = CspViolationReport::query()->where('violated_directive', 'like', 'script-src%')->get();
```

```bash
# Statistics for the last week
php artisan security:csp:stats --days=7 --detailed

# Delete violations not seen for the configured number of days, or for 14 days
php artisan security:csp:prune
php artisan security:csp:prune --days=14
```

### Livewire Component

With `livewire/livewire` installed, you can show the violations on a page:

```blade
<livewire:csp-dashboard />
```

Only users with the `viewSecurityDashboard` ability can see it, so define that gate first:

```php
Gate::define('viewSecurityDashboard', fn (User $user) => $user->is_admin);
```

## Common Configurations

### Minimal Secure Policy

```php
'directives' => [
    'default-src' => ["'self'"],
    'script-src' => ["'self'"],
    'style-src' => ["'self'"],
    'img-src' => ["'self'"],
    'font-src' => ["'self'"],
    'object-src' => ["'none'"],
    'base-uri' => ["'self'"],
    'form-action' => ["'self'"],
    'frame-ancestors' => ["'none'"],
],
```

### With Google Services

```php
'directives' => [
    'default-src' => ["'self'"],
    'script-src' => [
        "'self'",
        "'nonce'",
        'https://www.google-analytics.com',
        'https://www.googletagmanager.com',
        'https://www.google.com/recaptcha/',
        'https://www.gstatic.com/recaptcha/',
    ],
    'style-src' => [
        "'self'",
        "'unsafe-inline'",  // Required for some Google widgets
        'https://fonts.googleapis.com',
    ],
    'img-src' => [
        "'self'",
        'data:',
        'https://www.google-analytics.com',
        'https://www.googletagmanager.com',
    ],
    'font-src' => [
        "'self'",
        'https://fonts.gstatic.com',
    ],
    'frame-src' => [
        "'self'",
        'https://www.google.com/recaptcha/',
    ],
    'connect-src' => [
        "'self'",
        'https://www.google-analytics.com',
    ],
],
```

### With Stripe

```php
'directives' => [
    'script-src' => [
        "'self'",
        "'nonce'",
        'https://js.stripe.com',
    ],
    'frame-src' => [
        "'self'",
        'https://js.stripe.com',
        'https://hooks.stripe.com',
    ],
    'connect-src' => [
        "'self'",
        'https://api.stripe.com',
    ],
],
```

### With CDN Assets

```php
'directives' => [
    'script-src' => [
        "'self'",
        'https://cdn.jsdelivr.net',
        'https://unpkg.com',
    ],
    'style-src' => [
        "'self'",
        'https://cdn.jsdelivr.net',
        'https://unpkg.com',
    ],
],
```

### SPA with API

```php
'directives' => [
    'default-src' => ["'self'"],
    'script-src' => ["'self'", "'nonce'"],
    'style-src' => ["'self'", "'nonce'"],
    'connect-src' => [
        "'self'",
        'https://api.example.com',
        'wss://ws.example.com',  // WebSocket
    ],
    'img-src' => ["'self'", 'data:', 'blob:', 'https://cdn.example.com'],
],
```

## Artisan Commands

### Generate CSP Policy

```bash
# Interactive policy generator
php artisan security:generate-csp

# Generate from template
php artisan security:generate-csp --template=strict

# Generate for specific use case
php artisan security:generate-csp --preset=google-analytics,stripe
```

### Test CSP Policy

```bash
# Check the configured policy
php artisan security:csp:test --show-policy

# Check another preset
php artisan security:csp:test --preset=strict
```

## Troubleshooting

### Common Issues

#### Inline Scripts Blocked

**Problem**: `Refused to execute inline script`

**Solution**: Add nonce to inline scripts:

```blade
{{-- Before --}}
<script>console.log('blocked');</script>

{{-- After --}}
<script @csp_nonce>console.log('allowed');</script>
```

#### Styles Not Loading

**Problem**: Inline styles blocked

**Solution**: Use nonces or external stylesheets:

```blade
{{-- Option 1: Nonce --}}
<style @csp_nonce>
    .class { color: blue; }
</style>

{{-- Option 2: Move to external file --}}
<link rel="stylesheet" href="/css/custom.css">
```

#### Third-Party Script Blocked

**Problem**: External script blocked

**Solution**: Add domain to script-src:

```php
'script-src' => ["'self'", 'https://example-cdn.com'],
```

#### Images Not Loading

**Problem**: Images from data: URIs blocked

**Solution**: Add data: to img-src:

```php
'img-src' => ["'self'", 'data:'],
```

### Debugging Tips

1. **Check Browser Console**: CSP violations appear in the console
2. **Use Report-Only**: Test without breaking functionality
3. **Review Violation Reports**: Identify what's being blocked
4. **Start Permissive**: Begin with a loose policy and tighten

### Development vs Production

```php
// config/artisanpack/security.php
'csp' => [
    'enabled' => env('CSP_ENABLED', true),
    'report_only' => env('CSP_REPORT_ONLY', app()->isLocal()),
],
```

## Events

| Event | Trigger |
|-------|---------|
| `CspViolationReported` | CSP violation received |
| `CspPolicyApplied` | CSP header added to response |
| `CspNonceGenerated` | New nonce generated for request |

## Best Practices

### 1. Start with Report-Only

```php
'report_only' => true,
```

Monitor violations before enforcing.

### 2. Use Nonces Over unsafe-inline

```php
// Good
'script-src' => ["'self'", "'nonce'"],

// Avoid
'script-src' => ["'self'", "'unsafe-inline'"],
```

### 3. Be Specific with Sources

```php
// Good - specific domain
'script-src' => ["'self'", 'https://cdn.example.com'],

// Avoid - too permissive
'script-src' => ["'self'", 'https:'],
```

### 4. Block Dangerous Directives

```php
'object-src' => ["'none'"],      // Block plugins
'base-uri' => ["'self'"],        // Prevent base tag injection
'form-action' => ["'self'"],     // Prevent form hijacking
```

### 5. Use frame-ancestors

```php
'frame-ancestors' => ["'self'"],  // Prevent clickjacking
```

### 6. Upgrade Insecure Requests

```php
'upgrade-insecure-requests' => true,
```

## Related Documentation

- [Implementation Guide](../advanced/implementation-guide.md)
- [Security Headers](../advanced/security-guidelines.md)
- [Configuration Reference](../installation/configuration.md)
- [Troubleshooting Guide](../troubleshooting.md)
