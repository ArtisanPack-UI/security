# Security Headers

The `security.headers` middleware adds security headers to responses. It protects against attacks such as clickjacking and MIME sniffing.

## Usage

Add the middleware to the routes that need the headers, or to a whole group:

```php
Route::middleware(['csp', 'security.headers'])->group(function () {
    // Your routes...
});
```

The headers are not sent on routes without the middleware.

## Default Headers

| Header | Default | Purpose |
|--------|---------|---------|
| `Strict-Transport-Security` | `max-age=86400` | Browsers use HTTPS only for this host, for one day. Sent over HTTPS only. |
| `X-Frame-Options` | `SAMEORIGIN` | Other sites can't show your pages in a frame. |
| `X-Content-Type-Options` | `nosniff` | Browsers don't guess file types. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Other sites see your domain, not the full address. |

The `Content-Security-Policy` header comes from the `csp` middleware. See the [CSP Framework Guide](csp.md).

> **Note:** 2.0.0 to 2.2.0 did not ship these defaults, so the middleware sent nothing unless you added `security-headers` to your config yourself.

## Configuration

Publish the configuration file and edit the `security-headers` array:

```bash
php artisan vendor:publish --tag=security-config
```

```php
// config/artisanpack/security.php

'security-headers' => [
    'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains',
    'X-Frame-Options' => 'DENY',
    'X-Content-Type-Options' => 'nosniff',
    'Referrer-Policy' => 'strict-origin-when-cross-origin',
    'Permissions-Policy' => 'geolocation=(), microphone=(), camera=()',
],
```

Your array replaces the default one as a whole, so list every header you want. Leave a header out, or set it to `null` or an empty string, to not send it.

A header your application sets on a response itself wins over the package's default value. If you change the value in the config, the config wins.

Set `SECURITY_HEADERS_ENABLED=false` to turn the middleware off everywhere.

## Strict-Transport-Security

Once a browser has seen this header, it refuses plain HTTP for your host until `max-age` runs out. You can't take that back quickly, so:

- Start with the default of one day (`86400`). When every page works over HTTPS, raise it to a month (`2592000`), and then to a year (`31536000`). The header checks report anything shorter than a year with low severity.
- Add `includeSubDomains` only when every subdomain has HTTPS.
- Add `preload` only when you want the domain on the browsers' built-in list. Getting off that list takes months.
- To stop using HTTPS, first send `max-age=0` for a while.

Behind a load balancer or proxy that handles HTTPS, configure Laravel's [trusted proxies](https://laravel.com/docs/requests#configuring-trusted-proxies). Otherwise Laravel sees plain HTTP and the header is not sent.
