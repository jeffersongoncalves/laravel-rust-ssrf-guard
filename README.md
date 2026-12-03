![Laravel Rust SSRF Guard](banners/laravel-rust-ssrf-guard.png)

# Laravel Rust SSRF Guard

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-ssrf-guard?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-ssrf-guard/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-ssrf-guard/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-ssrf-guard/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-ssrf-guard?style=flat-square)](LICENSE.md)

Fetch user-supplied URLs in [Laravel for Rust](https://laravel.com/rust) without server-side request forgery. A request goes out only when every address the host resolves to is public. The connection is then pinned to exactly those checked addresses, so there's no DNS-rebinding window. Every redirect hop is checked and pinned again, and the response size is capped while it streams.

Rust port of [jeffersongoncalves/laravel-ssrf-guard](https://github.com/jeffersongoncalves/laravel-ssrf-guard). It uses reqwest directly, because pinning DNS (the PHP version's `CURLOPT_RESOLVE`) needs `resolve_to_addrs`, which the framework's HTTP client doesn't expose.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-ssrf-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-ssrf-guard" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_ssrf_guard::SsrfGuardServiceProvider);
    })
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SSRF_GUARD_TIMEOUT` | `8` | Seconds per hop |
| `SSRF_GUARD_MAX_REDIRECTS` | `5` | |
| `SSRF_GUARD_MAX_RESPONSE_SIZE` | `10485760` | Bytes, `0` = no cap (checked against `Content-Length` and while streaming) |
| `SSRF_GUARD_ALLOW_PRIVATE` | `false` | Local development only |

Only `http` and `https` URLs are allowed (`allowed_schemes`).

## Usage

```rust
use laravel::container::Inject;
use laravel_rust_ssrf_guard::{SsrfError, SsrfGuard};
use reqwest::Method;

async fn preview(guard: Inject<SsrfGuard>, url: String) -> Result<String, SsrfError> {
    if !guard.is_public_url(&url).await {
        return Ok("blocked".into());
    }
    let page = guard.get(&url).await?; // SafeResponse { status, headers, body, url }
    guard.request(Method::POST, &url, Some("payload".into())).await?;
    Ok(String::from_utf8_lossy(&page.body).into_owned())
}
```

A `303` redirect becomes a body-less `GET`, and so do `301` and `302` for anything other than GET or HEAD.

Errors:

- `BlockedHost` / `BlockedRedirect`: the URL or a redirect target isn't allowed.
- `TooManyRedirects`: more hops than `max_redirects`.
- `ResponseTooLarge`: the body went over the size cap.
- `Http`: the request itself failed.

## What's blocked

- **IPv4**:
  - private: `10/8`, `172.16/12`, `192.168/16`;
  - loopback and "this network": `127/8`, `0/8`;
  - link-local, including cloud metadata: `169.254/16`;
  - CGNAT: `100.64/10`;
  - `192.0.0/24` and benchmarking: `198.18/15`;
  - documentation ranges;
  - multicast and reserved: `224/4`, `240/4`.
- **IPv6**:
  - `::` and `::1`;
  - unique local `fc00::/7` and link-local `fe80::/10`;
  - multicast;
  - documentation `2001:db8::/32`;
  - Teredo `2001::/32` and 6to4 `2002::/16`;
  - local NAT64 `64:ff9b:1::/48`.
- **IPv6 that wraps IPv4**: IPv4-mapped, NAT64, ISATAP and IPv4-compatible addresses, so `::ffff:127.0.0.1` can't slip through.

`is_public_ip` is public.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
