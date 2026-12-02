//! SSRF guard for Laravel for Rust: fetch user-supplied URLs only when every resolved address is
//! public, pinning the connection to the checked addresses (no DNS-rebinding window), checking
//! each redirect hop again, and capping the response size while streaming.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use reqwest::header::{HeaderMap, LOCATION};
use reqwest::{Method, StatusCode};
use url::Url;

/// Package config, read from `SSRF_GUARD_*` env vars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrfGuardConfig {
    /// `SSRF_GUARD_TIMEOUT` (seconds per hop), default 8.
    pub timeout: Duration,
    /// `SSRF_GUARD_MAX_REDIRECTS`, default 5.
    pub max_redirects: usize,
    /// Default `http`, `https`.
    pub allowed_schemes: Vec<String>,
    /// `SSRF_GUARD_ALLOW_PRIVATE` (local development only), default false.
    pub allow_private: bool,
    /// `SSRF_GUARD_MAX_RESPONSE_SIZE` (bytes, 0 = no cap), default 10 MiB.
    pub max_response_size: usize,
}

impl Default for SsrfGuardConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            max_redirects: 5,
            allowed_schemes: vec!["http".into(), "https".into()],
            allow_private: false,
            max_response_size: 10 * 1024 * 1024,
        }
    }
}

/// Why a request was refused or failed.
#[derive(Debug)]
pub enum SsrfError {
    BlockedHost(String),
    BlockedRedirect(String),
    TooManyRedirects(String),
    ResponseTooLarge { url: String, max_bytes: usize },
    Http(reqwest::Error),
}

impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockedHost(url) => {
                write!(
                    f,
                    "SSRF guard blocked a request to a non-public host: {url}"
                )
            }
            Self::BlockedRedirect(url) => {
                write!(
                    f,
                    "SSRF guard blocked a redirect to a non-public host: {url}"
                )
            }
            Self::TooManyRedirects(url) => write!(
                f,
                "SSRF guard aborted a request that exceeded the redirect limit: {url}"
            ),
            Self::ResponseTooLarge { url, max_bytes } => write!(
                f,
                "SSRF guard aborted a response exceeding {max_bytes} bytes: {url}"
            ),
            Self::Http(error) => write!(f, "SSRF guard request failed: {error}"),
        }
    }
}

impl std::error::Error for SsrfError {}

/// A fully read response.
#[derive(Debug, Clone)]
pub struct SafeResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// The URL that produced this response (after redirects).
    pub url: String,
}

/// The guard.
#[derive(Debug, Clone, Default)]
pub struct SsrfGuard {
    config: SsrfGuardConfig,
}

impl SsrfGuard {
    #[must_use]
    pub fn new(config: SsrfGuardConfig) -> Self {
        Self { config }
    }

    /// Host and the addresses to pin, when the URL is allowed and resolves only to public IPs.
    pub async fn resolve(&self, url: &str) -> Option<(String, Vec<SocketAddr>)> {
        let parsed = Url::parse(url).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if !self.config.allowed_schemes.contains(&scheme) {
            return None;
        }
        let host = parsed.host_str()?.trim_matches(['[', ']']).to_owned();
        let port = parsed.port_or_known_default()?;
        let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::net::lookup_host((host.as_str(), port))
                .await
                .ok()?
                .collect(),
        };
        let allowed = !addrs.is_empty()
            && addrs
                .iter()
                .all(|a| self.config.allow_private || is_public_ip(a.ip()));
        allowed.then_some((host, addrs))
    }

    pub async fn is_public_url(&self, url: &str) -> bool {
        self.resolve(url).await.is_some()
    }

    /// # Errors
    /// See [`SsrfGuard::request`].
    pub async fn get(&self, url: &str) -> Result<SafeResponse, SsrfError> {
        self.request(Method::GET, url, None).await
    }

    /// Send a request, following up to `max_redirects` redirects, each hop re-checked and pinned.
    /// 303 (and 301/302 for non-GET/HEAD) switch to a body-less GET, as browsers do.
    ///
    /// # Errors
    /// Blocked hosts/redirects, too many redirects, an oversized body, or a transport failure.
    pub async fn request(
        &self,
        mut method: Method,
        url: &str,
        mut body: Option<Bytes>,
    ) -> Result<SafeResponse, SsrfError> {
        let mut current = url.to_owned();
        for hop in 0..=self.config.max_redirects {
            let Some((host, addrs)) = self.resolve(&current).await else {
                return Err(if hop == 0 {
                    SsrfError::BlockedHost(current)
                } else {
                    SsrfError::BlockedRedirect(current)
                });
            };
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(self.config.timeout)
                .resolve_to_addrs(&host, &addrs)
                .build()
                .map_err(SsrfError::Http)?;
            let mut request = client.request(method.clone(), &current);
            if let Some(body) = body.clone() {
                request = request.body(body);
            }
            let response = request.send().await.map_err(SsrfError::Http)?;
            let status = response.status();

            if status.is_redirection()
                && let Some(location) = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|l| l.to_str().ok())
            {
                let next = Url::parse(&current)
                    .and_then(|base| base.join(location))
                    .map_err(|_| SsrfError::BlockedRedirect(location.to_owned()))?;
                let downgrade = status == StatusCode::SEE_OTHER
                    || (matches!(status.as_u16(), 301 | 302)
                        && method != Method::GET
                        && method != Method::HEAD);
                if downgrade {
                    method = Method::GET;
                    body = None;
                }
                current = next.to_string();
                continue;
            }
            return self.read(response, current).await;
        }
        Err(SsrfError::TooManyRedirects(url.to_owned()))
    }

    async fn read(
        &self,
        mut response: reqwest::Response,
        url: String,
    ) -> Result<SafeResponse, SsrfError> {
        let cap = self.config.max_response_size;
        let too_large = || SsrfError::ResponseTooLarge {
            url: url.clone(),
            max_bytes: cap,
        };
        if cap > 0 && response.content_length().is_some_and(|l| l > cap as u64) {
            return Err(too_large());
        }
        let mut body = BytesMut::new();
        while let Some(chunk) = response.chunk().await.map_err(SsrfError::Http)? {
            body.extend_from_slice(&chunk);
            if cap > 0 && body.len() > cap {
                return Err(too_large());
            }
        }
        Ok(SafeResponse {
            status: response.status(),
            headers: response.headers().clone(),
            body: body.freeze(),
            url,
        })
    }
}

/// Public unicast only: private, loopback, link-local, CGNAT, benchmarking, reserved,
/// multicast, documentation and every IPv6 form that wraps an IPv4 address are refused.
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    const DENIED: [([u8; 4], u32); 11] = [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([224, 0, 0, 0], 4),
        ([240, 0, 0, 0], 4),
    ];
    !ip.is_documentation() && !DENIED.iter().any(|(net, bits)| in_v4(ip, *net, *bits))
}

fn in_v6(ip: Ipv6Addr, net: u128, bits: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
    u128::from(ip) & mask == net & mask
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let value = u128::from(ip);
    // IPv4-mapped (::ffff:a.b.c.d), NAT64 (64:ff9b::/96), ISATAP and IPv4-compatible (::a.b.c.d).
    let segments = ip.segments();
    let wraps_v4 = in_v6(ip, 0xffff_0000_0000, 96)
        || in_v6(ip, 0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96)
        || (segments[4] & 0xfdff == 0 && segments[5] == 0x5efe)
        || (value >> 32 == 0 && value > 1);
    const DENIED: [(u128, u32); 8] = [
        (0, 128),                     // ::
        (1, 128),                     // ::1
        (0xfc00 << 112, 7),           // unique local
        (0xfe80 << 112, 10),          // link-local
        (0xff00 << 112, 8),           // multicast
        (0x0064_ff9b_0001 << 80, 48), // local NAT64
        (0x2001 << 112, 32),          // Teredo
        (0x2002 << 112, 16),          // 6to4
    ];
    let documentation = in_v6(ip, 0x2001_0db8 << 96, 32);
    !wraps_v4 && !documentation && !DENIED.iter().any(|(net, bits)| in_v6(ip, *net, *bits))
}

/// Reads `SSRF_GUARD_*` env vars and registers a shared [`SsrfGuard`].
pub struct SsrfGuardServiceProvider;

impl ServiceProvider for SsrfGuardServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = SsrfGuardConfig::default();
        config.set(SsrfGuardConfig {
            timeout: env
                .get::<u64>("SSRF_GUARD_TIMEOUT")
                .map_or(defaults.timeout, Duration::from_secs),
            max_redirects: env
                .get("SSRF_GUARD_MAX_REDIRECTS")
                .unwrap_or(defaults.max_redirects),
            allow_private: env
                .get("SSRF_GUARD_ALLOW_PRIVATE")
                .unwrap_or(defaults.allow_private),
            max_response_size: env
                .get("SSRF_GUARD_MAX_RESPONSE_SIZE")
                .unwrap_or(defaults.max_response_size),
            ..defaults
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<SsrfGuardConfig>().clone();
        app.instance(SsrfGuard::new(config));
    }
}
