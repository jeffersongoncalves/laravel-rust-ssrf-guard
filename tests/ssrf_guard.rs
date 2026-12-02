use std::net::IpAddr;

use laravel_rust_ssrf_guard::{SsrfError, SsrfGuard, SsrfGuardConfig, is_public_ip};

fn public(ip: &str) -> bool {
    is_public_ip(ip.parse::<IpAddr>().unwrap())
}

#[test]
fn classifies_addresses() {
    for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
        assert!(public(ip), "{ip} should be public");
    }
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
        "2001::1",
        "2002::1",
        "2001:db8::1",
        "::7f00:1",
    ] {
        assert!(!public(ip), "{ip} should be blocked");
    }
}

#[tokio::test]
async fn blocks_non_public_and_bad_schemes() {
    let guard = SsrfGuard::default();
    assert!(!guard.is_public_url("http://127.0.0.1/").await);
    assert!(!guard.is_public_url("http://[::1]:8080/").await);
    assert!(
        !guard
            .is_public_url("http://169.254.169.254/latest/meta-data")
            .await
    );
    assert!(!guard.is_public_url("file:///etc/passwd").await);
    assert!(!guard.is_public_url("gopher://8.8.8.8/").await);
    assert!(!guard.is_public_url("not a url").await);
    assert!(guard.is_public_url("https://8.8.8.8/").await);

    assert!(matches!(
        guard.get("http://localhost:1/").await,
        Err(SsrfError::BlockedHost(_))
    ));

    let dev = SsrfGuard::new(SsrfGuardConfig {
        allow_private: true,
        ..SsrfGuardConfig::default()
    });
    assert!(dev.is_public_url("http://127.0.0.1/").await);
}
