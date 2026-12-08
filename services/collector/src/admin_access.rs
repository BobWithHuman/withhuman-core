//! Who may reach the administration API (`/v1/admin/...`), and the record of every request to it.
//!
//! The admin API can issue and revoke keys and point every employee's prompts at another Jev.
//! When `WITHHUMAN_ADMIN_ALLOW_FROM` is set, only the addresses it names get past the bearer
//! token's check; anyone else gets the answer of a disabled admin API, so the port does not
//! reveal that one is there. Unset, the token alone guards it. Every admin request, let in
//! or not, leaves one line under [`AUDIT_TARGET`]; the server's log (journald under systemd) is
//! the audit trail.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use ipnet::IpNet;

use crate::inventory::error;

/// The `tracing` target of the admin API's audit lines.
pub const AUDIT_TARGET: &str = "withhuman::audit";

/// Reads a `WITHHUMAN_ADMIN_ALLOW_FROM` list: comma-separated networks (`10.0.0.0/24`,
/// `fd00::/64`) or single addresses (a `/32` or `/128`). A list that names nothing is refused
/// rather than read as "anyone".
pub fn parse_admin_allow(value: &str) -> Result<Vec<IpNet>, String> {
    let mut nets = Vec::new();
    for item in value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let net = match item.parse::<IpNet>() {
            Ok(net) => net.trunc(),
            Err(_) => match item.parse::<IpAddr>() {
                Ok(ip) => IpNet::from(ip.to_canonical()),
                Err(_) => {
                    return Err(format!(
                        "invalid address {item:?}: use an IP address or a network such as 10.0.0.0/24"
                    ));
                }
            },
        };
        nets.push(net);
    }
    if nets.is_empty() {
        return Err("names no address; list who may use the admin API, e.g. 127.0.0.1,::1".into());
    }
    Ok(nets)
}

fn is_admin_path(path: &str) -> bool {
    path == "/v1/admin" || path.starts_with("/v1/admin/")
}

/// The peer's address as the allowlist sees it: an IPv4 client on a dual-stack socket arrives
/// as `::ffff:a.b.c.d` and is matched as `a.b.c.d`.
fn peer_ip(request: &Request) -> Option<IpAddr> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_canonical())
}

/// Middleware on the whole router: every admin path passes here, including ones added later.
/// Other paths go straight through.
pub(crate) async fn guard(
    State(allow): State<Arc<Option<Vec<IpNet>>>>,
    request: Request,
    next: Next,
) -> Response {
    if !is_admin_path(request.uri().path()) {
        return next.run(request).await;
    }
    let started = Instant::now();
    let (method, _) = audited(request.method().as_str(), MAX_AUDITED_METHOD);
    // The path alone: a query string is not recorded.
    let (path, truncated) = audited(request.uri().path(), MAX_AUDITED_PATH);
    let peer = peer_ip(&request);
    let allowed = match allow.as_ref() {
        None => true,
        // Without the peer's address there is nothing to check it against.
        Some(nets) => peer.is_some_and(|ip| nets.iter().any(|net| net.contains(&ip))),
    };
    let response = if allowed {
        next.run(request).await
    } else {
        error(StatusCode::NOT_FOUND, "admin_api_disabled")
    };
    // Neither the Authorization header nor a body is recorded.
    let peer = peer.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
    // The path last: whatever a caller put in it, the fields before it are the server's own.
    tracing::info!(
        target: AUDIT_TARGET,
        method = %method,
        peer = %peer,
        status = response.status().as_u16(),
        allowed,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        truncated,
        path = %path,
        "admin request"
    );
    response
}

/// Bytes of a path kept in an audit line; the rest is dropped and the line says `truncated`.
const MAX_AUDITED_PATH: usize = 256;
const MAX_AUDITED_METHOD: usize = 32;

/// `value` as it goes into an audit line: every byte outside the visible ASCII range
/// (`0x21..=0x7E`) percent-encoded, so a request cannot write a space, a line break or a Unicode
/// separator into the line and pass off text as another field or record, and at most `max`
/// bytes, so it cannot make the journal split the line either. True when it was cut.
pub(crate) fn audited(value: &str, max: usize) -> (String, bool) {
    let mut out = String::with_capacity(value.len().min(max));
    for byte in value.bytes() {
        let piece = if (0x21..=0x7E).contains(&byte) {
            char::from(byte).to_string()
        } else {
            format!("%{byte:02X}")
        };
        if out.len() + piece.len() > max {
            return (out, true);
        }
        out.push_str(&piece);
    }
    (out, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_addresses_and_networks_of_both_families_are_read() {
        let nets = parse_admin_allow(" 127.0.0.1, ::1 ,10.0.0.0/8,fd00::/8,10.1.2.3/24").unwrap();
        let shown: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "127.0.0.1/32",
                "::1/128",
                "10.0.0.0/8",
                "fd00::/8",
                "10.1.2.0/24"
            ]
        );
    }

    /// What `install.sh --admin-from` lets through (its test lists the same values) must start
    /// the server.
    #[test]
    fn every_form_install_sh_accepts_is_read() {
        for value in [
            "10.0.0.5",
            "0.0.0.0/0",
            "192.168.10.0/24",
            "fd00::/8",
            "::1",
            "::",
            "::ffff:10.0.0.5",
            "1:2:3:4:5:6:7:8/128",
            "1:2:3:4:5:6:1.2.3.4",
            "FE80::1",
            "10.0.0.5,fd00::5,",
        ] {
            assert!(parse_admin_allow(value).is_ok(), "{value}");
        }
    }

    #[test]
    fn an_ipv4_mapped_address_is_read_as_ipv4() {
        let nets = parse_admin_allow("::ffff:10.0.0.5").unwrap();
        assert_eq!(nets[0].to_string(), "10.0.0.5/32");
    }

    #[test]
    fn an_empty_or_invalid_list_is_refused() {
        for value in ["", " ", ",", " , "] {
            assert!(parse_admin_allow(value).is_err(), "{value:?}");
        }
        for value in [
            "10.0.0.0/33",
            "example.com",
            "10.0.0.1,*",
            "0.0.0.0/-1",
            "10.0.0",
        ] {
            let e = parse_admin_allow(value).unwrap_err();
            assert!(e.contains("invalid address"), "{value:?}: {e}");
        }
    }

    #[test]
    fn an_audited_value_is_visible_ascii_and_capped() {
        assert_eq!(
            audited("/v1/admin/keys", 256),
            ("/v1/admin/keys".into(), false)
        );
        let (path, cut) = audited("/v1/admin/a\u{a0}peer=1.2.3.4\u{2028}status=200 x\n", 256);
        assert_eq!(
            path,
            "/v1/admin/a%C2%A0peer=1.2.3.4%E2%80%A8status=200%20x%0A"
        );
        assert!(!cut);
        let (path, cut) = audited(&format!("/v1/admin/{}", "\u{a0}".repeat(100)), 256);
        assert!(cut && path.len() <= 256 && path.ends_with("%A0"), "{path}");
    }

    #[test]
    fn only_admin_paths_are_guarded() {
        for path in ["/v1/admin", "/v1/admin/keys", "/v1/admin/jev/test"] {
            assert!(is_admin_path(path), "{path}");
        }
        for path in [
            "/healthz",
            "/v1/administrator",
            "/v1/me/sessions",
            "/v1/hooks/health",
        ] {
            assert!(!is_admin_path(path), "{path}");
        }
    }
}
