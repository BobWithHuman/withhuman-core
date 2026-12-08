//! Who may reach the administration API (`/v1/admin/...`), and the record of every request to it.
//!
//! The admin API can issue and revoke keys and point every employee's prompts at another Jev, so
//! a bearer token alone is not enough on a port every PC can reach: the company server lets in
//! only the addresses `WITHHUMAN_ADMIN_ALLOW_FROM` names. Anyone else gets the answer of a
//! disabled admin API, so the port does not reveal that one is there. Every admin request, let in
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
    let method = request.method().clone();
    // The path alone: a query string is not recorded.
    let path = request.uri().path().to_owned();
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
    tracing::info!(
        target: AUDIT_TARGET,
        method = %method,
        path = %path,
        peer = %peer,
        status = response.status().as_u16(),
        allowed,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "admin request"
    );
    response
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
