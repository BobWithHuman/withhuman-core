//! `/v1/admin/...` only from the addresses `admin_allow` names, and one audit line per request.

use std::{
    io::{self, Write},
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
};

use async_trait::async_trait;
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
    routing::get,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use withhuman_collector::{
    CollectorConfig, CollectorService, GeneratorError, GeneratorTransport, NormalizedEvent,
    app_with_transport,
    audit::{AUDIT_TARGET, AuditLog},
    parse_admin_allow,
};
use withhuman_contracts::events::EventResponse;

const ADMIN_TOKEN: &str = "admin-secret-token-7f3a";

struct DummyGenerator;

#[async_trait]
impl GeneratorTransport for DummyGenerator {
    async fn send(&self, _event: NormalizedEvent) -> Result<EventResponse, GeneratorError> {
        Err(GeneratorError::Rejected(500))
    }
}

/// A Decision service whose `/v1/internal/jev` answers, so that a request let in gets a 200.
async fn fake_decision() -> String {
    let router = Router::new().route(
        "/v1/internal/jev",
        get(|| async { Json(json!({ "provider": "jev" })) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

async fn app(allow: Option<&str>) -> Router {
    let config = CollectorConfig {
        admin_token: Some(ADMIN_TOKEN.into()),
        admin_allow: allow.map(|value| parse_admin_allow(value).unwrap()),
        decision_url: Some(fake_decision().await),
        ..CollectorConfig::default()
    };
    app_with_transport(CollectorService::new(config, Arc::new(DummyGenerator)))
}

/// `GET path` with the admin token, from `peer` when given.
fn request(path: &str, peer: Option<&str>) -> Request<Body> {
    let mut request = Request::get(path)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    if let Some(peer) = peer {
        let addr: SocketAddr = peer.parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(addr));
    }
    request
}

async fn send(app: Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn an_allowed_peer_reaches_the_admin_api() {
    let app = app(Some("10.0.0.0/8, 192.168.1.7")).await;
    for peer in ["10.20.30.40:50000", "192.168.1.7:443"] {
        let (status, body) = send(app.clone(), request("/v1/admin/jev", Some(peer))).await;
        assert_eq!(status, StatusCode::OK, "{peer}: {body}");
        assert_eq!(body["provider"], "jev");
    }
}

#[tokio::test]
async fn any_other_peer_gets_the_answer_of_a_disabled_admin_api() {
    let app = app(Some("10.0.0.0/8")).await;
    for path in ["/v1/admin/jev", "/v1/admin/keys", "/v1/admin/no-such-route"] {
        let (status, body) = send(app.clone(), request(path, Some("192.168.1.7:443"))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(body, json!({ "error": "admin_api_disabled" }), "{path}");
    }
    // The same body as an admin API switched off altogether.
    let off = app_with_transport(CollectorService::new(
        CollectorConfig::default(),
        Arc::new(DummyGenerator),
    ));
    let (status, body) = send(off, request("/v1/admin/keys", None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "admin_api_disabled" }));
}

#[tokio::test]
async fn without_the_peer_address_an_allowlist_denies() {
    let app = app(Some("0.0.0.0/0, ::/0")).await;
    let (status, body) = send(app, request("/v1/admin/jev", None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "admin_api_disabled");
}

#[tokio::test]
async fn an_ipv4_client_on_a_dual_stack_socket_is_matched_as_ipv4() {
    let app = app(Some("10.0.0.0/8")).await;
    let (status, _) = send(
        app.clone(),
        request("/v1/admin/jev", Some("[::ffff:10.1.2.3]:443")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(
        app,
        request("/v1/admin/jev", Some("[::ffff:192.168.1.7]:443")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn without_an_allowlist_the_admin_api_is_as_before() {
    let app = app(None).await;
    for peer in [None, Some("203.0.113.9:443")] {
        let (status, _) = send(app.clone(), request("/v1/admin/jev", peer)).await;
        assert_eq!(status, StatusCode::OK, "{peer:?}");
    }
    // The token is still checked.
    let wrong = Request::get("/v1/admin/jev")
        .header(header::AUTHORIZATION, "Bearer wrong")
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(app, wrong).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "admin_token_invalid");
}

#[tokio::test]
async fn other_paths_are_not_limited() {
    let app = app(Some("10.0.0.0/8")).await;
    let (status, _) = send(app, request("/healthz", Some("192.168.1.7:443"))).await;
    assert_eq!(status, StatusCode::OK);
}

/// Collects what an [`AuditLog`] writes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// The process's subscriber, set once. A per-thread one would miss events: tracing caches
/// whether a call site is wanted, and another test's thread can fill that cache first.
fn audit_lines() -> &'static Captured {
    static CAPTURED: OnceLock<Captured> = OnceLock::new();
    CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        tracing::subscriber::set_global_default(AuditLog::new(captured.clone())).unwrap();
        captured
    })
}

#[tokio::test]
async fn every_admin_request_leaves_one_audit_line_without_the_token() {
    let captured = audit_lines();
    let app = app(Some("10.0.0.0/8")).await;

    // Peers no other test uses, so that only this test's lines are read.
    send(
        app.clone(),
        request(
            "/v1/admin/jev?api_key=query-secret",
            Some("10.77.66.55:5000"),
        ),
    )
    .await;
    send(
        app.clone(),
        request("/v1/admin/keys", Some("192.0.2.201:443")),
    )
    .await;
    send(app, request("/healthz", Some("10.77.66.55:5000"))).await;

    let text = captured.text();
    let mine = |peer: &str| -> Vec<String> {
        text.lines()
            .filter(|line| line.contains(&format!("peer={peer} ")))
            .map(str::to_owned)
            .collect()
    };
    let allowed = mine("10.77.66.55");
    assert_eq!(allowed.len(), 1, "{text}");
    assert!(allowed[0].starts_with(&format!("{AUDIT_TARGET}: admin request ")));
    for expected in [
        "method=GET",
        " truncated=false path=/v1/admin/jev",
        "status=200",
        "allowed=true",
    ] {
        assert!(
            allowed[0].contains(expected),
            "{expected} not in {}",
            allowed[0]
        );
    }
    let denied = mine("192.0.2.201");
    assert_eq!(denied.len(), 1, "{text}");
    for expected in [
        " truncated=false path=/v1/admin/keys",
        "status=404",
        "allowed=false",
    ] {
        assert!(
            denied[0].contains(expected),
            "{expected} not in {}",
            denied[0]
        );
    }
    assert!(!text.contains(ADMIN_TOKEN), "{text}");
    assert!(!text.contains("Bearer"), "{text}");
    assert!(!text.contains("query-secret"), "{text}");
}

/// Sends `head` (a raw request line and headers) to a Collector served on loopback and returns
/// the audit lines whose path holds `marker`. Raw bytes reach the server as httparse takes them.
async fn audit_lines_for_raw_request(head: &[u8], marker: &str) -> Vec<String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let captured = audit_lines();
    let free = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let address = free();
    let config = CollectorConfig {
        bind_address: address,
        ext_authz_address: free(),
        admin_token: Some(ADMIN_TOKEN.into()),
        ..CollectorConfig::default()
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(withhuman_collector::serve(config, async move {
        let _ = stopped.await;
    }));
    let mut stream = None;
    for _ in 0..50 {
        match tokio::net::TcpStream::connect(address).await {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
    let mut stream = stream.expect("the Collector listens");
    stream.write_all(head).await.unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut answer),
    )
    .await;
    assert!(
        answer.starts_with(b"HTTP/1.1 "),
        "{}",
        String::from_utf8_lossy(&answer)
    );
    let _ = stop.send(());
    let _ = server.await;
    captured
        .text()
        .lines()
        .filter(|line| line.contains(marker))
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn a_path_cannot_forge_audit_fields() {
    let mut head = b"GET /v1/admin/mk81%C2%A0peer=6.6.6.6".to_vec();
    head.extend_from_slice(b"\xC2\xA0status=200\xE2\x80\xA8allowed=true HTTP/1.1\r\n");
    head.extend_from_slice(b"Host: x\r\nConnection: close\r\n\r\n");
    let lines = audit_lines_for_raw_request(&head, "mk81").await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert!(line.is_ascii(), "{line}");
    assert_eq!(line.matches(" peer=").count(), 1, "{line}");
    assert!(line.contains(" peer=127.0.0.1 "), "{line}");
    assert_eq!(line.matches(" status=").count(), 1, "{line}");
    assert_eq!(line.matches(" allowed=").count(), 1, "{line}");
    assert!(
        line.ends_with(
            " truncated=false path=/v1/admin/mk81%C2%A0peer=6.6.6.6%C2%A0status=200%E2%80%A8allowed=true"
        ),
        "{line}"
    );
}

#[tokio::test]
async fn an_oversized_path_is_cut_and_marked() {
    let long = format!("/v1/admin/mk82{}", "a".repeat(60_000));
    let head = format!("GET {long} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let lines = audit_lines_for_raw_request(head.as_bytes(), "mk82").await;
    assert_eq!(lines.len(), 1, "{} lines", lines.len());
    let line = &lines[0];
    assert!(line.len() < 1_024, "{} bytes", line.len());
    assert!(
        line.contains(" truncated=true path=/v1/admin/mk82"),
        "{line}"
    );
    let path = line.rsplit_once(" path=").unwrap().1;
    assert_eq!(path.len(), 256, "{path}");
}
