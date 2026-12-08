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
        "path=/v1/admin/jev ",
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
    for expected in ["path=/v1/admin/keys ", "status=404", "allowed=false"] {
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
