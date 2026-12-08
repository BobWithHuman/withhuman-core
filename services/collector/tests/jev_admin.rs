//! Collector `/v1/admin/jev` and `/v1/admin/jev/test` authentication and forwarding tests.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use withhuman_collector::{
    CollectorConfig, CollectorService, GeneratorError, GeneratorTransport, NormalizedEvent,
    app_with_transport,
};
use withhuman_contracts::events::EventResponse;

const ADMIN_TOKEN: &str = "admin-secret-token";
const INTERNAL_TOKEN: &str = "internal-engine-token";

struct DummyGenerator;

#[async_trait]
impl GeneratorTransport for DummyGenerator {
    async fn send(&self, _event: NormalizedEvent) -> Result<EventResponse, GeneratorError> {
        Err(GeneratorError::Rejected(500))
    }
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    internal_header: Option<String>,
    body: Option<Value>,
}

struct FakeDecision {
    url: String,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl FakeDecision {
    async fn start() -> Self {
        let captured: Arc<Mutex<Vec<CapturedRequest>>> = Arc::default();
        let router = Router::new()
            .route(
                "/v1/internal/jev",
                get(handle_get).put(handle_put).delete(handle_delete),
            )
            .route("/v1/internal/jev/test", post(handle_test))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            url: format!("http://{addr}"),
            captured,
        }
    }

    fn captured(&self) -> Vec<CapturedRequest> {
        self.captured.lock().unwrap().clone()
    }
}

fn check_internal(headers: &HeaderMap) -> Option<String> {
    headers
        .get(withhuman_common::internal::HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

async fn handle_get(
    State(captured): State<Arc<Mutex<Vec<CapturedRequest>>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    captured.lock().unwrap().push(CapturedRequest {
        method: "GET".to_owned(),
        path: "/v1/internal/jev".to_owned(),
        internal_header: check_internal(&headers),
        body: None,
    });
    (
        StatusCode::OK,
        Json(json!({
            "provider": "jev",
            "mode": "typesafe",
            "url": "https://api.typesafe.ai",
            "model": "jev-1.14.0",
            "timeout_ms": 3000,
            "api_key_set": true,
            "ca_cert_set": false,
            "source": "env"
        })),
    )
}

async fn handle_put(
    State(captured): State<Arc<Mutex<Vec<CapturedRequest>>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    captured.lock().unwrap().push(CapturedRequest {
        method: "PUT".to_owned(),
        path: "/v1/internal/jev".to_owned(),
        internal_header: check_internal(&headers),
        body: Some(body.clone()),
    });
    if body.get("url").and_then(Value::as_str) == Some("http://10.0.0.5:8080") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "insecure_jev_url" })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "provider": "jev",
            "mode": "custom",
            "url": body["url"],
            "model": "jev-custom",
            "timeout_ms": 4000,
            "api_key_set": true,
            "ca_cert_set": false,
            "source": "override"
        })),
    )
}

async fn handle_delete(
    State(captured): State<Arc<Mutex<Vec<CapturedRequest>>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    captured.lock().unwrap().push(CapturedRequest {
        method: "DELETE".to_owned(),
        path: "/v1/internal/jev".to_owned(),
        internal_header: check_internal(&headers),
        body: None,
    });
    (
        StatusCode::OK,
        Json(json!({
            "provider": "jev",
            "mode": "typesafe",
            "url": "https://api.typesafe.ai",
            "model": "jev-1.14.0",
            "timeout_ms": 3000,
            "api_key_set": true,
            "ca_cert_set": false,
            "source": "env"
        })),
    )
}

async fn handle_test(
    State(captured): State<Arc<Mutex<Vec<CapturedRequest>>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    captured.lock().unwrap().push(CapturedRequest {
        method: "POST".to_owned(),
        path: "/v1/internal/jev/test".to_owned(),
        internal_header: check_internal(&headers),
        body: Some(body.clone()),
    });
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "url": body["url"].as_str().unwrap_or("https://api.typesafe.ai"),
            "model": body["model"].as_str().unwrap_or("jev-1.14.0"),
            "latency_ms": 12
        })),
    )
}

fn collector_app(admin_token: Option<&str>, decision_url: Option<String>) -> Router {
    let config = CollectorConfig {
        admin_token: admin_token.map(str::to_owned),
        decision_url,
        internal_token: Some(INTERNAL_TOKEN.to_owned()),
        ..CollectorConfig::default()
    };
    app_with_transport(CollectorService::new(config, Arc::new(DummyGenerator)))
}

async fn send(
    router: &Router,
    method: Method,
    path: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = auth {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1_000_000).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

#[tokio::test]
async fn rejects_missing_or_wrong_admin_token_and_disabled_modes() {
    let decision = FakeDecision::start().await;

    // Wrong or missing Bearer token -> 401 on every endpoint.
    let router = collector_app(Some(ADMIN_TOKEN), Some(decision.url.clone()));
    for (method, path, body) in [
        (Method::GET, "/v1/admin/jev", None),
        (Method::PUT, "/v1/admin/jev", Some(json!({}))),
        (Method::DELETE, "/v1/admin/jev", None),
        (Method::POST, "/v1/admin/jev/test", Some(json!({}))),
    ] {
        let (status, json) = send(&router, method.clone(), path, None, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "no auth {method} {path}");
        assert_eq!(json["error"], "admin_token_invalid");

        let (status, json) = send(&router, method.clone(), path, Some("wrong-token"), body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "bad auth {method} {path}");
        assert_eq!(json["error"], "admin_token_invalid");
    }
    assert!(decision.captured().is_empty());

    // Admin API disabled (admin_token = None) -> 404 admin_api_disabled.
    let no_admin = collector_app(None, Some(decision.url.clone()));
    let (status, json) = send(
        &no_admin,
        Method::GET,
        "/v1/admin/jev",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(json["error"], "admin_api_disabled");

    // Jev admin disabled (decision_url = None) -> 404 jev_admin_disabled.
    let no_decision = collector_app(Some(ADMIN_TOKEN), None);
    for (method, path, body) in [
        (Method::GET, "/v1/admin/jev", None),
        (Method::PUT, "/v1/admin/jev", Some(json!({}))),
        (Method::DELETE, "/v1/admin/jev", None),
        (Method::POST, "/v1/admin/jev/test", Some(json!({}))),
    ] {
        let (status, json) =
            send(&no_decision, method.clone(), path, Some(ADMIN_TOKEN), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "disabled {method} {path}");
        assert_eq!(json["error"], "jev_admin_disabled");
    }
}

#[tokio::test]
async fn forwards_all_jev_admin_endpoints_with_internal_token() {
    let decision = FakeDecision::start().await;
    let router = collector_app(Some(ADMIN_TOKEN), Some(decision.url.clone()));

    // GET
    let (status, body) = send(
        &router,
        Method::GET,
        "/v1/admin/jev",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["mode"], "typesafe");

    // PUT (valid)
    let (status, body) = send(
        &router,
        Method::PUT,
        "/v1/admin/jev",
        Some(ADMIN_TOKEN),
        Some(json!({
            "url": "http://127.0.0.1:18080",
            "model": "jev-custom"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["mode"], "custom");
    assert_eq!(body["url"], "http://127.0.0.1:18080");

    // PUT (Decision returns 400 -> Collector forwards 400 + JSON body verbatim)
    let (status, body) = send(
        &router,
        Method::PUT,
        "/v1/admin/jev",
        Some(ADMIN_TOKEN),
        Some(json!({ "url": "http://10.0.0.5:8080" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "insecure_jev_url");

    // POST /test
    let (status, body) = send(
        &router,
        Method::POST,
        "/v1/admin/jev/test",
        Some(ADMIN_TOKEN),
        Some(json!({ "url": "http://127.0.0.1:18080" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    // DELETE
    let (status, body) = send(
        &router,
        Method::DELETE,
        "/v1/admin/jev",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["source"], "env");

    // Every forwarded call carried x-withhuman-internal.
    let captured = decision.captured();
    assert_eq!(captured.len(), 5);
    assert_eq!(captured[0].method, "GET");
    assert_eq!(captured[0].path, "/v1/internal/jev");
    assert!(captured[0].body.is_none());
    assert_eq!(captured[1].method, "PUT");
    assert_eq!(captured[1].path, "/v1/internal/jev");
    assert_eq!(
        captured[1].body.as_ref().unwrap()["url"],
        "http://127.0.0.1:18080"
    );
    assert_eq!(captured[1].body.as_ref().unwrap()["model"], "jev-custom");
    assert_eq!(captured[2].method, "PUT");
    assert_eq!(captured[3].method, "POST");
    assert_eq!(captured[3].path, "/v1/internal/jev/test");
    assert_eq!(
        captured[3].body.as_ref().unwrap()["url"],
        "http://127.0.0.1:18080"
    );
    assert_eq!(captured[4].method, "DELETE");
    assert_eq!(captured[4].path, "/v1/internal/jev");
    for req in &captured {
        assert_eq!(req.internal_header.as_deref(), Some(INTERNAL_TOKEN));
    }
}

#[tokio::test]
async fn returns_502_when_decision_is_unreachable_and_exposes_openapi_paths() {
    // Bind and drop a listener to get an unused loopback port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused_addr = listener.local_addr().unwrap();
    drop(listener);

    let router = collector_app(Some(ADMIN_TOKEN), Some(format!("http://{unused_addr}")));
    let (status, body) = send(
        &router,
        Method::GET,
        "/v1/admin/jev",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["error"], "decision_unavailable");

    let (status, doc) = send(&router, Method::GET, "/api-docs/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(doc["paths"]["/v1/admin/jev"]["get"].is_object());
    assert!(doc["paths"]["/v1/admin/jev"]["put"].is_object());
    assert!(doc["paths"]["/v1/admin/jev"]["delete"].is_object());
    assert!(doc["paths"]["/v1/admin/jev/test"]["post"].is_object());
    assert!(doc["components"]["schemas"]["JevConfigView"].is_object());
    assert!(doc["components"]["schemas"]["UpdateJevRequest"].is_object());
    assert!(doc["components"]["schemas"]["TestJevRequest"].is_object());
    assert!(doc["components"]["schemas"]["TestJevResponse"].is_object());
}
