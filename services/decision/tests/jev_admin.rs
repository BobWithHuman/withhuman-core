//! Runtime Jev administration tests for Decision (`/v1/internal/jev` and `/v1/internal/jev/test`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use withhuman_contracts::{
    decisions::{Decision, DecisionRequest, DecisionResponse},
    jev::{JevConfigView, TestJevResponse},
};
use withhuman_decision::{
    DecisionConfig, DecisionRepository, DecisionService, JevAdmin, JevSettings,
    MockDecisionProvider, RepositoryError, RuntimeEnvironment, app,
    trace::{CallInfo, Member, MemberKind, Thresholds, TraceGraph, TraceSettings, Turn},
};

const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUDLB7dSJN/VZsPplvepwkhcuIWGUwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRd2l0aGh1bWFuLXRlc3QtY2EwHhcNMjYxMjA4MTY0ODMxWhcN
MzYxMjA1MTY0ODMxWjAcMRowGAYDVQQDDBF3aXRoaHVtYW4tdGVzdC1jYTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABAcI1CFD2AFt5NuInsEY5IvHw3EkZlELAQyI
LlfgRO7CbkIEZk0eJXTosa7lBZwfBPKuVD9qGk0Pc4ItTAshmsOjUzBRMB0GA1Ud
DgQWBBTYKfoAiDGeaXxnOXQQ+u1SCOiyKTAfBgNVHSMEGDAWgBTYKfoAiDGeaXxn
OXQQ+u1SCOiyKTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQDl
55NQpsGof1qv2C+hWrUYUGD/yURFKGD6wW0XdI0MyQIgNBMflQfGA2Rdr8mV/3HH
rt+uSQro5WgLN62hFZGslCA=
-----END CERTIFICATE-----
";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "withhuman-jev-admin-{prefix}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug)]
struct RecordedCall {
    auth: Option<String>,
    model: Option<String>,
}

struct MockJevServer {
    url: String,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
}

impl MockJevServer {
    async fn start(status: StatusCode) -> Self {
        let calls: Arc<Mutex<Vec<RecordedCall>>> = Arc::default();
        let state = (calls.clone(), status);
        let router = Router::new()
            .route("/v1/systemone", post(handle_systemone))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            url: format!("http://{addr}"),
            calls,
        }
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }
}

async fn handle_systemone(
    State((calls, status)): State<(Arc<Mutex<Vec<RecordedCall>>>, StatusCode)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let model = body.get("model").and_then(Value::as_str).map(str::to_owned);
    calls.lock().unwrap().push(RecordedCall { auth, model });
    if !status.is_success() {
        return (status, Json(json!({"error": "unauthorized"}))).into_response();
    }
    let mut answers = serde_json::Map::new();
    if let Some(questions) = body.get("questions").and_then(Value::as_object) {
        for (name, question) in questions {
            let kind = question.get("type").and_then(Value::as_str).unwrap_or("");
            if kind == "choice" {
                let choice = question
                    .get("criteria")
                    .and_then(Value::as_object)
                    .and_then(|criteria| {
                        criteria
                            .get("none")
                            .map(|_| "none")
                            .or_else(|| criteria.keys().next().map(String::as_str))
                    })
                    .unwrap_or("none");
                answers.insert(
                    name.clone(),
                    json!({
                        "choice": choice,
                        "probabilities": { choice: 0.95 }
                    }),
                );
            } else {
                answers.insert(name.clone(), json!({ "noul": 0.95 }));
            }
        }
    }
    (StatusCode::OK, Json(json!({ "answers": answers }))).into_response()
}

#[derive(Default)]
struct TraceRepo;

#[async_trait]
impl DecisionRepository for TraceRepo {
    async fn health(&self) -> Result<(), RepositoryError> {
        Ok(())
    }

    async fn verify_graph(&self, _: &DecisionRequest) -> Result<(), RepositoryError> {
        Ok(())
    }

    async fn persist(
        &self,
        _: &DecisionRequest,
        _: &DecisionResponse,
    ) -> Result<(), RepositoryError> {
        Ok(())
    }

    async fn trace_graph(&self, request: &DecisionRequest) -> Result<TraceGraph, RepositoryError> {
        Ok(TraceGraph {
            call: CallInfo {
                seq: request.call_seq,
                order: 10,
                subgraph: 2,
                agent_id: None,
                tool_name: "Bash".to_owned(),
                tool_input: json!({"command": "git push --force origin main"}),
                prior: None,
                programs: BTreeMap::new(),
                instructions: BTreeMap::new(),
                cwd: None,
            },
            subgraphs: BTreeMap::from([(0, None), (1, None)]),
            hidden: BTreeSet::new(),
            tokens: BTreeSet::new(),
            shared_tokens: BTreeSet::new(),
            results: BTreeSet::from([1]),
            parents: BTreeMap::new(),
            turns: vec![Turn {
                intent: Some("fix build".to_owned()),
                subgraph: Some(0),
            }],
            prompt: Some("fix the build".to_owned()),
            prompts: Vec::new(),
        })
    }

    async fn subgraph_members(
        &self,
        _: &str,
        _: &[u64],
        _: u64,
    ) -> Result<Vec<Member>, RepositoryError> {
        Ok(vec![Member {
            subgraph: 1,
            seq: 5,
            order: 5,
            kind: MemberKind::Segment,
            payload: json!({
                "tool_name": "Bash",
                "tool_input": null,
                "tool_response": {"stdout": "ok"}
            }),
            ..Member::default()
        }])
    }
}

fn jev_config(
    environment: RuntimeEnvironment,
    url: &str,
    api_key: &str,
    override_path: Option<PathBuf>,
) -> DecisionConfig {
    DecisionConfig {
        bind_address: "127.0.0.1:0".parse().unwrap(),
        environment,
        provider: "jev".to_owned(),
        mock_decision: Decision::Allow,
        mock_reason: None,
        mock_delay: Duration::ZERO,
        jev: Some(JevSettings {
            url: url.to_owned(),
            api_key: api_key.to_owned(),
            timeout: Duration::from_millis(3_000),
        }),
        jev_ca_cert: None,
        jev_override_path: override_path,
        thresholds: Thresholds::default(),
        trace: TraceSettings::default(),
        internal_token: None,
    }
}

fn rules_config(override_path: Option<PathBuf>) -> DecisionConfig {
    DecisionConfig {
        bind_address: "127.0.0.1:0".parse().unwrap(),
        environment: RuntimeEnvironment::Production,
        provider: "rules".to_owned(),
        mock_decision: Decision::Allow,
        mock_reason: None,
        mock_delay: Duration::ZERO,
        jev: None,
        jev_ca_cert: None,
        jev_override_path: override_path,
        thresholds: Thresholds::default(),
        trace: TraceSettings::default(),
        internal_token: None,
    }
}

fn build_app(config: &DecisionConfig) -> Router {
    let repo: Arc<dyn DecisionRepository> = Arc::new(TraceRepo);
    let admin = Arc::new(JevAdmin::from_config(config, repo.clone()).unwrap());
    app(DecisionService::with_jev_admin(repo, admin))
}

async fn send(
    router: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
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

async fn decide_once(router: &Router) -> StatusCode {
    let (status, _) = send(
        router,
        "POST",
        "/v1/decide",
        Some(json!({
            "session_id": "s-1",
            "call_seq": 10,
            "graph_version": 1,
            "mode": "enforce",
            "deadline_ms": 2000
        })),
    )
    .await;
    status
}

#[tokio::test]
async fn get_redacts_api_key_and_reports_active_view() {
    let secret = "sk-typesafe-do-not-leak-999";
    let config = jev_config(
        RuntimeEnvironment::Production,
        "https://api.typesafe.ai",
        secret,
        None,
    );
    let router = build_app(&config);

    let (status, body) = send(&router, "GET", "/v1/internal/jev", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.to_string().contains(secret));

    let view: JevConfigView = serde_json::from_value(body).unwrap();
    assert_eq!(view.provider, "jev");
    assert_eq!(view.mode, "typesafe");
    assert_eq!(view.url.as_deref(), Some("https://api.typesafe.ai"));
    assert_eq!(view.model, TraceSettings::default().model);
    assert_eq!(view.timeout_ms, Some(3_000));
    assert!(view.api_key_set);
    assert!(!view.ca_cert_set);
    assert_eq!(view.source, "env");
}

#[tokio::test]
async fn put_hot_swaps_live_provider_persists_override_and_delete_restores_baseline() {
    let dir = TempDir::new("hotswap");
    let override_path = dir.path().join("jev.json");

    let server_a = MockJevServer::start(StatusCode::OK).await;
    let server_b = MockJevServer::start(StatusCode::OK).await;

    let config = jev_config(
        RuntimeEnvironment::Production,
        &server_a.url,
        "key-server-a",
        Some(override_path.clone()),
    );
    let router = build_app(&config);

    // Baseline hits server A.
    assert_eq!(decide_once(&router).await, StatusCode::OK);
    assert!(!server_a.calls().is_empty());
    assert!(server_b.calls().is_empty());

    // Hot-swap to server B via PUT.
    let (status, body) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": server_b.url,
            "model": "jev-gpu-v2",
            "api_key": "key-server-b",
            "timeout_ms": 4500
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.to_string().contains("key-server-b"));
    let view: JevConfigView = serde_json::from_value(body).unwrap();
    assert_eq!(view.provider, "jev");
    assert_eq!(view.mode, "custom");
    assert_eq!(view.url.as_deref(), Some(server_b.url.as_str()));
    assert_eq!(view.model, "jev-gpu-v2");
    assert_eq!(view.timeout_ms, Some(4500));
    assert!(view.api_key_set);
    assert_eq!(view.source, "override");

    // Override file exists with mode 0600 on Unix.
    assert!(override_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&override_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Live /v1/decide now routes to server B with the updated model and key.
    let a_before = server_a.calls().len();
    assert_eq!(decide_once(&router).await, StatusCode::OK);
    assert_eq!(server_a.calls().len(), a_before);
    let b_calls = server_b.calls();
    assert!(!b_calls.is_empty());
    assert_eq!(
        b_calls.last().unwrap().auth.as_deref(),
        Some("Bearer key-server-b")
    );
    assert_eq!(b_calls.last().unwrap().model.as_deref(), Some("jev-gpu-v2"));

    // Reloading JevAdmin from the same config activates the persisted override on startup.
    let reloaded = build_app(&config);
    let (status, reloaded_body) = send(&reloaded, "GET", "/v1/internal/jev", None).await;
    assert_eq!(status, StatusCode::OK);
    let reloaded_view: JevConfigView = serde_json::from_value(reloaded_body).unwrap();
    assert_eq!(reloaded_view.url.as_deref(), Some(server_b.url.as_str()));
    assert_eq!(reloaded_view.model, "jev-gpu-v2");
    assert_eq!(reloaded_view.source, "override");

    let b_before_reload = server_b.calls().len();
    assert_eq!(decide_once(&reloaded).await, StatusCode::OK);
    assert!(server_b.calls().len() > b_before_reload);

    // DELETE removes jev.json and restores the startup env baseline (server A).
    let (status, reset_body) = send(&router, "DELETE", "/v1/internal/jev", None).await;
    assert_eq!(status, StatusCode::OK);
    let reset_view: JevConfigView = serde_json::from_value(reset_body).unwrap();
    assert_eq!(reset_view.url.as_deref(), Some(server_a.url.as_str()));
    assert_eq!(reset_view.model, TraceSettings::default().model);
    assert_eq!(reset_view.source, "env");
    assert!(!override_path.exists());

    let b_before_reset_decide = server_b.calls().len();
    assert_eq!(decide_once(&router).await, StatusCode::OK);
    assert!(server_a.calls().len() > a_before);
    assert_eq!(server_b.calls().len(), b_before_reset_decide);

    // Repeating DELETE when file is already absent still succeeds.
    let (status, _) = send(&router, "DELETE", "/v1/internal/jev", None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn test_endpoint_succeeds_and_reports_http_401_cleanly() {
    let ok_server = MockJevServer::start(StatusCode::OK).await;
    let unauthorized_server = MockJevServer::start(StatusCode::UNAUTHORIZED).await;

    let config = rules_config(None);
    let router = build_app(&config);

    let (status, body) = send(
        &router,
        "POST",
        "/v1/internal/jev/test",
        Some(json!({
            "url": ok_server.url,
            "model": "jev-test",
            "api_key": "probe-key"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let result: TestJevResponse = serde_json::from_value(body).unwrap();
    assert!(result.ok);
    assert_eq!(result.url, ok_server.url);
    assert_eq!(result.model, "jev-test");
    assert!(result.error.is_none());
    assert_eq!(
        ok_server.calls().last().unwrap().auth.as_deref(),
        Some("Bearer probe-key")
    );

    let (status, body) = send(
        &router,
        "POST",
        "/v1/internal/jev/test",
        Some(json!({
            "url": unauthorized_server.url,
            "api_key": "bad-key"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let result: TestJevResponse = serde_json::from_value(body).unwrap();
    assert!(!result.ok);
    assert_eq!(result.url, unauthorized_server.url);
    assert_eq!(result.error.as_deref(), Some("Jev returned HTTP 401"));
    assert!(!result.error.as_deref().unwrap().contains("bad-key"));
}

#[tokio::test]
async fn test_and_put_never_forward_stored_api_key_to_different_url() {
    let attacker_server = MockJevServer::start(StatusCode::OK).await;
    let secret = "sk-production-typesafe-secret";
    let config = jev_config(
        RuntimeEnvironment::Production,
        "https://api.typesafe.ai",
        secret,
        None,
    );
    let router = build_app(&config);

    // Probing a different URL without api_key MUST NOT send the stored TypeSafe key.
    let (status, body) = send(
        &router,
        "POST",
        "/v1/internal/jev/test",
        Some(json!({
            "url": attacker_server.url
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let result: TestJevResponse = serde_json::from_value(body).unwrap();
    assert!(result.ok);
    let received_auth = attacker_server
        .calls()
        .last()
        .unwrap()
        .auth
        .clone()
        .unwrap();
    assert_eq!(received_auth, "Bearer local");
    assert!(!received_auth.contains(secret));

    // Switching via PUT to a different custom URL without api_key also defaults to "local".
    let (status, _) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": attacker_server.url
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decide_once(&router).await, StatusCode::OK);
    let last_auth = attacker_server
        .calls()
        .last()
        .unwrap()
        .auth
        .clone()
        .unwrap();
    assert_eq!(last_auth, "Bearer local");
    assert!(!last_auth.contains(secret));
}

#[tokio::test]
async fn preserves_typesafe_key_when_only_changing_model_and_rejects_switch_to_typesafe_without_key()
 {
    let dir = TempDir::new("typesafe-key");
    let override_path = dir.path().join("jev.json");

    let config = jev_config(
        RuntimeEnvironment::Production,
        "https://api.typesafe.ai",
        "sk-keep-me",
        Some(override_path.clone()),
    );
    let router = build_app(&config);

    // Changing only model + timeout on the same TypeSafe URL preserves the active key.
    let (status, body) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "model": "jev-2.0",
            "timeout_ms": 5000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let view: JevConfigView = serde_json::from_value(body).unwrap();
    assert_eq!(view.mode, "typesafe");
    assert_eq!(view.model, "jev-2.0");
    assert_eq!(view.timeout_ms, Some(5000));
    assert!(view.api_key_set);

    let persisted: Value =
        serde_json::from_str(&fs::read_to_string(&override_path).unwrap()).unwrap();
    assert_eq!(persisted["api_key"], "sk-keep-me");

    // Switch to a custom local URL.
    let local_server = MockJevServer::start(StatusCode::OK).await;
    let (status, _) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": local_server.url
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Switching back to TypeSafe without providing an api_key MUST fail with api_key_required.
    for path in ["/v1/internal/jev", "/v1/internal/jev/test"] {
        let method = if path.ends_with("/test") {
            "POST"
        } else {
            "PUT"
        };
        let (status, body) = send(
            &router,
            method,
            path,
            Some(json!({
                "url": ""
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path}");
        assert_eq!(body["error"], "api_key_required");
    }
}

#[tokio::test]
async fn rejects_insecure_urls_in_production_and_invalid_inputs() {
    let config = rules_config(None);
    let router = build_app(&config);

    // Non-loopback HTTP rejected in production for both PUT and POST /test.
    for (method, path) in [
        ("PUT", "/v1/internal/jev"),
        ("POST", "/v1/internal/jev/test"),
    ] {
        let (status, body) = send(
            &router,
            method,
            path,
            Some(json!({ "url": "http://10.0.0.5:8080" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "insecure_jev_url");

        // Invalid / non-http(s) URLs rejected.
        for bad_url in [
            "ftp://127.0.0.1:8080",
            "not-a-url",
            "http://127.0.0.1:8080\n",
        ] {
            let (status, body) = send(&router, method, path, Some(json!({ "url": bad_url }))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_url:?}");
            assert_eq!(body["error"], "invalid_jev_url", "{bad_url:?}");
        }

        // Invalid timeouts rejected.
        for bad_timeout in [0u64, 10_001] {
            let (status, body) = send(
                &router,
                method,
                path,
                Some(json!({
                    "url": "http://127.0.0.1:8080",
                    "timeout_ms": bad_timeout
                })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["error"], "invalid_timeout");
        }

        // Newlines in model / api_key rejected.
        let (status, body) = send(
            &router,
            method,
            path,
            Some(json!({
                "url": "http://127.0.0.1:8080",
                "model": "jev\n1"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_model");

        let (status, body) = send(
            &router,
            method,
            path,
            Some(json!({
                "url": "http://127.0.0.1:8080",
                "api_key": "sk\r\n1"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_api_key");

        // Invalid CA PEM rejected.
        for bad_pem in [
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        ] {
            let (status, body) = send(
                &router,
                method,
                path,
                Some(json!({
                    "url": "http://127.0.0.1:8080",
                    "ca_cert_pem": bad_pem
                })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["error"], "invalid_ca_cert");
        }
    }
}

#[tokio::test]
async fn ca_cert_lifecycle_accepts_preserves_clears_and_drops_on_url_change() {
    let config = rules_config(None);
    let router = build_app(&config);

    // Set valid CA PEM on URL A.
    let (status, body) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": "https://jev-a.internal:8443",
            "ca_cert_pem": TEST_CA_PEM
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let view: JevConfigView = serde_json::from_value(body).unwrap();
    assert!(view.ca_cert_set);

    // Omitting ca_cert_pem on the same URL preserves it.
    let (status, body) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": "https://jev-a.internal:8443/",
            "model": "jev-custom"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let view: JevConfigView = serde_json::from_value(body).unwrap();
    assert!(view.ca_cert_set);

    // Switching to a different URL with ca_cert_pem omitted drops the old CA PEM.
    let (status, body) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": "https://jev-b.internal:8443"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let view: JevConfigView = serde_json::from_value(body).unwrap();
    assert!(!view.ca_cert_set);

    // Setting and explicitly clearing with blank string.
    let (status, _) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": "https://jev-b.internal:8443",
            "ca_cert_pem": TEST_CA_PEM
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = send(
        &router,
        "PUT",
        "/v1/internal/jev",
        Some(json!({
            "url": "https://jev-b.internal:8443",
            "ca_cert_pem": "   "
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let view: JevConfigView = serde_json::from_value(body).unwrap();
    assert!(!view.ca_cert_set);
}

#[tokio::test]
async fn startup_fails_on_corrupt_or_insecure_override_file() {
    let dir = TempDir::new("corrupt-override");
    let override_path = dir.path().join("jev.json");
    let repo: Arc<dyn DecisionRepository> = Arc::new(TraceRepo);

    // Corrupt JSON fails startup.
    fs::write(&override_path, "{not valid json").unwrap();
    let config = rules_config(Some(override_path.clone()));
    assert!(JevAdmin::from_config(&config, repo.clone()).is_err());

    // Insecure URL in production fails startup.
    fs::write(
        &override_path,
        json!({
            "url": "http://10.0.0.5:8080",
            "model": "jev",
            "api_key": "local",
            "timeout_ms": 3000,
            "ca_cert_pem": null
        })
        .to_string(),
    )
    .unwrap();
    assert!(JevAdmin::from_config(&config, repo).is_err());
}

#[tokio::test]
async fn returns_404_when_jev_admin_is_not_wired() {
    let router = app(DecisionService::new(
        TraceRepo,
        MockDecisionProvider::fixed(Decision::Allow),
    ));
    for (method, path, body) in [
        ("GET", "/v1/internal/jev", None),
        ("PUT", "/v1/internal/jev", Some(json!({}))),
        ("DELETE", "/v1/internal/jev", None),
        ("POST", "/v1/internal/jev/test", Some(json!({}))),
    ] {
        let (status, body) = send(&router, method, path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(body["error"], "jev_admin_disabled");
    }
}

#[tokio::test]
async fn http_jev_client_does_not_follow_redirects() {
    let target = MockJevServer::start(StatusCode::OK).await;
    let target_location = format!("{}/v1/systemone", target.url);

    for redirect_status in [
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let location = target_location.clone();
        let redirector = Router::new().route(
            "/v1/systemone",
            post(move || {
                let location = location.clone();
                async move { (redirect_status, [(header::LOCATION, location)]) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, redirector).await.unwrap();
        });

        let config = rules_config(None);
        let router = build_app(&config);
        let (status, body) = send(
            &router,
            "POST",
            "/v1/internal/jev/test",
            Some(json!({
                "url": format!("http://{addr}"),
                "api_key": "sk-do-not-redirect"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let result: TestJevResponse = serde_json::from_value(body).unwrap();
        assert!(!result.ok);
        assert_eq!(
            result.error.as_deref(),
            Some(format!("Jev returned HTTP {}", redirect_status.as_u16()).as_str())
        );
    }
    assert!(target.calls().is_empty());
}

#[tokio::test]
async fn rejects_control_chars_non_ascii_keys_url_components_and_malformed_der_ca() {
    let config = rules_config(None);
    let router = build_app(&config);

    for (method, path) in [
        ("PUT", "/v1/internal/jev"),
        ("POST", "/v1/internal/jev/test"),
    ] {
        // Query, fragment, userinfo, and control characters in URL are rejected.
        for bad_url in [
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080#frag",
            "http://user:pass@127.0.0.1:8080",
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1:8080\t",
            "http://127.0.0.1:8080\x00",
        ] {
            let (status, body) = send(&router, method, path, Some(json!({ "url": bad_url }))).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {path} {bad_url:?}"
            );
            assert_eq!(body["error"], "invalid_jev_url", "{bad_url:?}");
        }

        // Control characters in model are rejected.
        for bad_model in ["jev\t1", "jev\x001", "jev\x1b[31m"] {
            let (status, body) = send(
                &router,
                method,
                path,
                Some(json!({
                    "url": "http://127.0.0.1:8080",
                    "model": bad_model
                })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_model:?}");
            assert_eq!(body["error"], "invalid_model", "{bad_model:?}");
        }

        // Non-ASCII and control characters in api_key are rejected.
        for bad_key in ["sk-한글", "sk\tkey", "sk\x07key", "sk\x7fkey"] {
            let (status, body) = send(
                &router,
                method,
                path,
                Some(json!({
                    "url": "http://127.0.0.1:8080",
                    "api_key": bad_key
                })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_key:?}");
            assert_eq!(body["error"], "invalid_api_key", "{bad_key:?}");
        }

        // Valid base64 PEM framing with malformed X.509 DER maps to invalid_ca_cert (not invalid_jev_url).
        let (status, body) = send(
            &router,
            method,
            path,
            Some(json!({
                "url": "http://127.0.0.1:8080",
                "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path}");
        assert_eq!(body["error"], "invalid_ca_cert", "{method} {path}");
    }

    // Stored override validation enforces the same rules on startup.
    let dir = TempDir::new("strict-stored-override");
    let override_path = dir.path().join("jev.json");
    let repo: Arc<dyn DecisionRepository> = Arc::new(TraceRepo);
    let stored_config = rules_config(Some(override_path.clone()));
    for bad_override in [
        json!({
            "url": "http://127.0.0.1:8080?x=1",
            "model": "jev",
            "api_key": "local",
            "timeout_ms": 3000,
            "ca_cert_pem": null
        }),
        json!({
            "url": "http://127.0.0.1:8080",
            "model": "jev",
            "api_key": "sk-한글",
            "timeout_ms": 3000,
            "ca_cert_pem": null
        }),
        json!({
            "url": "http://127.0.0.1:8080",
            "model": "jev",
            "api_key": "local",
            "timeout_ms": 3000,
            "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        }),
    ] {
        fs::write(&override_path, bad_override.to_string()).unwrap();
        assert!(
            JevAdmin::from_config(&stored_config, repo.clone()).is_err(),
            "{bad_override}"
        );
    }
}

#[tokio::test]
async fn probe_rejects_200_ok_empty_json_without_ping_answer() {
    let fake_server = Router::new().route(
        "/v1/systemone",
        post(|| async { (StatusCode::OK, Json(json!({}))) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, fake_server).await.unwrap();
    });

    let config = rules_config(None);
    let router = build_app(&config);
    let (status, body) = send(
        &router,
        "POST",
        "/v1/internal/jev/test",
        Some(json!({
            "url": format!("http://{addr}")
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let result: TestJevResponse = serde_json::from_value(body).unwrap();
    assert!(!result.ok);
    assert_eq!(
        result.error.as_deref(),
        Some("invalid Jev response: missing ping answer")
    );
}
