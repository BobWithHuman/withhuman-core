//! `/v1/me/...`: a user reads their own records with their WithHuman key.
//!
//! The key is the only thing that says whose records these are. A request is taken as the key's
//! user and nothing the caller sends (`user=` in the query, `x-withhuman-user`) changes that:
//! the Generator's records API is asked with a query built here, of the key's owner and the
//! caller's `since` alone. A key is needed whether or not `WITHHUMAN_REQUIRE_KEY` is on, as
//! there is nobody to read as without one.

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    http::{CollectorService, StrictJson, now},
    inventory::{error, passed},
    keys::KeyCheck,
};

/// The Generator's records API, below which every call here goes.
const RECORDS: &str = "/v1/records";

pub(crate) fn routes() -> Router<CollectorService> {
    Router::new()
        .route("/v1/me", get(me))
        .route("/v1/me/sessions", get(sessions))
        .route("/v1/me/call-facts", get(call_facts))
        .route("/v1/me/sessions/{session_id}/graph", get(graph))
        .route("/v1/me/sessions/{session_id}/nodes/{seq}", get(node))
        .route("/v1/me/calls", post(calls))
}

#[derive(Deserialize)]
struct CallsRequest {
    sessions: Vec<String>,
}

/// A refusal: its status and error name.
type Refusal = (StatusCode, &'static str);

fn refuse((status, name): Refusal) -> Response {
    error(status, name)
}

/// The owner of the key in `headers`, or the refusal to give.
async fn owner(service: &CollectorService, headers: &HeaderMap) -> Result<String, Refusal> {
    match service.keys.check(headers, now()).await {
        KeyCheck::Active { user, .. } => Ok(user),
        KeyCheck::Revoked { .. } => Err((StatusCode::FORBIDDEN, "key_revoked")),
        KeyCheck::Nothing => Err((StatusCode::UNAUTHORIZED, "key_required")),
        KeyCheck::Invalid => Err((StatusCode::UNAUTHORIZED, "key_invalid")),
        KeyCheck::Unchecked => Err((StatusCode::SERVICE_UNAVAILABLE, "key_unchecked")),
    }
}

/// A request target below the records API: `segments` percent-encoded, then `user`, then
/// `since` when there is one.
fn target(segments: &[&str], user: &str, since: Option<i64>) -> String {
    let mut url = reqwest::Url::parse("http://records.invalid").expect("a fixed URL parses");
    if let Ok(mut path) = url.path_segments_mut() {
        path.extend(RECORDS.trim_matches('/').split('/'));
        path.extend(segments);
    }
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("user", user);
        if let Some(since) = since {
            query.append_pair("since", &since.to_string());
        }
    }
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

/// The caller's `since`, the only thing taken from their query.
fn since(query: &HashMap<String, String>) -> Result<Option<i64>, Refusal> {
    query
        .get("since")
        .map(|value| {
            value
                .parse::<i64>()
                .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_since"))
        })
        .transpose()
}

async fn read(service: &CollectorService, target: String) -> Response {
    send(service, reqwest::Method::GET, target, None).await
}

async fn send(
    service: &CollectorService,
    method: reqwest::Method,
    target: String,
    body: Option<Value>,
) -> Response {
    match service.generator.records(method, &target, body).await {
        Ok((status, body)) => passed(status, body),
        Err(_) => error(StatusCode::BAD_GATEWAY, "generator_unavailable"),
    }
}

async fn me(State(service): State<CollectorService>, headers: HeaderMap) -> Response {
    let user = match owner(&service, &headers).await {
        Ok(user) => user,
        Err(refusal) => return refuse(refusal),
    };
    match service
        .generator
        .records(reqwest::Method::GET, &target(&["scope"], &user, None), None)
        .await
    {
        Ok((200, scope)) => Json(json!({
            "user": user,
            "clients": scope.get("clients").cloned().unwrap_or_else(|| json!([])),
        }))
        .into_response(),
        Ok((status, body)) => passed(status, body),
        Err(_) => error(StatusCode::BAD_GATEWAY, "generator_unavailable"),
    }
}

async fn sessions(
    State(service): State<CollectorService>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let user = match owner(&service, &headers).await {
        Ok(user) => user,
        Err(refusal) => return refuse(refusal),
    };
    match since(&query) {
        Ok(since) => read(&service, target(&["sessions"], &user, since)).await,
        Err(refusal) => refuse(refusal),
    }
}

async fn call_facts(
    State(service): State<CollectorService>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let user = match owner(&service, &headers).await {
        Ok(user) => user,
        Err(refusal) => return refuse(refusal),
    };
    match since(&query) {
        Ok(since) => read(&service, target(&["call-facts"], &user, since)).await,
        Err(refusal) => refuse(refusal),
    }
}

async fn graph(
    State(service): State<CollectorService>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Response {
    let user = match owner(&service, &headers).await {
        Ok(user) => user,
        Err(refusal) => return refuse(refusal),
    };
    read(
        &service,
        target(&["sessions", &session_id, "graph"], &user, None),
    )
    .await
}

async fn node(
    State(service): State<CollectorService>,
    headers: HeaderMap,
    Path((session_id, seq)): Path<(String, String)>,
) -> Response {
    let user = match owner(&service, &headers).await {
        Ok(user) => user,
        Err(refusal) => return refuse(refusal),
    };
    read(
        &service,
        target(&["sessions", &session_id, "nodes", &seq], &user, None),
    )
    .await
}

async fn calls(
    State(service): State<CollectorService>,
    headers: HeaderMap,
    StrictJson(request): StrictJson<CallsRequest>,
) -> Response {
    let user = match owner(&service, &headers).await {
        Ok(user) => user,
        Err(refusal) => return refuse(refusal),
    };
    send(
        &service,
        reqwest::Method::POST,
        format!("{RECORDS}/calls"),
        Some(json!({ "user": user, "sessions": request.sessions })),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, Response, StatusCode},
    };
    use tower::ServiceExt as _;
    use withhuman_common::{chunking::sha256, profile::Profile};
    use withhuman_contracts::{
        events::EventResponse,
        inventory::{KeyStatus, VerifyKeyRequest, VerifyKeyResponse},
    };

    use crate::{
        CollectorConfig, CollectorService, GeneratorError, GeneratorTransport, NormalizedEvent,
        app_with_transport,
    };

    const ALICE: &str =
        "whk_00000000000000aa_1111111111111111111111111111111111111111111111111111111111111111";
    const REVOKED: &str =
        "whk_00000000000000bb_2222222222222222222222222222222222222222222222222222222222222222";

    /// A Generator that knows two keys and records every records call it gets.
    #[derive(Default)]
    struct Fake {
        seen: Mutex<Vec<(String, String, Option<serde_json::Value>)>>,
        /// What the records API answers.
        answer: Mutex<Option<(u16, serde_json::Value)>>,
        down: bool,
    }

    #[async_trait]
    impl GeneratorTransport for Fake {
        async fn send(&self, _: NormalizedEvent) -> Result<EventResponse, GeneratorError> {
            Err(GeneratorError::Timeout)
        }

        async fn verify_key(
            &self,
            request: VerifyKeyRequest,
        ) -> Result<VerifyKeyResponse, GeneratorError> {
            if request.hash == sha256(ALICE) {
                Ok(VerifyKeyResponse {
                    status: KeyStatus::Active,
                    user: Some("alice".into()),
                })
            } else if request.hash == sha256(REVOKED) {
                Ok(VerifyKeyResponse {
                    status: KeyStatus::Revoked,
                    user: Some("bob".into()),
                })
            } else {
                Ok(VerifyKeyResponse {
                    status: KeyStatus::Unknown,
                    user: None,
                })
            }
        }

        async fn records(
            &self,
            method: reqwest::Method,
            path_and_query: &str,
            body: Option<serde_json::Value>,
        ) -> Result<(u16, serde_json::Value), GeneratorError> {
            if self.down {
                return Err(GeneratorError::Unavailable("down".into()));
            }
            self.seen
                .lock()
                .unwrap()
                .push((method.to_string(), path_and_query.to_owned(), body));
            Ok(self
                .answer
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| (200, serde_json::json!({"clients": ["c1"]}))))
        }
    }

    fn app(fake: &Arc<Fake>, profile: Profile) -> Router {
        let config = CollectorConfig {
            profile,
            require_key: false,
            ..CollectorConfig::default()
        };
        app_with_transport(CollectorService::new(config, fake.clone()))
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        key: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<&str>,
    ) -> Response<Body> {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(key) = key {
            request = request.header("authorization", format!("Bearer {key}"));
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        let request = match body {
            Some(body) => request
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned())),
            None => request.body(Body::empty()),
        };
        app.clone().oneshot(request.unwrap()).await.unwrap()
    }

    async fn get(app: &Router, uri: &str, key: Option<&str>) -> Response<Body> {
        call(app, "GET", uri, key, &[], None).await
    }

    async fn json(response: Response<Body>) -> serde_json::Value {
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn me_needs_a_key_even_when_keys_are_not_required() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Enterprise);
        assert_eq!(get(&app, "/v1/me/sessions", None).await.status(), 401);
        assert_eq!(get(&app, "/v1/me", None).await.status(), 401);
        let bad = format!("whk_{}_{}", "0".repeat(16), "9".repeat(64));
        assert_eq!(get(&app, "/v1/me", Some(&bad)).await.status(), 401);
        assert!(fake.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_revoked_key_reads_nothing() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Enterprise);
        let response = get(&app, "/v1/me/sessions", Some(REVOKED)).await;
        assert_eq!(response.status(), 403);
        assert_eq!(json(response).await["error"], "key_revoked");
        assert!(fake.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn me_ignores_a_user_the_caller_names() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Enterprise);
        let response = call(
            &app,
            "GET",
            "/v1/me/sessions?user=bob&since=5&extra=1",
            Some(ALICE),
            &[("x-withhuman-user", "bob")],
            None,
        )
        .await;
        assert_eq!(response.status(), 200);
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen[0].1, "/v1/records/sessions?user=alice&since=5");
    }

    #[tokio::test]
    async fn since_must_be_a_number() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Enterprise);
        let response = get(&app, "/v1/me/call-facts?since=soon", Some(ALICE)).await;
        assert_eq!(response.status(), 400);
        assert!(fake.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_session_out_of_reach_is_404() {
        let fake = Arc::new(Fake::default());
        *fake.answer.lock().unwrap() = Some((404, serde_json::json!({"error": "not_found"})));
        let app = app(&fake, Profile::Enterprise);
        let response = get(&app, "/v1/me/sessions/sb/graph", Some(ALICE)).await;
        assert_eq!(response.status(), 404);
        assert_eq!(json(response).await["error"], "not_found");
    }

    #[tokio::test]
    async fn the_user_and_session_are_encoded_into_the_generator_query() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Enterprise);
        get(&app, "/v1/me/sessions/a%2Fb%26c/nodes/3", Some(ALICE)).await;
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen[0].1, "/v1/records/sessions/a%2Fb&c/nodes/3?user=alice");
    }

    #[tokio::test]
    async fn me_names_the_user_and_their_clients() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Enterprise);
        let response = get(&app, "/v1/me", Some(ALICE)).await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            json(response).await,
            serde_json::json!({"user": "alice", "clients": ["c1"]})
        );
        assert_eq!(
            fake.seen.lock().unwrap()[0].1,
            "/v1/records/scope?user=alice"
        );
    }

    #[tokio::test]
    async fn calls_carry_the_keys_user_not_the_callers() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Enterprise);
        let response = call(
            &app,
            "POST",
            "/v1/me/calls",
            Some(ALICE),
            &[],
            Some(r#"{"sessions":["s1"]}"#),
        )
        .await;
        assert_eq!(response.status(), 200);
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen[0].0, "POST");
        assert_eq!(seen[0].1, "/v1/records/calls");
        assert_eq!(
            seen[0].2,
            Some(serde_json::json!({"user": "alice", "sessions": ["s1"]}))
        );
    }

    #[tokio::test]
    async fn an_unreachable_generator_is_a_502() {
        let fake = Arc::new(Fake {
            down: true,
            ..Fake::default()
        });
        let app = app(&fake, Profile::Enterprise);
        let response = get(&app, "/v1/me/sessions", Some(ALICE)).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(json(response).await["error"], "generator_unavailable");
    }

    #[tokio::test]
    async fn the_personal_engine_has_no_me_routes() {
        let fake = Arc::new(Fake::default());
        let app = app(&fake, Profile::Personal);
        assert_eq!(get(&app, "/v1/me", Some(ALICE)).await.status(), 404);
    }
}
