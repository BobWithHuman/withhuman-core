//! A Call the engine could not judge gets the failure policy, a deny by default, only in
//! `enforce`: `shadow` stops nothing, on the personal engine as on the enterprise one, since it is
//! how a person sees where `enforce` would stop a Call. Every Hook answer names the mode.

use std::sync::Arc;

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use withhuman_collector::{
    CollectorConfig, CollectorService, GeneratorError, GeneratorTransport, MODE_HEADER,
    NormalizedEvent, app_with_transport,
};
use withhuman_common::profile::Profile;
use withhuman_contracts::events::{EnforcementMode, EventResponse};

struct FailedGenerator;

#[async_trait]
impl GeneratorTransport for FailedGenerator {
    async fn send(&self, _: NormalizedEvent) -> Result<EventResponse, GeneratorError> {
        Err(GeneratorError::Unavailable("test outage".to_owned()))
    }
}

async fn pre_tool_use(config: CollectorConfig) -> Value {
    pre_tool_use_with_mode(config).await.0
}

async fn pre_tool_use_with_mode(config: CollectorConfig) -> (Value, Option<String>) {
    let router = app_with_transport(CollectorService::new(config, Arc::new(FailedGenerator)));
    let body = json!({"session_id": "s", "tool_name": "Bash",
                      "tool_input": {"command": "ls"}, "tool_use_id": "t1"});
    let response = router
        .oneshot(
            Request::post("/v1/hooks/PreToolUse")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let mode = response
        .headers()
        .get(MODE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (serde_json::from_slice(&bytes).unwrap_or(Value::Null), mode)
}

#[tokio::test]
async fn shadow_lets_a_call_the_engine_could_not_judge_run_on_the_personal_engine_too() {
    let personal = CollectorConfig {
        profile: Profile::Personal,
        enforcement_mode: EnforcementMode::Shadow,
        intent_capture: false,
        ..CollectorConfig::default()
    };
    let (answer, mode) = pre_tool_use_with_mode(personal).await;
    assert_eq!(answer, Value::Null);
    assert_eq!(mode.as_deref(), Some("shadow"));

    // The personal engine set to enforce denies at the hook, as it has no gateway.
    let personal_enforce = CollectorConfig {
        profile: Profile::Personal,
        enforcement_mode: EnforcementMode::Enforce,
        intent_capture: false,
        ..CollectorConfig::default()
    };
    let (denied, mode) = pre_tool_use_with_mode(personal_enforce).await;
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(mode.as_deref(), Some("enforce"));

    // Enterprise shadow observes as before.
    let shadow = CollectorConfig {
        enforcement_mode: EnforcementMode::Shadow,
        intent_capture: false,
        ..CollectorConfig::default()
    };
    assert_eq!(pre_tool_use(shadow).await, Value::Null);

    let enterprise = CollectorConfig {
        intent_capture: false,
        ..CollectorConfig::default()
    };
    let denied = pre_tool_use(enterprise).await;
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[tokio::test]
async fn an_event_too_large_to_take_is_told_apart_from_invalid_json() {
    let router = app_with_transport(CollectorService::new(
        CollectorConfig {
            profile: Profile::Personal,
            enforcement_mode: EnforcementMode::Shadow,
            intent_capture: false,
            ..CollectorConfig::default()
        },
        Arc::new(FailedGenerator),
    ));
    let image = format!("data:image/png;base64,{}", "A".repeat(3 * 1024 * 1024));
    let body = json!({"session_id": "s", "turn_id": "t", "cwd": "/w", "model": "m",
                      "hook_event_name": "PostToolUse", "tool_name": "image_gen",
                      "tool_input": {}, "tool_response": [{"type": "input_image",
                                                           "image_url": image}],
                      "tool_use_id": "t1"});
    let response = router
        .oneshot(
            Request::post("/v1/hooks/codex/PostToolUse")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        response
            .headers()
            .get(MODE_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some("shadow")
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let answer: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(answer["error"], "payload_too_large");
}
