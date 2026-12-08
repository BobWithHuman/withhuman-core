use std::{sync::Arc, time::Instant};

use axum::{
    Json, Router,
    extract::{FromRequest, Path, Query, Request, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use utoipa::{OpenApi, ToSchema};
use withhuman_contracts::events::{
    ConfigChangeEventRequest, IntentEventRequest, MessageDisplayEventRequest,
    ParagraphClassificationRequest, PostToolBatchEventRequest, PostToolUseEventRequest,
    PostToolUseFailureEventRequest, PreToolUseEventRequest, RequestContinuationRequest,
    SessionEndEventRequest, SessionStartEventRequest, SubagentStartEventRequest,
    SubagentStopEventRequest, ToolDescriptionsEventRequest, UserPromptSubmitEventRequest,
};
use withhuman_contracts::{
    decisions::{DecisionRequest, EnforcementMode},
    events::EventResponse,
};

use withhuman_contracts::inventory::{
    ClientRegistrationRecord, KeyDenial, NewKey, RevokeKeyRequest, SetOwnerRequest,
    StopClientRequest, StopDenial, VerifyKeyRequest,
};
use withhuman_contracts::triage::{DistrustSourceRequest, MarkSessionRequest, MarkSessionsRequest};

use crate::{DecisionClient, GeneratorEvent, GraphRepository, KeyScope, RepositoryError};

const SWAGGER_UI_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WithHuman API</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.18.2/swagger-ui.css" crossorigin="anonymous">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5.18.2/swagger-ui-bundle.js" crossorigin="anonymous"></script>
  <script>SwaggerUIBundle({url: "/api-docs/openapi.json", dom_id: "#swagger-ui"});</script>
</body>
</html>"##;

#[derive(Clone)]
pub struct GeneratorService {
    repository: Arc<dyn GraphRepository>,
    decision: Option<Arc<dyn DecisionClient>>,
}

impl GeneratorService {
    pub fn new(repository: impl GraphRepository) -> Self {
        Self {
            repository: Arc::new(repository),
            decision: None,
        }
    }

    pub fn from_shared(repository: Arc<dyn GraphRepository>) -> Self {
        Self {
            repository,
            decision: None,
        }
    }

    pub fn with_decision(repository: impl GraphRepository, decision: impl DecisionClient) -> Self {
        Self {
            repository: Arc::new(repository),
            decision: Some(Arc::new(decision)),
        }
    }

    pub fn from_shared_with_decision(
        repository: Arc<dyn GraphRepository>,
        decision: Arc<dyn DecisionClient>,
    ) -> Self {
        Self {
            repository,
            decision: Some(decision),
        }
    }
}

pub fn app(service: GeneratorService) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/health", get(engine_health))
        .route("/v1/events/SessionStart", post(session_start))
        .route("/v1/events/SessionEnd", post(session_end))
        .route("/v1/events/UserPromptSubmit", post(user_prompt_submit))
        .route("/v1/events/PreToolUse", post(pre_tool_use))
        .route("/v1/events/PostToolUse", post(post_tool_use))
        .route("/v1/events/PostToolUseFailure", post(post_tool_use_failure))
        .route("/v1/events/SubagentStart", post(subagent_start))
        .route("/v1/events/SubagentStop", post(subagent_stop))
        .route("/v1/events/ConfigChange", post(config_change))
        .route("/v1/events/MessageDisplay", post(message_display))
        .route("/v1/events/Intent", post(intent))
        .route("/v1/events/PostToolBatch", post(post_tool_batch))
        .route("/v1/events/ToolDescriptions", post(tool_descriptions))
        .route(
            "/v1/sessions/{session_id}/paragraphs/{hash}",
            patch(classify_paragraph),
        )
        .route(
            "/v1/sessions/{session_id}/requests/{order}",
            patch(continue_request),
        )
        .route("/v1/sessions/{session_id}/cursor", get(session_cursor))
        .route(
            "/v1/sessions/{session_id}/calls/{tool_use_id}",
            get(tool_call),
        )
        .route(
            "/v1/sessions/{session_id}/calls/{seq}/evidence",
            get(evidence),
        )
        .route("/v1/sessions/{session_id}/mark", post(mark_session))
        .route("/v1/sessions/mark", post(mark_sessions))
        .route("/v1/sources/distrust", post(distrust_source))
        .route("/v1/clients", post(register_client).get(clients))
        .route("/v1/clients/{client_id}", delete(delete_client))
        .route("/v1/clients/{client_id}/owner", post(set_client_owner))
        .route("/v1/clients/{client_id}/stop", post(stop_client))
        .route("/v1/clients/{client_id}/state", get(client_state))
        .route(
            "/v1/clients/{client_id}/stop-denials",
            post(record_stop_denial),
        )
        .route("/v1/keys", get(all_keys))
        .route("/v1/keys/verify", post(verify_key))
        .route("/v1/keys/{key_id}/denials", post(record_key_denial))
        .route("/v1/keys/{key_id}/revoke", post(revoke_key))
        .route("/v1/users/{email}/keys", post(issue_key).get(user_keys))
        .route("/v1/users/{email}/revoke", post(revoke_user))
        .route("/v1/records/scope", get(records_scope))
        .route("/v1/records/sessions", get(records_sessions))
        .route("/v1/records/call-facts", get(records_call_facts))
        .route(
            "/v1/records/sessions/{session_id}/graph",
            get(records_graph),
        )
        .route(
            "/v1/records/sessions/{session_id}/nodes/{seq}",
            get(records_node),
        )
        .route("/v1/records/calls", post(records_calls))
        .route("/api-docs/openapi.json", get(openapi_document))
        .route("/swagger-ui", get(swagger_ui))
        .route("/swagger-ui/", get(swagger_ui))
        .with_state(service)
}

#[derive(OpenApi)]
#[openapi(
    paths(
        health,
        engine_health,
        session_start,
        session_end,
        user_prompt_submit,
        pre_tool_use,
        post_tool_use,
        post_tool_use_failure,
        subagent_start,
        subagent_stop,
        config_change,
        message_display,
        intent,
        post_tool_batch,
        tool_descriptions,
        classify_paragraph,
        continue_request,
        session_cursor,
        tool_call,
        register_client,
        clients,
        set_client_owner,
        stop_client,
        delete_client,
        client_state,
        record_stop_denial,
        verify_key,
        record_key_denial,
        issue_key,
        user_keys,
        all_keys,
        revoke_key,
        revoke_user,
        mark_session,
        mark_sessions,
        distrust_source,
        evidence,
        records_scope,
        records_sessions,
        records_call_facts,
        records_graph,
        records_node,
        records_calls
    ),
    tags((name = "Generator", description = "Normalized event persistence and graph enrichment API"))
)]
struct GeneratorApiDoc;

async fn openapi_document() -> Json<utoipa::openapi::OpenApi> {
    Json(GeneratorApiDoc::openapi())
}

async fn swagger_ui() -> Html<&'static str> {
    Html(SWAGGER_UI_HTML)
}

#[utoipa::path(
    get,
    path = "/healthz",
    tag = "Generator",
    responses((status = 200, body = HealthResponse), (status = 503, body = ErrorResponse))
)]
async fn health(State(service): State<GeneratorService>) -> Response {
    match service.repository.health().await {
        Ok(()) => Json(HealthResponse {
            status: "ok",
            service: "generator",
        })
        .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "graph_store_unavailable",
            }),
        )
            .into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/health",
    tag = "Generator",
    responses((status = 200, body = HealthResponse), (status = 503, body = ErrorResponse))
)]
/// Whether a call can be judged now: the graph store and Decision both answer. `/healthz` stays
/// the Generator's own, so an outage of Decision does not take the Generator out of service; a
/// client checking its setup asks this one, through the Collector.
async fn engine_health(State(service): State<GeneratorService>) -> Response {
    let unavailable = |error| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error }),
        )
    };
    if service.repository.health().await.is_err() {
        return unavailable("graph_store_unavailable").into_response();
    }
    if let Some(decision) = &service.decision {
        if decision.health().await.is_err() {
            return unavailable("decision_unavailable").into_response();
        }
    }
    Json(HealthResponse {
        status: "ok",
        service: "generator",
    })
    .into_response()
}

macro_rules! event_handler {
    ($handler:ident, $request:ty, $variant:ident, $path:literal) => {
        #[utoipa::path(
            post,
            path = $path,
            tag = "Generator",
            request_body = $request,
            responses(
                (status = 200, description = "Graph mutation committed", body = EventResponse),
                (status = 400, body = ErrorResponse),
                (status = 415, body = ErrorResponse),
                (status = 500, body = ErrorResponse)
            )
        )]
        async fn $handler(
            State(service): State<GeneratorService>,
            StrictJson(request): StrictJson<$request>,
        ) -> Response {
            match service
                .repository
                .commit(GeneratorEvent::$variant(request))
                .await
            {
                Ok(response) => Json(response).into_response(),
                Err(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "graph_commit_failed",
                    }),
                )
                    .into_response(),
            }
        }
    };
}

event_handler!(
    session_start,
    SessionStartEventRequest,
    SessionStart,
    "/v1/events/SessionStart"
);
event_handler!(
    session_end,
    SessionEndEventRequest,
    SessionEnd,
    "/v1/events/SessionEnd"
);
event_handler!(
    user_prompt_submit,
    UserPromptSubmitEventRequest,
    UserPromptSubmit,
    "/v1/events/UserPromptSubmit"
);
event_handler!(
    post_tool_use,
    PostToolUseEventRequest,
    PostToolUse,
    "/v1/events/PostToolUse"
);
event_handler!(
    post_tool_use_failure,
    PostToolUseFailureEventRequest,
    PostToolUseFailure,
    "/v1/events/PostToolUseFailure"
);

#[utoipa::path(
    post,
    path = "/v1/events/PreToolUse",
    tag = "Generator",
    request_body = PreToolUseEventRequest,
    responses(
        (status = 200, description = "Call persisted with an optional decision", body = EventResponse),
        (status = 400, body = ErrorResponse),
        (status = 415, body = ErrorResponse),
        (status = 500, body = ErrorResponse)
    )
)]
async fn pre_tool_use(
    State(service): State<GeneratorService>,
    StrictJson(request): StrictJson<PreToolUseEventRequest>,
) -> Response {
    let started = Instant::now();
    let session_id = request.event.session_id.clone();
    let mode = request.mode;
    let deadline_ms = request.deadline_ms;
    let intent = request.intent.clone();
    let mut response = match service
        .repository
        .commit(GeneratorEvent::PreToolUse(request))
        .await
    {
        Ok(response) => response,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "graph_commit_failed",
                }),
            )
                .into_response();
        }
    };

    let Some(decision) = service.decision else {
        return Json(response).into_response();
    };
    let Some(call_seq) = response
        .nodes
        .iter()
        .find(|node| node.node_type == "Call")
        .map(|node| node.seq)
    else {
        return Json(response).into_response();
    };
    let remaining_ms = deadline_ms.map(|budget| {
        budget.saturating_sub(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
    });
    let decision_request = DecisionRequest {
        session_id,
        call_seq,
        graph_version: response.version,
        mode,
        deadline_ms: if mode == EnforcementMode::Record {
            None
        } else {
            remaining_ms
        },
        intent,
    };

    if mode == EnforcementMode::Record {
        tokio::spawn(async move {
            let _ = decision.decide(decision_request).await;
        });
    } else if remaining_ms != Some(0) {
        response.decision_response = decision.decide(decision_request).await.ok();
    }

    Json::<EventResponse>(response).into_response()
}

#[utoipa::path(
    patch,
    path = "/v1/sessions/{session_id}/paragraphs/{hash}",
    tag = "Generator",
    params(("session_id" = String, Path), ("hash" = String, Path)),
    request_body = ParagraphClassificationRequest,
    responses(
        (status = 200, body = withhuman_contracts::events::ParagraphClassificationResponse),
        (status = 400, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
        (status = 415, body = ErrorResponse),
        (status = 500, body = ErrorResponse)
    )
)]
async fn classify_paragraph(
    State(service): State<GeneratorService>,
    Path((session_id, hash)): Path<(String, String)>,
    StrictJson(request): StrictJson<ParagraphClassificationRequest>,
) -> Response {
    match service
        .repository
        .classify_paragraph(&session_id, &hash, request)
        .await
    {
        Ok(response) => Json(response).into_response(),
        Err(error) => repository_error_response(error),
    }
}

#[utoipa::path(
    patch,
    path = "/v1/sessions/{session_id}/requests/{order}",
    tag = "Generator",
    params(("session_id" = String, Path), ("order" = u64, Path)),
    request_body = RequestContinuationRequest,
    responses(
        (status = 200, body = withhuman_contracts::events::RequestContinuationResponse),
        (status = 400, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
        (status = 415, body = ErrorResponse),
        (status = 500, body = ErrorResponse)
    )
)]
async fn continue_request(
    State(service): State<GeneratorService>,
    Path((session_id, order)): Path<(String, u64)>,
    StrictJson(request): StrictJson<RequestContinuationRequest>,
) -> Response {
    match service
        .repository
        .continue_request(&session_id, order, request)
        .await
    {
        Ok(response) => Json(response).into_response(),
        Err(error) => repository_error_response(error),
    }
}

#[utoipa::path(
    get,
    path = "/v1/sessions/{session_id}/cursor",
    tag = "Generator",
    params(("session_id" = String, Path)),
    responses(
        (status = 200, description = "Last committed order and agent sequences; zero for an unknown session", body = withhuman_contracts::events::SessionCursor),
        (status = 500, body = ErrorResponse)
    )
)]
async fn session_cursor(
    State(service): State<GeneratorService>,
    Path(session_id): Path<String>,
) -> Response {
    match service.repository.session_cursor(&session_id).await {
        Ok(cursor) => Json(cursor).into_response(),
        Err(error) => repository_error_response(error),
    }
}

#[utoipa::path(
    get,
    path = "/v1/sessions/{session_id}/calls/{tool_use_id}",
    tag = "Generator",
    params(("session_id" = String, Path), ("tool_use_id" = String, Path)),
    responses(
        (status = 200, description = "Committed PreToolUse call", body = withhuman_contracts::events::ToolCall),
        (status = 404, description = "No call with this tool_use_id was committed", body = ErrorResponse),
        (status = 500, body = ErrorResponse)
    )
)]
async fn tool_call(
    State(service): State<GeneratorService>,
    Path((session_id, tool_use_id)): Path<(String, String)>,
) -> Response {
    match service
        .repository
        .tool_call(&session_id, &tool_use_id)
        .await
    {
        Ok(call) => Json(call).into_response(),
        Err(error) => repository_error_response(error),
    }
}

#[utoipa::path(
    post,
    path = "/v1/clients",
    tag = "Generator",
    request_body = ClientRegistrationRecord,
    responses((status = 200, body = withhuman_contracts::inventory::ClientRecord), (status = 500, body = ErrorResponse))
)]
async fn register_client(
    State(service): State<GeneratorService>,
    StrictJson(record): StrictJson<ClientRegistrationRecord>,
) -> Response {
    reply(service.repository.register_client(record).await)
}

#[utoipa::path(
    get,
    path = "/v1/clients",
    tag = "Generator",
    responses((status = 200, body = [withhuman_contracts::inventory::ClientRecord]), (status = 500, body = ErrorResponse))
)]
async fn clients(State(service): State<GeneratorService>) -> Response {
    reply(service.repository.clients().await)
}

#[utoipa::path(
    post,
    path = "/v1/clients/{client_id}/owner",
    tag = "Generator",
    params(("client_id" = String, Path, description = "As one path segment: `team%2Fuuid`")),
    request_body = SetOwnerRequest,
    responses((status = 200, body = withhuman_contracts::inventory::ClientRecord), (status = 404, body = ErrorResponse))
)]
async fn set_client_owner(
    State(service): State<GeneratorService>,
    Path(client_id): Path<String>,
    StrictJson(request): StrictJson<SetOwnerRequest>,
) -> Response {
    reply(
        service
            .repository
            .set_client_owner(&client_id, request, now())
            .await,
    )
}

#[utoipa::path(
    post,
    path = "/v1/clients/{client_id}/stop",
    tag = "Generator",
    params(("client_id" = String, Path, description = "As one path segment: `team%2Fuuid`")),
    request_body = StopClientRequest,
    responses((status = 200, description = "The device, stopped or released", body = withhuman_contracts::inventory::ClientRecord), (status = 404, body = ErrorResponse))
)]
async fn stop_client(
    State(service): State<GeneratorService>,
    Path(client_id): Path<String>,
    StrictJson(request): StrictJson<StopClientRequest>,
) -> Response {
    reply(
        service
            .repository
            .stop_client(&client_id, request, now())
            .await,
    )
}

#[utoipa::path(
    delete,
    path = "/v1/clients/{client_id}",
    tag = "Generator",
    params(("client_id" = String, Path, description = "As one path segment: `team%2Fuuid`")),
    responses((status = 200, description = "The device and the sessions it ran, deleted with all that was recorded of them", body = withhuman_contracts::inventory::DeletedClient), (status = 404, body = ErrorResponse))
)]
async fn delete_client(
    State(service): State<GeneratorService>,
    Path(client_id): Path<String>,
) -> Response {
    reply(service.repository.delete_client(&client_id).await)
}

#[utoipa::path(
    get,
    path = "/v1/clients/{client_id}/state",
    tag = "Generator",
    params(("client_id" = String, Path, description = "As one path segment: `team%2Fuuid`")),
    responses((status = 200, description = "Whether the device is stopped; an unknown one is not", body = withhuman_contracts::inventory::ClientState), (status = 500, body = ErrorResponse))
)]
async fn client_state(
    State(service): State<GeneratorService>,
    Path(client_id): Path<String>,
) -> Response {
    reply(service.repository.client_state(&client_id).await)
}

#[utoipa::path(
    post,
    path = "/v1/clients/{client_id}/stop-denials",
    tag = "Generator",
    params(("client_id" = String, Path, description = "As one path segment: `team%2Fuuid`")),
    request_body = StopDenial,
    responses((status = 204, description = "Refusal counted"), (status = 404, description = "The device is not stopped", body = ErrorResponse))
)]
async fn record_stop_denial(
    State(service): State<GeneratorService>,
    Path(client_id): Path<String>,
    StrictJson(denial): StrictJson<StopDenial>,
) -> Response {
    match service
        .repository
        .record_stop_denial(&client_id, denial)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => repository_error_response(error),
    }
}

#[utoipa::path(
    post,
    path = "/v1/keys/verify",
    tag = "Generator",
    request_body = VerifyKeyRequest,
    responses((status = 200, body = withhuman_contracts::inventory::VerifyKeyResponse), (status = 500, body = ErrorResponse))
)]
async fn verify_key(
    State(service): State<GeneratorService>,
    StrictJson(request): StrictJson<VerifyKeyRequest>,
) -> Response {
    reply(service.repository.verify_key(request).await)
}

#[utoipa::path(
    post,
    path = "/v1/keys/{key_id}/denials",
    tag = "Generator",
    params(("key_id" = String, Path)),
    request_body = KeyDenial,
    responses((status = 204, description = "Denial recorded"), (status = 404, body = ErrorResponse))
)]
async fn record_key_denial(
    State(service): State<GeneratorService>,
    Path(key_id): Path<String>,
    StrictJson(denial): StrictJson<KeyDenial>,
) -> Response {
    match service.repository.record_key_denial(&key_id, denial).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => repository_error_response(error),
    }
}

#[utoipa::path(
    post,
    path = "/v1/users/{email}/keys",
    tag = "Generator",
    params(("email" = String, Path)),
    request_body = NewKey,
    responses((status = 201, body = withhuman_contracts::inventory::KeyRecord), (status = 400, body = ErrorResponse))
)]
async fn issue_key(
    State(service): State<GeneratorService>,
    Path(email): Path<String>,
    StrictJson(key): StrictJson<NewKey>,
) -> Response {
    if key.user != email {
        return repository_error_response(RepositoryError::InvalidEvent(
            "the key's user is not the path's".to_owned(),
        ));
    }
    match service.repository.issue_key(key).await {
        Ok(record) => (StatusCode::CREATED, Json(record)).into_response(),
        Err(error) => repository_error_response(error),
    }
}

#[utoipa::path(
    get,
    path = "/v1/users/{email}/keys",
    tag = "Generator",
    params(("email" = String, Path)),
    responses((status = 200, body = [withhuman_contracts::inventory::KeyRecord]))
)]
async fn user_keys(State(service): State<GeneratorService>, Path(email): Path<String>) -> Response {
    reply(service.repository.keys(Some(&email)).await)
}

#[utoipa::path(
    get,
    path = "/v1/keys",
    tag = "Generator",
    responses((status = 200, body = [withhuman_contracts::inventory::KeyRecord]))
)]
async fn all_keys(State(service): State<GeneratorService>) -> Response {
    reply(service.repository.keys(None).await)
}

#[utoipa::path(
    post,
    path = "/v1/keys/{key_id}/revoke",
    tag = "Generator",
    params(("key_id" = String, Path)),
    request_body = RevokeKeyRequest,
    responses((status = 200, body = withhuman_contracts::inventory::KeyRecord), (status = 404, body = ErrorResponse))
)]
async fn revoke_key(
    State(service): State<GeneratorService>,
    Path(key_id): Path<String>,
    StrictJson(request): StrictJson<RevokeKeyRequest>,
) -> Response {
    reply(
        service
            .repository
            .revoke_keys(KeyScope::Key(&key_id), request, now())
            .await
            .and_then(|keys| keys.into_iter().next().ok_or(RepositoryError::NotFound)),
    )
}

#[utoipa::path(
    post,
    path = "/v1/users/{email}/revoke",
    tag = "Generator",
    params(("email" = String, Path)),
    request_body = RevokeKeyRequest,
    responses((status = 200, body = [withhuman_contracts::inventory::KeyRecord]), (status = 404, body = ErrorResponse))
)]
async fn revoke_user(
    State(service): State<GeneratorService>,
    Path(email): Path<String>,
    StrictJson(request): StrictJson<RevokeKeyRequest>,
) -> Response {
    reply(
        service
            .repository
            .revoke_keys(KeyScope::User(&email), request, now())
            .await,
    )
}

#[utoipa::path(
    post,
    path = "/v1/sessions/{session_id}/mark",
    tag = "Generator",
    params(("session_id" = String, Path)),
    request_body = MarkSessionRequest,
    responses(
        (status = 200, description = "The session with its mark, or `mark: null` once taken off", body = withhuman_contracts::triage::MarkedSession),
        (status = 400, body = ErrorResponse),
        (status = 404, description = "No such session", body = ErrorResponse)
    )
)]
async fn mark_session(
    State(service): State<GeneratorService>,
    Path(session_id): Path<String>,
    StrictJson(request): StrictJson<MarkSessionRequest>,
) -> Response {
    reply(
        service
            .repository
            .mark_session(&session_id, request, now())
            .await,
    )
}

#[utoipa::path(
    post,
    path = "/v1/sessions/mark",
    tag = "Generator",
    request_body = MarkSessionsRequest,
    responses(
        (status = 200, description = "The sessions marked, and the unknown ones left alone", body = withhuman_contracts::triage::MarkedSessions),
        (status = 400, description = "No session named", body = ErrorResponse)
    )
)]
async fn mark_sessions(
    State(service): State<GeneratorService>,
    StrictJson(request): StrictJson<MarkSessionsRequest>,
) -> Response {
    if request.session_ids.is_empty() {
        return repository_error_response(RepositoryError::InvalidEvent(
            "no session named".to_owned(),
        ));
    }
    reply(service.repository.mark_sessions(request, now()).await)
}

#[utoipa::path(
    post,
    path = "/v1/sources/distrust",
    tag = "Generator",
    request_body = DistrustSourceRequest,
    responses(
        (status = 200, description = "The source, distrusted or trusted again", body = withhuman_contracts::triage::SourceTrust),
        (status = 400, description = "No source named", body = ErrorResponse)
    )
)]
async fn distrust_source(
    State(service): State<GeneratorService>,
    StrictJson(request): StrictJson<DistrustSourceRequest>,
) -> Response {
    if request.source.trim().is_empty() {
        return repository_error_response(RepositoryError::InvalidEvent(
            "no source named".to_owned(),
        ));
    }
    reply(service.repository.distrust_source(request, now()).await)
}

#[utoipa::path(
    get,
    path = "/v1/sessions/{session_id}/calls/{seq}/evidence",
    tag = "Generator",
    params(("session_id" = String, Path), ("seq" = u64, Path, description = "The Call's number in its session")),
    responses(
        (status = 200, description = "The Call's evidence", body = withhuman_contracts::triage::Evidence),
        (status = 404, description = "No such session, or no Call with this number in it", body = ErrorResponse)
    )
)]
async fn evidence(
    State(service): State<GeneratorService>,
    Path((session_id, seq)): Path<(String, u64)>,
) -> Response {
    reply(service.repository.evidence(&session_id, seq).await)
}

/// Whose records a `/v1/records` call reads: the user the Collector verified the key of.
#[derive(Deserialize)]
struct RecordsQuery {
    user: String,
    since: Option<i64>,
}

#[derive(Deserialize, ToSchema)]
struct RecordsCallsRequest {
    user: String,
    sessions: Vec<String>,
}

/// An empty user would match the clients that have none, so it is refused.
fn refuse_blank(user: &str) -> Option<Response> {
    user.trim().is_empty().then(|| {
        repository_error_response(RepositoryError::InvalidEvent(
            "user must not be empty".into(),
        ))
    })
}

#[utoipa::path(
    get,
    path = "/v1/records/scope",
    tag = "Generator",
    params(("user" = String, Query, description = "The user's email")),
    responses((status = 200, description = "The IDs of the user's clients: {\"clients\": [...]}"), (status = 400, body = ErrorResponse))
)]
async fn records_scope(
    State(service): State<GeneratorService>,
    Query(query): Query<RecordsQuery>,
) -> Response {
    if let Some(response) = refuse_blank(&query.user) {
        return response;
    }
    reply(
        service
            .repository
            .scope(&query.user)
            .await
            .map(|clients| serde_json::json!({ "clients": clients })),
    )
}

#[utoipa::path(
    get,
    path = "/v1/records/sessions",
    tag = "Generator",
    params(
        ("user" = String, Query, description = "The user's email"),
        ("since" = Option<i64>, Query, description = "Epoch milliseconds")
    ),
    responses((status = 200, description = "The user's sessions, as the viewer lists them"), (status = 400, body = ErrorResponse))
)]
async fn records_sessions(
    State(service): State<GeneratorService>,
    Query(query): Query<RecordsQuery>,
) -> Response {
    if let Some(response) = refuse_blank(&query.user) {
        return response;
    }
    reply(
        service
            .repository
            .my_sessions(&query.user, query.since)
            .await,
    )
}

#[utoipa::path(
    get,
    path = "/v1/records/call-facts",
    tag = "Generator",
    params(
        ("user" = String, Query, description = "The user's email"),
        ("since" = Option<i64>, Query, description = "Epoch milliseconds")
    ),
    responses((status = 200, description = "The facts of the user's Calls"), (status = 400, body = ErrorResponse))
)]
async fn records_call_facts(
    State(service): State<GeneratorService>,
    Query(query): Query<RecordsQuery>,
) -> Response {
    if let Some(response) = refuse_blank(&query.user) {
        return response;
    }
    reply(
        service
            .repository
            .my_call_facts(&query.user, query.since)
            .await,
    )
}

#[utoipa::path(
    get,
    path = "/v1/records/sessions/{session_id}/graph",
    tag = "Generator",
    params(
        ("session_id" = String, Path, description = "A session of the user's"),
        ("user" = String, Query, description = "The user's email")
    ),
    responses((status = 200, description = "The session's graph, as the viewer draws it"), (status = 400, body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
async fn records_graph(
    State(service): State<GeneratorService>,
    Path(session_id): Path<String>,
    Query(query): Query<RecordsQuery>,
) -> Response {
    if let Some(response) = refuse_blank(&query.user) {
        return response;
    }
    reply(service.repository.my_graph(&query.user, &session_id).await)
}

#[utoipa::path(
    get,
    path = "/v1/records/sessions/{session_id}/nodes/{seq}",
    tag = "Generator",
    params(
        ("session_id" = String, Path, description = "A session of the user's"),
        ("seq" = i64, Path, description = "The node's sequence number"),
        ("user" = String, Query, description = "The user's email")
    ),
    responses((status = 200, description = "One node, with its paragraphs and tokens"), (status = 400, body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
async fn records_node(
    State(service): State<GeneratorService>,
    Path((session_id, seq)): Path<(String, i64)>,
    Query(query): Query<RecordsQuery>,
) -> Response {
    if let Some(response) = refuse_blank(&query.user) {
        return response;
    }
    reply(
        service
            .repository
            .my_node(&query.user, &session_id, seq)
            .await,
    )
}

#[utoipa::path(
    post,
    path = "/v1/records/calls",
    tag = "Generator",
    request_body = RecordsCallsRequest,
    responses((status = 200, description = "The Calls of each of the user's sessions among those asked for"), (status = 400, body = ErrorResponse))
)]
async fn records_calls(
    State(service): State<GeneratorService>,
    StrictJson(request): StrictJson<RecordsCallsRequest>,
) -> Response {
    if let Some(response) = refuse_blank(&request.user) {
        return response;
    }
    reply(
        service
            .repository
            .my_calls(&request.user, &request.sessions)
            .await,
    )
}

fn reply<T: Serialize>(result: Result<T, RepositoryError>) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => repository_error_response(error),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn repository_error_response(error: RepositoryError) -> Response {
    let (status, message) = match error {
        RepositoryError::InvalidEvent(_) => (StatusCode::BAD_REQUEST, "invalid_enrichment"),
        RepositoryError::NotFound => (StatusCode::NOT_FOUND, "graph_resource_not_found"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "graph_update_failed"),
    };
    (status, Json(ErrorResponse { error: message })).into_response()
}
event_handler!(
    subagent_start,
    SubagentStartEventRequest,
    SubagentStart,
    "/v1/events/SubagentStart"
);
event_handler!(
    subagent_stop,
    SubagentStopEventRequest,
    SubagentStop,
    "/v1/events/SubagentStop"
);
event_handler!(
    config_change,
    ConfigChangeEventRequest,
    ConfigChange,
    "/v1/events/ConfigChange"
);
event_handler!(
    message_display,
    MessageDisplayEventRequest,
    MessageDisplay,
    "/v1/events/MessageDisplay"
);
event_handler!(intent, IntentEventRequest, Intent, "/v1/events/Intent");
event_handler!(
    post_tool_batch,
    PostToolBatchEventRequest,
    PostToolBatch,
    "/v1/events/PostToolBatch"
);
event_handler!(
    tool_descriptions,
    ToolDescriptionsEventRequest,
    ToolDescriptions,
    "/v1/events/ToolDescriptions"
);

struct StrictJson<T>(T);

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = StrictJsonRejection;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|rejection| {
                if rejection.status() == StatusCode::UNSUPPORTED_MEDIA_TYPE {
                    StrictJsonRejection::UnsupportedMediaType
                } else {
                    StrictJsonRejection::InvalidJson
                }
            })
    }
}

enum StrictJsonRejection {
    InvalidJson,
    UnsupportedMediaType,
}

impl IntoResponse for StrictJsonRejection {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::InvalidJson => (StatusCode::BAD_REQUEST, "invalid_json"),
            Self::UnsupportedMediaType => {
                (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
            }
        };
        (status, Json(ErrorResponse { error })).into_response()
    }
}

#[derive(Serialize, ToSchema)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
}

#[derive(Serialize, ToSchema)]
struct ErrorResponse {
    error: &'static str,
}
