use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{FromRequest, Request, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Serialize, de::DeserializeOwned};
use utoipa::{OpenApi, ToSchema};
use withhuman_contracts::{
    decisions::{DecisionRequest, DecisionResponse},
    jev::{TestJevRequest, UpdateJevRequest},
};

use crate::{
    DecisionProvider, DecisionRepository, RepositoryError,
    jev_admin::{JevAdmin, JevAdminError},
};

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
pub struct DecisionService {
    repository: Arc<dyn DecisionRepository>,
    provider: Arc<dyn DecisionProvider>,
    jev_admin: Option<Arc<JevAdmin>>,
}

impl DecisionService {
    pub fn new(repository: impl DecisionRepository, provider: impl DecisionProvider) -> Self {
        Self {
            repository: Arc::new(repository),
            provider: Arc::new(provider),
            jev_admin: None,
        }
    }

    pub fn from_shared(
        repository: Arc<dyn DecisionRepository>,
        provider: Arc<dyn DecisionProvider>,
    ) -> Self {
        Self {
            repository,
            provider,
            jev_admin: None,
        }
    }

    pub fn with_jev_admin(
        repository: Arc<dyn DecisionRepository>,
        jev_admin: Arc<JevAdmin>,
    ) -> Self {
        Self {
            repository,
            provider: jev_admin.clone(),
            jev_admin: Some(jev_admin),
        }
    }
}

pub fn app(service: DecisionService) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/decide", post(decide))
        .route(
            "/v1/internal/jev",
            get(get_jev).put(update_jev).delete(reset_jev),
        )
        .route("/v1/internal/jev/test", post(test_jev))
        .route("/api-docs/openapi.json", get(openapi_document))
        .route("/swagger-ui", get(swagger_ui))
        .route("/swagger-ui/", get(swagger_ui))
        .with_state(service)
}

#[derive(OpenApi)]
#[openapi(
    paths(health, decide),
    tags((name = "Decision", description = "Graph-backed policy decision API"))
)]
struct DecisionApiDoc;

async fn openapi_document() -> Json<utoipa::openapi::OpenApi> {
    Json(DecisionApiDoc::openapi())
}

async fn swagger_ui() -> Html<&'static str> {
    Html(SWAGGER_UI_HTML)
}

#[utoipa::path(
    get,
    path = "/healthz",
    tag = "Decision",
    responses((status = 200, body = HealthResponse), (status = 503, body = ErrorResponse))
)]
async fn health(State(service): State<DecisionService>) -> Response {
    match service.repository.health().await {
        Ok(()) => Json(HealthResponse {
            status: "ok",
            service: "decision",
        })
        .into_response(),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "graph_store_unavailable"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/decide",
    tag = "Decision",
    request_body = DecisionRequest,
    responses(
        (status = 200, description = "Decision produced and persistence attempted", body = DecisionResponse),
        (status = 400, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
        (status = 415, body = ErrorResponse),
        (status = 500, body = ErrorResponse),
        (status = 503, body = ErrorResponse),
        (status = 504, body = ErrorResponse)
    )
)]
async fn decide(
    State(service): State<DecisionService>,
    StrictJson(mut request): StrictJson<DecisionRequest>,
) -> Response {
    // The deadline counts from arrival, so checking the graph spends from it too.
    let started = Instant::now();
    let deadline = request.deadline_ms.map(Duration::from_millis);
    if deadline.is_some_and(|deadline| deadline.is_zero()) {
        return error(StatusCode::GATEWAY_TIMEOUT, "decision_deadline_exceeded");
    }
    match service.repository.verify_graph(&request).await {
        Ok(()) => {}
        Err(RepositoryError::NotFound) => {
            return error(StatusCode::NOT_FOUND, "graph_version_or_call_not_found");
        }
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "graph_store_unavailable"),
    }
    let left = || deadline.map(|deadline| deadline.saturating_sub(started.elapsed()));

    let provider_result = match left() {
        Some(left) if left.is_zero() => {
            return error(StatusCode::GATEWAY_TIMEOUT, "decision_deadline_exceeded");
        }
        Some(left) => {
            request.deadline_ms = Some(u64::try_from(left.as_millis()).unwrap_or(u64::MAX));
            match tokio::time::timeout(left, service.provider.decide(&request)).await {
                Ok(result) => result,
                Err(_) => return error(StatusCode::GATEWAY_TIMEOUT, "decision_deadline_exceeded"),
            }
        }
        None => service.provider.decide(&request).await,
    };
    let mut response: DecisionResponse = match provider_result {
        Ok(response) => response,
        Err(_) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "decision_provider_failed",
            );
        }
    };
    if response.validate().is_err() {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_provider_response",
        );
    }
    // A verdict that cannot be stored in time is still returned: the decision must not be lost
    // to a slow write.
    let persist = service.repository.persist(&request, &response);
    response.written = match left() {
        Some(left) => matches!(tokio::time::timeout(left, persist).await, Ok(Ok(()))),
        None => persist.await.is_ok(),
    };
    Json(response).into_response()
}

async fn get_jev(State(service): State<DecisionService>) -> Response {
    let Some(admin) = &service.jev_admin else {
        return error(StatusCode::NOT_FOUND, "jev_admin_disabled");
    };
    Json(admin.view()).into_response()
}

async fn update_jev(State(service): State<DecisionService>, request: Request) -> Response {
    let Some(admin) = service.jev_admin.clone() else {
        return error(StatusCode::NOT_FOUND, "jev_admin_disabled");
    };
    let StrictJson(body) =
        match StrictJson::<UpdateJevRequest>::from_request(request, &service).await {
            Ok(parsed) => parsed,
            Err(rejection) => return rejection,
        };
    match admin.update(body) {
        Ok(view) => Json(view).into_response(),
        Err(err) => jev_admin_error(err),
    }
}

async fn reset_jev(State(service): State<DecisionService>) -> Response {
    let Some(admin) = &service.jev_admin else {
        return error(StatusCode::NOT_FOUND, "jev_admin_disabled");
    };
    match admin.reset() {
        Ok(view) => Json(view).into_response(),
        Err(err) => jev_admin_error(err),
    }
}

async fn test_jev(State(service): State<DecisionService>, request: Request) -> Response {
    let Some(admin) = service.jev_admin.clone() else {
        return error(StatusCode::NOT_FOUND, "jev_admin_disabled");
    };
    let StrictJson(body) = match StrictJson::<TestJevRequest>::from_request(request, &service).await
    {
        Ok(parsed) => parsed,
        Err(rejection) => return rejection,
    };
    match admin.test(body).await {
        Ok(result) => Json(result).into_response(),
        Err(err) => jev_admin_error(err),
    }
}

fn jev_admin_error(err: JevAdminError) -> Response {
    match err {
        JevAdminError::BadRequest(code) => error(StatusCode::BAD_REQUEST, code),
        JevAdminError::Persistence(message) => {
            eprintln!("decision: failed to persist Jev override: {message}");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "jev_config_persist_failed",
            )
        }
    }
}

fn error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(ErrorResponse { error: message })).into_response()
}

struct StrictJson<T>(T);

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|rejection| {
                let status = if rejection.status() == StatusCode::UNSUPPORTED_MEDIA_TYPE {
                    StatusCode::UNSUPPORTED_MEDIA_TYPE
                } else {
                    StatusCode::BAD_REQUEST
                };
                error(status, "invalid_json")
            })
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
