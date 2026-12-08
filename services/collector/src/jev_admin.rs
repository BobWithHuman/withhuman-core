//! Runtime Jev administration API (`/v1/admin/jev`, with `WITHHUMAN_ADMIN_TOKEN`): inspect,
//! connectivity-test, switch, and reset Decision's active Jev configuration without restarting the
//! server. Every call is authenticated with `WITHHUMAN_ADMIN_TOKEN` and forwarded to Decision's
//! internal `/v1/internal/jev` endpoints.

use std::time::Duration;

use axum::{
    Json,
    extract::{FromRequest, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use withhuman_contracts::jev::{JevConfigView, TestJevRequest, TestJevResponse, UpdateJevRequest};

use crate::{
    http::{CollectorService, StrictJson},
    inventory::{error, not_admin},
};

/// Exceeds the maximum allowed Jev probe timeout (10s) so `/v1/admin/jev/test` completes cleanly.
const DECISION_ADMIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Builds the HTTP client used to call Decision's internal Jev admin endpoints. Follows no
/// redirects and bypasses proxies whenever an internal token is configured.
pub(crate) fn decision_http_client(internal_token: Option<&str>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(DECISION_ADMIN_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if internal_token.is_some() {
        builder = builder.no_proxy();
    }
    builder.build().unwrap_or_default()
}

#[utoipa::path(
    get,
    path = "/v1/admin/jev",
    tag = "Jev",
    params(("Authorization" = String, Header, description = "`Bearer <WITHHUMAN_ADMIN_TOKEN>`")),
    responses(
        (status = 200, description = "Active Jev configuration with API key and CA PEM redacted", body = JevConfigView),
        (status = 401, description = "Admin token missing or wrong"),
        (status = 404, description = "Admin API or Jev administration disabled"),
        (status = 502, description = "Decision service unavailable")
    )
)]
pub async fn get_jev(State(service): State<CollectorService>, headers: HeaderMap) -> Response {
    if let Some(response) = not_admin(&service, &headers) {
        return response;
    }
    forward_decision(&service, reqwest::Method::GET, "/v1/internal/jev", None).await
}

#[utoipa::path(
    put,
    path = "/v1/admin/jev",
    tag = "Jev",
    params(("Authorization" = String, Header, description = "`Bearer <WITHHUMAN_ADMIN_TOKEN>`")),
    request_body = UpdateJevRequest,
    responses(
        (status = 200, description = "Updated and persisted active Jev configuration", body = JevConfigView),
        (status = 400, description = "Invalid Jev URL, insecure URL in production, missing API key, invalid timeout, or invalid CA PEM"),
        (status = 401, description = "Admin token missing or wrong"),
        (status = 404, description = "Admin API or Jev administration disabled"),
        (status = 415, description = "Content-Type is not application/json"),
        (status = 502, description = "Decision service unavailable")
    )
)]
pub async fn update_jev(State(service): State<CollectorService>, request: Request) -> Response {
    if let Some(response) = not_admin(&service, request.headers()) {
        return response;
    }
    if service.config.decision_url.is_none() {
        return error(StatusCode::NOT_FOUND, "jev_admin_disabled");
    }
    let StrictJson(body) =
        match StrictJson::<UpdateJevRequest>::from_request(request, &service).await {
            Ok(parsed) => parsed,
            Err(rejection) => return rejection.into_response(),
        };
    forward_decision(
        &service,
        reqwest::Method::PUT,
        "/v1/internal/jev",
        Some(json!(body)),
    )
    .await
}

#[utoipa::path(
    delete,
    path = "/v1/admin/jev",
    tag = "Jev",
    params(("Authorization" = String, Header, description = "`Bearer <WITHHUMAN_ADMIN_TOKEN>`")),
    responses(
        (status = 200, description = "Persisted override removed and startup environment baseline restored", body = JevConfigView),
        (status = 401, description = "Admin token missing or wrong"),
        (status = 404, description = "Admin API or Jev administration disabled"),
        (status = 502, description = "Decision service unavailable")
    )
)]
pub async fn reset_jev(State(service): State<CollectorService>, headers: HeaderMap) -> Response {
    if let Some(response) = not_admin(&service, &headers) {
        return response;
    }
    forward_decision(&service, reqwest::Method::DELETE, "/v1/internal/jev", None).await
}

#[utoipa::path(
    post,
    path = "/v1/admin/jev/test",
    tag = "Jev",
    params(("Authorization" = String, Header, description = "`Bearer <WITHHUMAN_ADMIN_TOKEN>`")),
    request_body = TestJevRequest,
    responses(
        (status = 200, description = "Connectivity probe result (`ok: true` on success, `ok: false` with `error` on upstream failure)", body = TestJevResponse),
        (status = 400, description = "Invalid Jev URL, insecure URL in production, missing API key, invalid timeout, or invalid CA PEM"),
        (status = 401, description = "Admin token missing or wrong"),
        (status = 404, description = "Admin API or Jev administration disabled"),
        (status = 415, description = "Content-Type is not application/json"),
        (status = 502, description = "Decision service unavailable")
    )
)]
pub async fn test_jev(State(service): State<CollectorService>, request: Request) -> Response {
    if let Some(response) = not_admin(&service, request.headers()) {
        return response;
    }
    if service.config.decision_url.is_none() {
        return error(StatusCode::NOT_FOUND, "jev_admin_disabled");
    }
    let StrictJson(body) = match StrictJson::<TestJevRequest>::from_request(request, &service).await
    {
        Ok(parsed) => parsed,
        Err(rejection) => return rejection.into_response(),
    };
    forward_decision(
        &service,
        reqwest::Method::POST,
        "/v1/internal/jev/test",
        Some(json!(body)),
    )
    .await
}

async fn forward_decision(
    service: &CollectorService,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Response {
    let Some(decision_url) = &service.config.decision_url else {
        return error(StatusCode::NOT_FOUND, "jev_admin_disabled");
    };
    let url = format!("{}{path}", decision_url.trim_end_matches('/'));
    let mut request = service.decision_client.request(method, url);
    if let Some(token) = service.config.internal_token.as_deref() {
        request = request.header(withhuman_common::internal::HEADER, token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(_) => return error(StatusCode::BAD_GATEWAY, "decision_unavailable"),
    };
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let bytes = match response.bytes().await {
        Ok(bytes) => bytes,
        Err(_) => return error(StatusCode::BAD_GATEWAY, "decision_unavailable"),
    };
    let parsed: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => return error(StatusCode::BAD_GATEWAY, "decision_unavailable"),
    };
    (status, Json(parsed)).into_response()
}
