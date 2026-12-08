//! Runtime Jev administration contracts.
//!
//! Administrators (`WITHHUMAN_ADMIN_TOKEN`) inspect, connectivity-test, switch, and reset the
//! active Jev provider through `/v1/admin/jev`, which the Collector forwards to Decision's
//! internal `/v1/internal/jev` endpoints. Plaintext API keys are accepted on write/test requests
//! and never returned in responses.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Active Jev configuration without exposing the API key or CA PEM body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JevConfigView {
    /// Active decision provider (`"jev"`, `"rules"`, or `"mock"`).
    pub provider: String,
    /// `"typesafe"` for the default TypeSafe endpoint, `"custom"` for any other Jev URL, or
    /// `"none"` when the active provider is `"rules"` or `"mock"`.
    pub mode: String,
    /// Active Jev base URL, or `None` when the provider is not `"jev"`.
    pub url: Option<String>,
    /// Active Jev model name.
    pub model: String,
    /// Per-request Jev timeout in milliseconds, or `None` when the provider is not `"jev"`.
    pub timeout_ms: Option<u64>,
    /// Whether an API key is configured for the active Jev client.
    pub api_key_set: bool,
    /// Whether a custom CA certificate bundle is configured for the active Jev client.
    pub ca_cert_set: bool,
    /// `"env"` for the startup baseline, or `"override"` when overridden via the admin API.
    pub source: String,
}

/// `PUT /v1/admin/jev`: switch or update the active Jev endpoint and persist the override.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpdateJevRequest {
    /// Target Jev base URL; omitted or blank selects TypeSafe (`https://api.typesafe.ai`).
    #[serde(default)]
    pub url: Option<String>,
    /// Target Jev model name; omitted or blank selects the default model.
    #[serde(default)]
    pub model: Option<String>,
    /// Bearer API key. Omitted or blank reuses the active key only when the normalized target URL
    /// matches the currently active Jev URL; otherwise custom URLs default to `"local"` and
    /// TypeSafe requires an explicit key.
    #[serde(default)]
    pub api_key: Option<String>,
    /// Per-request Jev timeout in milliseconds (`1..=10000`). Omitted keeps the active Jev timeout
    /// or defaults to `3000`.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional custom CA certificate bundle (PEM). Omitted keeps the active custom CA only when
    /// the normalized target URL matches the currently active Jev URL; an empty/blank string clears
    /// it.
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

/// `POST /v1/admin/jev/test`: probe connectivity to a candidate Jev endpoint without activating it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TestJevRequest {
    /// Candidate Jev base URL; omitted or blank selects TypeSafe (`https://api.typesafe.ai`).
    #[serde(default)]
    pub url: Option<String>,
    /// Candidate Jev model name; omitted or blank selects the default model.
    #[serde(default)]
    pub model: Option<String>,
    /// Candidate Bearer API key. Omitted or blank reuses the active key only when the normalized
    /// target URL matches the currently active Jev URL.
    #[serde(default)]
    pub api_key: Option<String>,
    /// Probe timeout in milliseconds (`1..=10000`). Omitted keeps the active Jev timeout or
    /// defaults to `3000`.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional custom CA certificate bundle (PEM). Omitted keeps the active custom CA only when
    /// the normalized target URL matches the currently active Jev URL; an empty/blank string clears
    /// it.
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

/// Result of probing a candidate Jev endpoint via `POST /v1/admin/jev/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TestJevResponse {
    /// Whether the Jev endpoint returned a valid response to the probe request.
    pub ok: bool,
    /// Resolved Jev base URL that was probed.
    pub url: String,
    /// Resolved model name that was probed.
    pub model: String,
    /// Round-trip probe latency in milliseconds.
    pub latency_ms: u64,
    /// Error summary when `ok` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
