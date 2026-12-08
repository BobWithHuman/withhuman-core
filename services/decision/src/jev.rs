//! Jev (`POST {JEV_URL}/v1/systemone`): a model that answers structured questions about a
//! shared `state`. `choice` questions return a probability per option, `noul` questions the
//! probability that a statement is true.

use std::{collections::BTreeMap, error::Error, fmt, time::Duration};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JevRequest {
    pub model: String,
    /// Context the questions refer to by key in backticks.
    pub state: BTreeMap<String, Value>,
    pub questions: BTreeMap<String, JevQuestion>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JevQuestion {
    #[serde(rename = "type")]
    pub kind: QuestionKind,
    pub instructions: String,
    /// Options of a choice question (`null` names a text in `state`), or the meanings of
    /// `true` and `false` for a noul question.
    pub criteria: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum QuestionKind {
    Choice,
    Noul,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct JevResponse {
    #[serde(default)]
    pub answers: BTreeMap<String, JevAnswer>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct JevAnswer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probabilities: BTreeMap<String, f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noul: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JevError {
    Unavailable(String),
    Timeout,
    Rejected(u16),
    InvalidResponse(String),
}

impl fmt::Display for JevError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(error) => write!(formatter, "Jev unavailable: {error}"),
            Self::Timeout => formatter.write_str("Jev did not answer in time"),
            Self::Rejected(status) => write!(formatter, "Jev returned HTTP {status}"),
            Self::InvalidResponse(error) => write!(formatter, "invalid Jev response: {error}"),
        }
    }
}

impl Error for JevError {}

#[async_trait]
pub trait JevClient: Send + Sync + 'static {
    async fn ask(&self, request: &JevRequest, timeout: Duration) -> Result<JevResponse, JevError>;
}

#[derive(Clone)]
pub struct HttpJevClient {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    api_key: String,
}

pub(crate) enum ClientInitError {
    InvalidUrl(String),
    InvalidCaCert(String),
}

impl ClientInitError {
    fn into_jev_error(self) -> JevError {
        match self {
            Self::InvalidUrl(message) | Self::InvalidCaCert(message) => {
                JevError::Unavailable(message)
            }
        }
    }
}

impl HttpJevClient {
    /// `base_url` may carry a path prefix (`https://proxy/jev`); the endpoint goes below it.
    pub fn new(base_url: &str, api_key: impl Into<String>) -> Result<Self, JevError> {
        Self::with_ca_pem(base_url, api_key, None)
    }

    /// Like [`Self::new`], adding trusted root certificates from `ca_pem` when provided.
    /// Redirects are disabled so bearer credentials are never forwarded to another endpoint.
    pub fn with_ca_pem(
        base_url: &str,
        api_key: impl Into<String>,
        ca_pem: Option<&str>,
    ) -> Result<Self, JevError> {
        Self::init(base_url, api_key, ca_pem).map_err(ClientInitError::into_jev_error)
    }

    pub(crate) fn init(
        base_url: &str,
        api_key: impl Into<String>,
        ca_pem: Option<&str>,
    ) -> Result<Self, ClientInitError> {
        let endpoint = reqwest::Url::parse(&format!("{}/", base_url.trim_end_matches('/')))
            .and_then(|url| url.join("v1/systemone"))
            .map_err(|error| ClientInitError::InvalidUrl(format!("invalid JEV_URL: {error}")))?;
        let client = build_http_client(ca_pem).map_err(ClientInitError::InvalidCaCert)?;
        Ok(Self {
            client,
            endpoint,
            api_key: api_key.into(),
        })
    }
}

/// Builds the Jev HTTP client with redirects disabled and optional custom CA root certificates.
pub(crate) fn build_http_client(ca_pem: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some(pem) = ca_pem {
        let certs = parse_ca_pem(pem)?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|error| format!("invalid CA certificate or TLS client configuration: {error}"))
}

/// Parses a PEM certificate bundle, requiring at least one valid X.509 certificate.
pub(crate) fn parse_ca_pem(pem: &str) -> Result<Vec<reqwest::Certificate>, String> {
    let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
        .map_err(|error| format!("invalid CA certificate PEM: {error}"))?;
    if certs.is_empty() {
        return Err("invalid CA certificate PEM: no certificates found".to_owned());
    }
    Ok(certs)
}

/// Sends a minimal valid `/v1/systemone` probe request to verify connectivity, credentials, and
/// that the upstream returns a valid Jev answer payload.
pub async fn probe_jev(
    client: &dyn JevClient,
    model: &str,
    timeout: Duration,
) -> Result<(), JevError> {
    let mut state = BTreeMap::new();
    state.insert("text".to_owned(), Value::String("ok".to_owned()));

    let mut criteria = BTreeMap::new();
    criteria.insert("true".to_owned(), Some("ok".to_owned()));
    criteria.insert("false".to_owned(), Some("not ok".to_owned()));

    let mut questions = BTreeMap::new();
    questions.insert(
        "ping".to_owned(),
        JevQuestion {
            kind: QuestionKind::Noul,
            instructions: "Return true if text is ok.".to_owned(),
            criteria,
        },
    );

    let request = JevRequest {
        model: model.to_owned(),
        state,
        questions,
    };
    let response = client.ask(&request, timeout).await?;
    if response
        .answers
        .get("ping")
        .and_then(|answer| answer.noul)
        .is_some_and(f64::is_finite)
    {
        Ok(())
    } else {
        Err(JevError::InvalidResponse("missing ping answer".to_owned()))
    }
}

#[async_trait]
impl JevClient for HttpJevClient {
    async fn ask(&self, request: &JevRequest, timeout: Duration) -> Result<JevResponse, JevError> {
        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(&self.api_key)
            .timeout(timeout)
            .json(request)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    JevError::Timeout
                } else {
                    JevError::Unavailable(error.to_string())
                }
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(JevError::Rejected(status.as_u16()));
        }
        response
            .json()
            .await
            .map_err(|error| JevError::InvalidResponse(error.to_string()))
    }
}
