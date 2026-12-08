//! Runtime Jev provider administration: inspect active configuration, probe candidate endpoints,
//! hot-swap the active `DecisionProvider`, persist overrides to `jev.json`, and reset back to the
//! startup environment baseline.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use withhuman_contracts::{
    decisions::{DecisionRequest, DecisionResponse},
    jev::{JevConfigView, TestJevRequest, TestJevResponse, UpdateJevRequest},
};

use crate::{
    DecisionConfig, DecisionProvider, DecisionRepository, JevDecisionProvider,
    MockDecisionProvider, ProviderError, RuntimeEnvironment,
    config::{JEV_DEFAULT_URL, secure_enough},
    jev::{ClientInitError, HttpJevClient, build_http_client, probe_jev},
    trace::{Thresholds, TraceSettings},
};

const DEFAULT_JEV_TIMEOUT_MS: u64 = 3_000;
const MAX_JEV_TIMEOUT_MS: u64 = 10_000;
const CUSTOM_DEFAULT_API_KEY: &str = "local";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned by runtime Jev administration operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JevAdminError {
    /// Invalid request parameter; carries the stable API error code.
    BadRequest(&'static str),
    /// Failed to persist or remove the override file.
    Persistence(String),
}

impl JevAdminError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(code) => code,
            Self::Persistence(_) => "jev_config_persist_failed",
        }
    }
}

/// On-disk JSON format for `WITHHUMAN_HOME/jev.json`.
#[derive(Serialize, Deserialize)]
struct StoredJevOverride {
    url: String,
    model: String,
    api_key: String,
    timeout_ms: u64,
    #[serde(default)]
    ca_cert_pem: Option<String>,
}

/// Active Jev client parameters. Deliberately omits `Debug` so `api_key` cannot leak into logs.
#[derive(Clone)]
struct ActiveJev {
    url: String,
    model: String,
    api_key: String,
    timeout_ms: u64,
    ca_cert_pem: Option<String>,
}

#[derive(Clone)]
struct ActiveState {
    provider: Arc<dyn DecisionProvider>,
    provider_name: String,
    model: String,
    jev: Option<ActiveJev>,
    source: &'static str,
}

impl ActiveState {
    fn view(&self) -> JevConfigView {
        match &self.jev {
            Some(jev) => {
                let mode = if is_typesafe_url(&jev.url) {
                    "typesafe"
                } else {
                    "custom"
                };
                JevConfigView {
                    provider: "jev".to_owned(),
                    mode: mode.to_owned(),
                    url: Some(jev.url.clone()),
                    model: jev.model.clone(),
                    timeout_ms: Some(jev.timeout_ms),
                    api_key_set: !jev.api_key.trim().is_empty(),
                    ca_cert_set: jev.ca_cert_pem.is_some(),
                    source: self.source.to_owned(),
                }
            }
            None => JevConfigView {
                provider: self.provider_name.clone(),
                mode: "none".to_owned(),
                url: None,
                model: self.model.clone(),
                timeout_ms: None,
                api_key_set: false,
                ca_cert_set: false,
                source: self.source.to_owned(),
            },
        }
    }
}

struct CandidateInput {
    url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
    timeout_ms: Option<u64>,
    ca_cert_pem: Option<String>,
}

/// Manages a hot-swappable [`DecisionProvider`] and optional on-disk Jev override persistence.
pub struct JevAdmin {
    repository: Arc<dyn DecisionRepository>,
    environment: RuntimeEnvironment,
    base_trace: TraceSettings,
    thresholds: Thresholds,
    override_path: Option<PathBuf>,
    baseline: ActiveState,
    active: RwLock<ActiveState>,
    write_lock: Mutex<()>,
}

impl JevAdmin {
    /// Builds the startup baseline provider from `config` (reading `JEV_CA_CERT` when set) and, if
    /// `config.jev_override_path` already exists on disk, loads, validates, and activates it.
    pub fn from_config(
        config: &DecisionConfig,
        repository: Arc<dyn DecisionRepository>,
    ) -> io::Result<Self> {
        let baseline = build_baseline(config, &repository)?;
        let initial = match &config.jev_override_path {
            Some(path) => match load_override(path, config.environment)? {
                Some(override_jev) => build_jev_state(
                    &repository,
                    &config.trace,
                    config.thresholds,
                    override_jev,
                    "override",
                )
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "invalid Jev override {}: {}",
                            path.display(),
                            client_init_message(&error)
                        ),
                    )
                })?,
                None => baseline.clone(),
            },
            None => baseline.clone(),
        };

        Ok(Self {
            repository,
            environment: config.environment,
            base_trace: config.trace.clone(),
            thresholds: config.thresholds,
            override_path: config.jev_override_path.clone(),
            baseline,
            active: RwLock::new(initial),
            write_lock: Mutex::new(()),
        })
    }

    /// Returns a redacted snapshot of the currently active Jev configuration.
    pub fn view(&self) -> JevConfigView {
        let state = self
            .active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.view()
    }

    /// Validates `request` and probes the candidate Jev server without modifying active state.
    pub async fn test(&self, request: TestJevRequest) -> Result<TestJevResponse, JevAdminError> {
        let current_jev = {
            let state = self
                .active
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.jev.clone()
        };
        let resolved = self.resolve_candidate(
            CandidateInput {
                url: request.url,
                model: request.model,
                api_key: request.api_key,
                timeout_ms: request.timeout_ms,
                ca_cert_pem: request.ca_cert_pem,
            },
            current_jev.as_ref(),
        )?;
        let client = HttpJevClient::init(
            &resolved.url,
            resolved.api_key,
            resolved.ca_cert_pem.as_deref(),
        )
        .map_err(map_client_init_error)?;

        let started = Instant::now();
        let outcome = probe_jev(
            &client,
            &resolved.model,
            Duration::from_millis(resolved.timeout_ms),
        )
        .await;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        match outcome {
            Ok(()) => Ok(TestJevResponse {
                ok: true,
                url: resolved.url,
                model: resolved.model,
                latency_ms,
                error: None,
            }),
            Err(error) => Ok(TestJevResponse {
                ok: false,
                url: resolved.url,
                model: resolved.model,
                latency_ms,
                error: Some(error.to_string()),
            }),
        }
    }

    /// Validates `request`, builds the new Jev provider, persists the override file atomically (if
    /// configured), and swaps the active provider in memory.
    pub fn update(&self, request: UpdateJevRequest) -> Result<JevConfigView, JevAdminError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current_jev = {
            let state = self
                .active
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.jev.clone()
        };
        let resolved = self.resolve_candidate(
            CandidateInput {
                url: request.url,
                model: request.model,
                api_key: request.api_key,
                timeout_ms: request.timeout_ms,
                ca_cert_pem: request.ca_cert_pem,
            },
            current_jev.as_ref(),
        )?;
        let next_state = build_jev_state(
            &self.repository,
            &self.base_trace,
            self.thresholds,
            resolved.clone(),
            "override",
        )
        .map_err(map_client_init_error)?;

        if let Some(path) = &self.override_path {
            let stored = StoredJevOverride {
                url: resolved.url,
                model: resolved.model,
                api_key: resolved.api_key,
                timeout_ms: resolved.timeout_ms,
                ca_cert_pem: resolved.ca_cert_pem,
            };
            atomic_write_json(path, &stored)
                .map_err(|error| JevAdminError::Persistence(error.to_string()))?;
        }

        let view = next_state.view();
        let mut active = self
            .active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = next_state;
        Ok(view)
    }

    /// Removes any persisted override file and restores the startup environment baseline provider.
    pub fn reset(&self) -> Result<JevConfigView, JevAdminError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = &self.override_path {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(JevAdminError::Persistence(error.to_string())),
            }
        }
        let next_state = self.baseline.clone();
        let view = next_state.view();
        let mut active = self
            .active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = next_state;
        Ok(view)
    }

    fn resolve_candidate(
        &self,
        input: CandidateInput,
        active_jev: Option<&ActiveJev>,
    ) -> Result<ActiveJev, JevAdminError> {
        if let Some(raw_url) = &input.url {
            if has_control_char(raw_url) {
                return Err(JevAdminError::BadRequest("invalid_jev_url"));
            }
        }
        let url = input
            .url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map_or_else(|| JEV_DEFAULT_URL.to_owned(), str::to_owned);
        let normalized_target =
            normalize_http_url(&url).ok_or(JevAdminError::BadRequest("invalid_jev_url"))?;
        if self.environment == RuntimeEnvironment::Production && !secure_enough(&url) {
            return Err(JevAdminError::BadRequest("insecure_jev_url"));
        }

        if let Some(raw_model) = &input.model {
            if has_control_char(raw_model) {
                return Err(JevAdminError::BadRequest("invalid_model"));
            }
        }
        let model = input
            .model
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map_or_else(|| TraceSettings::default().model, str::to_owned);

        // Security rule: never reuse stored api_key or ca_cert_pem across different endpoints.
        let same_url = match active_jev {
            Some(current) => {
                normalize_http_url(&current.url).as_deref() == Some(normalized_target.as_str())
            }
            None => false,
        };

        if let Some(raw_key) = &input.api_key {
            if has_control_char(raw_key) {
                return Err(JevAdminError::BadRequest("invalid_api_key"));
            }
        }
        let explicit_key = input
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let api_key = match explicit_key {
            Some(key) => key,
            None => {
                let reusable = if same_url {
                    active_jev
                        .map(|current| current.api_key.as_str())
                        .filter(|key| !key.trim().is_empty())
                        .map(str::to_owned)
                } else {
                    None
                };
                match reusable {
                    Some(key) => key,
                    None if !is_typesafe_normalized(&normalized_target) => {
                        CUSTOM_DEFAULT_API_KEY.to_owned()
                    }
                    None => return Err(JevAdminError::BadRequest("api_key_required")),
                }
            }
        };
        if !is_valid_bearer_key(&api_key) {
            return Err(JevAdminError::BadRequest("invalid_api_key"));
        }

        let timeout_ms = match input.timeout_ms {
            Some(ms) => ms,
            None => active_jev.map_or(DEFAULT_JEV_TIMEOUT_MS, |current| current.timeout_ms),
        };
        if !(1..=MAX_JEV_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(JevAdminError::BadRequest("invalid_timeout"));
        }

        let ca_cert_pem = match input.ca_cert_pem {
            None => {
                if same_url {
                    active_jev.and_then(|current| current.ca_cert_pem.clone())
                } else {
                    None
                }
            }
            Some(pem) if pem.trim().is_empty() => None,
            Some(pem) => {
                build_http_client(Some(&pem))
                    .map_err(|_| JevAdminError::BadRequest("invalid_ca_cert"))?;
                Some(pem)
            }
        };

        Ok(ActiveJev {
            url,
            model,
            api_key,
            timeout_ms,
            ca_cert_pem,
        })
    }
}

#[async_trait]
impl DecisionProvider for JevAdmin {
    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let provider = {
            let state = self
                .active
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.provider.clone()
        };
        provider.decide(request).await
    }
}

fn build_baseline(
    config: &DecisionConfig,
    repository: &Arc<dyn DecisionRepository>,
) -> io::Result<ActiveState> {
    match &config.jev {
        Some(jev) => {
            let ca_cert_pem = match &config.jev_ca_cert {
                Some(path) => {
                    let pem = fs::read_to_string(path).map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("failed to read JEV_CA_CERT {}: {error}", path.display()),
                        )
                    })?;
                    build_http_client(Some(&pem)).map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid JEV_CA_CERT {}: {error}", path.display()),
                        )
                    })?;
                    Some(pem)
                }
                None => None,
            };
            let timeout_ms = u64::try_from(jev.timeout.as_millis()).unwrap_or(MAX_JEV_TIMEOUT_MS);
            let active_jev = ActiveJev {
                url: jev.url.clone(),
                model: config.trace.model.clone(),
                api_key: jev.api_key.clone(),
                timeout_ms,
                ca_cert_pem,
            };
            build_jev_state(
                repository,
                &config.trace,
                config.thresholds,
                active_jev,
                "env",
            )
            .map_err(|error| io::Error::other(client_init_message(&error)))
        }
        None if config.provider.eq_ignore_ascii_case("rules") => Ok(ActiveState {
            provider: Arc::new(JevDecisionProvider::rules_only(
                repository.clone(),
                config.trace.clone(),
                config.thresholds,
            )),
            provider_name: "rules".to_owned(),
            model: config.trace.model.clone(),
            jev: None,
            source: "env",
        }),
        None => Ok(ActiveState {
            provider: Arc::new(MockDecisionProvider::new(config)),
            provider_name: "mock".to_owned(),
            model: config.trace.model.clone(),
            jev: None,
            source: "env",
        }),
    }
}

fn build_jev_state(
    repository: &Arc<dyn DecisionRepository>,
    base_trace: &TraceSettings,
    thresholds: Thresholds,
    jev: ActiveJev,
    source: &'static str,
) -> Result<ActiveState, ClientInitError> {
    let client = HttpJevClient::init(&jev.url, jev.api_key.clone(), jev.ca_cert_pem.as_deref())?;
    let mut trace = base_trace.clone();
    trace.model = jev.model.clone();
    let provider: Arc<dyn DecisionProvider> = Arc::new(JevDecisionProvider::new(
        repository.clone(),
        Arc::new(client),
        trace,
        Duration::from_millis(jev.timeout_ms),
        thresholds,
    ));
    Ok(ActiveState {
        provider,
        provider_name: "jev".to_owned(),
        model: jev.model.clone(),
        jev: Some(jev),
        source,
    })
}

fn map_client_init_error(error: ClientInitError) -> JevAdminError {
    match error {
        ClientInitError::InvalidUrl(_) => JevAdminError::BadRequest("invalid_jev_url"),
        ClientInitError::InvalidCaCert(_) => JevAdminError::BadRequest("invalid_ca_cert"),
    }
}

fn client_init_message(error: &ClientInitError) -> &str {
    match error {
        ClientInitError::InvalidUrl(message) | ClientInitError::InvalidCaCert(message) => message,
    }
}

fn load_override(path: &Path, environment: RuntimeEnvironment) -> io::Result<Option<ActiveJev>> {
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("failed to read Jev override {}: {error}", path.display()),
            ));
        }
    };
    let stored: StoredJevOverride = serde_json::from_str(&raw).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt Jev override {}: {error}", path.display()),
        )
    })?;
    validate_stored_override(stored, environment)
        .map(Some)
        .map_err(|reason| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid Jev override {}: {reason}", path.display()),
            )
        })
}

fn validate_stored_override(
    stored: StoredJevOverride,
    environment: RuntimeEnvironment,
) -> Result<ActiveJev, String> {
    if has_control_char(&stored.url) {
        return Err("url contains control character".to_owned());
    }
    let url = stored.url.trim().to_owned();
    if url.is_empty() || normalize_http_url(&url).is_none() {
        return Err(format!("invalid url {url:?}"));
    }
    if environment == RuntimeEnvironment::Production && !secure_enough(&url) {
        return Err(format!(
            "url {url:?} must use https in production, or http to loopback"
        ));
    }
    if has_control_char(&stored.model) || stored.model.trim().is_empty() {
        return Err("invalid model".to_owned());
    }
    let model = stored.model.trim().to_owned();
    if !is_valid_bearer_key(&stored.api_key) {
        return Err("invalid api_key".to_owned());
    }
    let api_key = stored.api_key.trim().to_owned();
    if !(1..=MAX_JEV_TIMEOUT_MS).contains(&stored.timeout_ms) {
        return Err(format!(
            "timeout_ms {} must be between 1 and {MAX_JEV_TIMEOUT_MS}",
            stored.timeout_ms
        ));
    }
    let ca_cert_pem = match stored.ca_cert_pem {
        None => None,
        Some(pem) => {
            build_http_client(Some(&pem))?;
            Some(pem)
        }
    };
    Ok(ActiveJev {
        url,
        model,
        api_key,
        timeout_ms: stored.timeout_ms,
        ca_cert_pem,
    })
}

fn atomic_write_json(path: &Path, stored: &StoredJevOverride) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(stored)
        .map_err(|error| io::Error::other(format!("failed to serialize Jev override: {error}")))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("jev.json");

    let mut last_collision = None;
    for _ in 0..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{file_name}.tmp.{}.{nanos}.{seq}", std::process::id());
        let tmp_path = path.with_file_name(tmp_name);

        let mut file = match create_private_new(&tmp_path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_collision = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Err(error) = write_and_sync(&mut file, &bytes) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error);
        }
        drop(file);
        if let Err(error) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error);
        }
        return Ok(());
    }

    Err(last_collision.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file for Jev override",
        )
    }))
}

fn create_private_new(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn write_and_sync(file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    file.write_all(bytes)?;
    file.sync_all()
}

fn has_control_char(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn is_valid_bearer_key(value: &str) -> bool {
    if has_control_char(value) {
        return false;
    }
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return false;
    }
    reqwest::header::HeaderValue::from_str(&format!("Bearer {trimmed}")).is_ok()
}

fn normalize_http_url(url: &str) -> Option<String> {
    if has_control_char(url) {
        return None;
    }
    let parsed = reqwest::Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.host_str()?;
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    Some(parsed.as_str().trim_end_matches('/').to_owned())
}

fn is_typesafe_url(url: &str) -> bool {
    normalize_http_url(url)
        .as_deref()
        .is_some_and(is_typesafe_normalized)
}

fn is_typesafe_normalized(normalized: &str) -> bool {
    normalized == JEV_DEFAULT_URL
}
