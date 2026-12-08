use std::{env, io, net::SocketAddr, time::Duration};

use ipnet::IpNet;
use withhuman_common::profile::{Profile, personal};
use withhuman_contracts::events::EnforcementMode;

const DEFAULT_BIND_ADDRESS: &str = "0.0.0.0:8080";
const DEFAULT_EXT_AUTHZ_ADDRESS: &str = "0.0.0.0:9000";
const DEFAULT_GENERATOR_URL: &str = "http://generator:8081";

/// What a Call gets when the engine gave no judgment (an error or no answer in time). Closed,
/// a deny, unless `WITHHUMAN_ON_FAILURE=open`: with no judgment there is nothing to allow the
/// Call on, and an engine that merely fails must not lift every control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    Open,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewPolicy {
    Deny,
    Ask,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorConfig {
    /// The product this Collector runs as (`WITHHUMAN_PROFILE`).
    pub profile: Profile,
    /// Carried on its calls to the Generator (`withhuman_common::internal`).
    pub internal_token: Option<String>,
    pub bind_address: SocketAddr,
    pub ext_authz_address: SocketAddr,
    pub generator_url: String,
    /// Decision service base URL for runtime Jev administration (`/v1/admin/jev`); disabled when
    /// unset.
    pub decision_url: Option<String>,
    pub decision_budget: Duration,
    pub enforcement_mode: EnforcementMode,
    pub failure_policy: FailurePolicy,
    pub review_policy: ReviewPolicy,
    pub enforce_mcp_at_hook: bool,
    pub watch_paths: Vec<String>,
    pub verdict_capacity: usize,
    /// Shared state for running several replicas; in-process state when unset.
    pub redis_url: Option<String>,
    pub verdict_ttl: Duration,
    /// Inactivity after which a session's shared state expires. A session that resumes later
    /// restarts its orders at 1, so keep this longer than any session pause.
    pub session_ttl: Duration,
    /// Ask the model to state the inferred user intent first; the line is hidden from the user
    /// and stored by the Generator.
    pub intent_capture: bool,
    /// How long a Call made before the turn's intent arrived waits for it. Claude Code delivers
    /// a reply's text a moment after the tool calls that follow it.
    pub intent_wait: Duration,
    /// Commands, besides the built-in list, whose output comes from the network.
    pub network_commands: Vec<String>,
    /// Hooks must carry a valid WithHuman key: without one a PreToolUse is denied and any other
    /// Hook refused (401). Off, a Hook without a key is taken as before, without a user.
    pub require_key: bool,
    /// The token of the administration API (`/v1/admin`); the API is off without one.
    pub admin_token: Option<String>,
    /// Who may reach the administration API: requests to `/v1/admin/...` from any other address
    /// get the answer of a disabled API (404). Any address when unset (`WITHHUMAN_ADMIN_ALLOW_FROM`,
    /// see [`crate::parse_admin_allow`]); the company server always sets it.
    pub admin_allow: Option<Vec<IpNet>>,
    /// How long a key's verification is reused before the Generator is asked again; a revoked
    /// key stops working within this time.
    pub key_cache: Duration,
    /// Certificate and private key (PEM files): the HTTP API is served over TLS when set. Not
    /// read from the environment; the company server sets it.
    pub tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            profile: Profile::Enterprise,
            internal_token: None,
            bind_address: DEFAULT_BIND_ADDRESS
                .parse()
                .expect("default address is valid"),
            ext_authz_address: DEFAULT_EXT_AUTHZ_ADDRESS
                .parse()
                .expect("default extAuthz address is valid"),
            generator_url: DEFAULT_GENERATOR_URL.to_owned(),
            decision_url: None,
            decision_budget: Duration::from_millis(4_200),
            enforcement_mode: EnforcementMode::Enforce,
            failure_policy: FailurePolicy::Closed,
            review_policy: ReviewPolicy::Deny,
            enforce_mcp_at_hook: false,
            watch_paths: Vec::new(),
            verdict_capacity: 10_000,
            redis_url: None,
            verdict_ttl: Duration::from_secs(300),
            session_ttl: Duration::from_secs(604_800),
            intent_capture: true,
            intent_wait: Duration::from_millis(3_000),
            network_commands: Vec::new(),
            require_key: false,
            admin_token: None,
            admin_allow: None,
            key_cache: Duration::from_millis(5_000),
            tls: None,
        }
    }
}

impl CollectorConfig {
    pub fn from_env() -> io::Result<Self> {
        Self::from_env_as(Profile::from_env()?)
    }

    /// The settings with `profile`'s defaults. The personal engine watches by default (`shadow`;
    /// `record` and `enforce` as `WITHHUMAN_MODE` says, `enforce` denying at the hook as there is no
    /// gateway), checks MCP at the hook, and has no
    /// shared state, key check or administration API: `REDIS_URL`, `WITHHUMAN_REQUIRE_KEY`,
    /// `WITHHUMAN_ADMIN_TOKEN` and `WITHHUMAN_ADMIN_ALLOW_FROM` are not read.
    pub fn from_env_as(profile: Profile) -> io::Result<Self> {
        let personal = profile.is_personal();
        let value = env::var("COLLECTOR_ADDR").unwrap_or_else(|_| {
            profile.bind_address(DEFAULT_BIND_ADDRESS, personal::COLLECTOR_PORT)
        });
        let bind_address = value.parse().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid COLLECTOR_ADDR {value:?}: {error}"),
            )
        })?;
        let ext_authz_value = env::var("COLLECTOR_EXT_AUTHZ_ADDR").unwrap_or_else(|_| {
            profile.bind_address(DEFAULT_EXT_AUTHZ_ADDRESS, personal::EXT_AUTHZ_PORT)
        });
        let ext_authz_address = ext_authz_value.parse().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid COLLECTOR_EXT_AUTHZ_ADDR {ext_authz_value:?}: {error}"),
            )
        })?;

        let decision_budget =
            Duration::from_millis(parse_env("WITHHUMAN_DECISION_TIMEOUT_MS", 4_200)?);
        let verdict_capacity = parse_env("WITHHUMAN_VERDICT_CAPACITY", 10_000)?;
        if verdict_capacity == 0 {
            return Err(invalid(
                "WITHHUMAN_VERDICT_CAPACITY must be greater than zero",
            ));
        }

        // AgentGateway reads a verdict seconds after the Hook stores it; one kept longer
        // only risks being used for a Call it no longer fits.
        let verdict_ttl = parse_env("WITHHUMAN_VERDICT_TTL_SECS", 300)?;
        if verdict_ttl == 0 {
            return Err(invalid(
                "WITHHUMAN_VERDICT_TTL_SECS must be greater than zero",
            ));
        }
        let session_ttl = parse_env("WITHHUMAN_SESSION_TTL_SECS", 604_800)?;
        if session_ttl == 0 {
            return Err(invalid(
                "WITHHUMAN_SESSION_TTL_SECS must be greater than zero",
            ));
        }

        let intent_wait = Duration::from_millis(parse_env("WITHHUMAN_INTENT_WAIT_MS", 3_000)?);

        // Set but empty is refused: it must not read as "from anywhere".
        let admin_allow = match env::var("WITHHUMAN_ADMIN_ALLOW_FROM") {
            Ok(value) if !personal => Some(
                crate::parse_admin_allow(&value)
                    .map_err(|e| invalid(format!("WITHHUMAN_ADMIN_ALLOW_FROM {e}")))?,
            ),
            _ => None,
        };

        let default_mode = if personal {
            EnforcementMode::Shadow
        } else {
            EnforcementMode::Enforce
        };
        let enforcement_mode = match_env("WITHHUMAN_MODE", default_mode, |value| match value {
            "record" => Some(EnforcementMode::Record),
            "shadow" => Some(EnforcementMode::Shadow),
            "enforce" => Some(EnforcementMode::Enforce),
            _ => None,
        })?;

        Ok(Self {
            profile,
            internal_token: withhuman_common::internal::token_from_env(),
            bind_address,
            ext_authz_address,
            generator_url: env::var("GENERATOR_URL").unwrap_or_else(|_| {
                profile.service_url(DEFAULT_GENERATOR_URL, personal::GENERATOR_PORT)
            }),
            decision_url: env::var("DECISION_URL")
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty() && !personal),
            decision_budget,
            enforcement_mode,
            failure_policy: match_env("WITHHUMAN_ON_FAILURE", FailurePolicy::Closed, |value| {
                match value {
                    "open" => Some(FailurePolicy::Open),
                    "closed" => Some(FailurePolicy::Closed),
                    _ => None,
                }
            })?,
            review_policy: match_env("WITHHUMAN_ASK", ReviewPolicy::Deny, |value| match value {
                "deny" => Some(ReviewPolicy::Deny),
                "ask" => Some(ReviewPolicy::Ask),
                _ => None,
            })?,
            enforce_mcp_at_hook: mcp_at_hook(
                personal,
                env::var("WITHHUMAN_MCP_ENFORCE").ok().as_deref(),
            ),
            watch_paths: list_env("WITHHUMAN_WATCH_PATHS"),
            verdict_capacity,
            redis_url: env::var("REDIS_URL")
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty() && !personal),
            verdict_ttl: Duration::from_secs(verdict_ttl),
            session_ttl: Duration::from_secs(session_ttl),
            intent_capture: match_env("WITHHUMAN_INTENT_CAPTURE", true, |value| match value {
                "on" => Some(true),
                "off" => Some(false),
                _ => None,
            })?,
            intent_wait,
            network_commands: list_env("WITHHUMAN_EXTERNAL_COMMANDS"),
            require_key: !personal
                && match_env("WITHHUMAN_REQUIRE_KEY", false, |value| match value {
                    "on" | "true" | "1" => Some(true),
                    "off" | "false" | "0" | "" => Some(false),
                    _ => None,
                })?,
            admin_token: env::var("WITHHUMAN_ADMIN_TOKEN")
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty() && !personal),
            admin_allow,
            key_cache: Duration::from_millis(parse_env("WITHHUMAN_KEY_CACHE_MS", 5_000)?),
            tls: None,
        })
    }
}

/// A comma-separated list; empty when unset.
fn list_env(name: &str) -> Vec<String> {
    env::var(name)
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_env<T>(name: &str, default: T) -> io::Result<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|error| invalid(format!("invalid {name} {value:?}: {error}"))),
        Err(_) => Ok(default),
    }
}

fn match_env<T>(name: &str, default: T, parse: impl FnOnce(&str) -> Option<T>) -> io::Result<T> {
    match env::var(name) {
        Ok(value) => parse(&value).ok_or_else(|| invalid(format!("invalid {name} {value:?}"))),
        Err(_) => Ok(default),
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// Whether the Hook enforces MCP verdicts itself rather than leaving them to AgentGateway
/// (`WITHHUMAN_MCP_ENFORCE=hook`). The personal engine has no gateway: its Hook always does, or a
/// denied MCP call would run once its verdict is stored.
fn mcp_at_hook(personal: bool, setting: Option<&str>) -> bool {
    personal || setting == Some("hook")
}

#[cfg(test)]
mod tests {
    use super::mcp_at_hook;

    #[test]
    fn the_personal_engine_enforces_mcp_at_the_hook_whatever_the_setting() {
        for setting in [None, Some("hook"), Some("gateway"), Some("")] {
            assert!(mcp_at_hook(true, setting), "{setting:?}");
        }
        assert!(mcp_at_hook(false, Some("hook")));
        assert!(!mcp_at_hook(false, Some("gateway")));
        assert!(!mcp_at_hook(false, None));
    }
}
