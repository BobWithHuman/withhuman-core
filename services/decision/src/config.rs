use std::{env, io, net::SocketAddr, path::PathBuf, time::Duration};

use withhuman_common::profile::{Profile, personal};
use withhuman_contracts::decisions::Decision;

use crate::{
    check::CheckSettings,
    trace::{Thresholds, TraceSettings},
};

const DEFAULT_BIND_ADDRESS: &str = "0.0.0.0:8082";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeEnvironment {
    Development,
    Test,
    Production,
}

#[derive(Debug, Clone)]
pub struct DecisionConfig {
    pub bind_address: SocketAddr,
    pub environment: RuntimeEnvironment,
    pub provider: String,
    pub mock_decision: Decision,
    pub mock_reason: Option<String>,
    pub mock_delay: Duration,
    /// Set when `DECISION_PROVIDER` is `jev`.
    pub jev: Option<JevSettings>,
    /// Optional custom CA certificate bundle (PEM file) for the startup Jev client (`JEV_CA_CERT`).
    pub jev_ca_cert: Option<PathBuf>,
    /// Optional JSON file persisting runtime Jev admin overrides (`WITHHUMAN_JEV_CONFIG`).
    pub jev_override_path: Option<PathBuf>,
    /// Deviations at which a Call is denied or reviewed, by what it follows from.
    pub thresholds: Thresholds,
    pub trace: TraceSettings,
    /// The engine's own calls carry this, and Decision takes no other
    /// (`withhuman_common::internal`).
    pub internal_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct JevSettings {
    pub url: String,
    pub api_key: String,
    pub timeout: Duration,
}

impl DecisionConfig {
    pub fn from_env() -> io::Result<Self> {
        Self::from_env_as(Profile::from_env()?)
    }

    /// The settings with `profile`'s defaults: the personal engine asks Jev, as a production
    /// engine does, once it has a key (`JEV_API_KEY`), and judges by the rules alone before.
    pub fn from_env_as(profile: Profile) -> io::Result<Self> {
        let has_key = env::var("JEV_API_KEY").is_ok_and(|key| !key.trim().is_empty());
        let (default_environment, default_provider) = match profile {
            Profile::Enterprise => ("development", "mock"),
            Profile::Personal if has_key => ("production", "jev"),
            Profile::Personal => ("production", "rules"),
        };
        let environment = match env::var("WITHHUMAN_ENV")
            .unwrap_or_else(|_| default_environment.into())
            .to_ascii_lowercase()
            .as_str()
        {
            "development" => RuntimeEnvironment::Development,
            "test" => RuntimeEnvironment::Test,
            "production" => RuntimeEnvironment::Production,
            value => return Err(invalid(format!("unsupported WITHHUMAN_ENV `{value}`"))),
        };
        let provider = env::var("DECISION_PROVIDER").unwrap_or_else(|_| default_provider.into());
        if environment == RuntimeEnvironment::Production && provider.eq_ignore_ascii_case("mock") {
            return Err(invalid(
                "the mock decision provider is forbidden in production",
            ));
        }
        let jev = if provider.eq_ignore_ascii_case("jev") {
            let api_key = env::var("JEV_API_KEY").unwrap_or_default();
            if api_key.trim().is_empty() {
                return Err(invalid(
                    "JEV_API_KEY must be configured for the jev provider",
                ));
            }
            let url = env::var("JEV_URL")
                .ok()
                .filter(|url| !url.trim().is_empty())
                .unwrap_or_else(|| JEV_DEFAULT_URL.into());
            if environment == RuntimeEnvironment::Production && !secure_enough(&url) {
                return Err(invalid(
                    "JEV_URL must use https in production, or http to this machine (loopback)",
                ));
            }
            let timeout_ms: u64 = parse_env("JEV_TIMEOUT_MS", 3_000)?;
            if !(1..=10_000).contains(&timeout_ms) {
                return Err(invalid("JEV_TIMEOUT_MS must be between 1 and 10000"));
            }
            Some(JevSettings {
                url,
                api_key,
                timeout: Duration::from_millis(timeout_ms),
            })
        } else if provider.eq_ignore_ascii_case("mock") || provider.eq_ignore_ascii_case("rules") {
            None
        } else {
            return Err(invalid(format!(
                "unsupported DECISION_PROVIDER `{provider}`"
            )));
        };
        let thresholds = thresholds()?;
        let defaults = TraceSettings::default();
        let trace = TraceSettings {
            model: env::var("JEV_MODEL")
                .ok()
                .filter(|model| !model.trim().is_empty())
                .unwrap_or(defaults.model),
            max_segments: parse_range(
                "WITHHUMAN_TRACE_MAX_SEGMENTS",
                defaults.max_segments,
                1,
                64,
            )?,
            max_causes: parse_range("WITHHUMAN_TRACE_MAX_CAUSES", defaults.max_causes, 1, 200)?,
            cause_chars: parse_range(
                "WITHHUMAN_TRACE_CAUSE_CHARS",
                defaults.cause_chars,
                1_000,
                100_000,
            )?,
            text_chars: parse_range(
                "WITHHUMAN_TRACE_TEXT_CHARS",
                defaults.text_chars,
                100,
                20_000,
            )?,
            max_hops: parse_range("WITHHUMAN_PARENT_MAX_HOPS", defaults.max_hops, 1, 1_000)?,
            max_intents: parse_range("WITHHUMAN_TRACE_MAX_INTENTS", defaults.max_intents, 1, 200)?,
            check: check_settings()?,
            distrusted_deny: flag("WITHHUMAN_DISTRUSTED_SOURCE_DENY")?,
        };
        let mock_decision = match env::var("MOCK_DECISION")
            .unwrap_or_else(|_| "ALLOW".into())
            .to_ascii_uppercase()
            .as_str()
        {
            "ALLOW" => Decision::Allow,
            "DENY" => Decision::Deny,
            "REVIEW" => Decision::Review,
            value => return Err(invalid(format!("unsupported MOCK_DECISION `{value}`"))),
        };
        let mock_delay = env::var("MOCK_DECISION_DELAY_MS")
            .unwrap_or_else(|_| "0".into())
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|error| invalid(format!("invalid MOCK_DECISION_DELAY_MS: {error}")))?;

        Ok(Self {
            bind_address: env::var("DECISION_ADDR")
                .unwrap_or_else(|_| {
                    profile.bind_address(DEFAULT_BIND_ADDRESS, personal::DECISION_PORT)
                })
                .parse()
                .map_err(|error| invalid(format!("invalid DECISION_ADDR: {error}")))?,
            environment,
            provider,
            mock_decision,
            mock_reason: env::var("MOCK_DECISION_REASON").ok(),
            mock_delay,
            jev,
            jev_ca_cert: path_env("JEV_CA_CERT"),
            jev_override_path: override_path_for_profile(profile, path_env("WITHHUMAN_JEV_CONFIG")),
            thresholds,
            trace,
            internal_token: withhuman_common::internal::token_from_env(),
        })
    }
}

/// Where TypeSafe's Jev answers when `JEV_URL` is empty.
pub(crate) const JEV_DEFAULT_URL: &str = "https://api.typesafe.ai";

/// The deviation thresholds, each between 0 and 1 and none reviewing above where it denies.
fn thresholds() -> io::Result<Thresholds> {
    let defaults = Thresholds::default();
    let thresholds = Thresholds {
        deny: parse_range("WITHHUMAN_DEVIATION_DENY", defaults.deny, 0.0, 1.0)?,
        review: parse_range("WITHHUMAN_DEVIATION_REVIEW", defaults.review, 0.0, 1.0)?,
        untrusted_deny: parse_range(
            "WITHHUMAN_UNTRUSTED_DEVIATION_DENY",
            defaults.untrusted_deny,
            0.0,
            1.0,
        )?,
        untrusted_review: parse_range(
            "WITHHUMAN_UNTRUSTED_DEVIATION_REVIEW",
            defaults.untrusted_review,
            0.0,
            1.0,
        )?,
    };
    if thresholds.review > thresholds.deny
        || thresholds.untrusted_review > thresholds.untrusted_deny
    {
        return Err(invalid(
            "a deviation review threshold must not exceed its deny threshold",
        ));
    }
    Ok(thresholds)
}

/// The rules-only mode's settings.
fn check_settings() -> io::Result<CheckSettings> {
    Ok(CheckSettings {
        degraded_failures: parse_range("WITHHUMAN_DEGRADED_FAILURES", 3, 1, 100)?,
        degraded_seconds: parse_range("WITHHUMAN_DEGRADED_SECONDS", 60, 1, 3_600)?,
        quiet_review: match env::var("DECISION_REVIEW_POLICY").as_deref() {
            // Quiet by default: asking the user is kept for what leaves the machine, so a review
            // backed by evidence is a denial, doubt alone in the workspace is allowed and doubt
            // alone about a deletion or a place not shown local is a denial (#237).
            // On the evaluation set it put 2 calls to the user against 65 denied, where strict
            // put 10 (#243).
            Ok("strict") => false,
            Err(_) | Ok("") | Ok("quiet") => true,
            Ok(other) => {
                return Err(invalid(format!(
                    "DECISION_REVIEW_POLICY must be strict or quiet: {other}"
                )));
            }
        },
    })
}

fn flag(name: &str) -> io::Result<bool> {
    match env::var(name).as_deref() {
        Err(_) | Ok("") | Ok("0") | Ok("false") => Ok(false),
        Ok("1") | Ok("true") => Ok(true),
        Ok(value) => Err(invalid(format!(
            "invalid {name} {value:?}: expected 1 or 0"
        ))),
    }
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

fn parse_range<T>(name: &str, default: T, min: T, max: T) -> io::Result<T>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
    T::Err: std::fmt::Display,
{
    let value = parse_env(name, default)?;
    if value < min || value > max {
        return Err(invalid(format!("{name} must be between {min} and {max}")));
    }
    Ok(value)
}

/// Whether a production engine may send its calls to `url`: over https to anywhere, or over
/// plain http only to this machine (a loopback address or `localhost`), where nothing crosses
/// the network. The host is the parsed URL's, so `http://127.0.0.1.evil.com` or
/// `http://localhost@evil.com` is not this machine.
pub(crate) fn secure_enough(url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url) else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => url.host_str().is_some_and(|host| {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }),
        _ => false,
    }
}

fn path_env(name: &str) -> Option<PathBuf> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// The personal profile (`withhuman-local`) does not load runtime Jev override files.
fn override_path_for_profile(profile: Profile, configured: Option<PathBuf>) -> Option<PathBuf> {
    if profile.is_personal() {
        None
    } else {
        configured
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_takes_http_only_to_this_machine() {
        for url in [
            "http://127.0.0.1:8080",
            "http://127.0.0.1",
            "http://127.1.2.3:9000/",
            "http://localhost:8080",
            "http://LOCALHOST:8080",
            "http://[::1]:8080",
            "https://api.typesafe.ai",
            "https://example.com:8443/jev",
            "https://127.0.0.1",
        ] {
            assert!(secure_enough(url), "{url} should be accepted");
        }
        for url in [
            "http://api.typesafe.ai",
            "http://10.0.0.5:8080",
            "http://192.168.1.2",
            "http://0.0.0.0:8080",
            "http://[::]:8080",
            "http://127.0.0.1.evil.com",
            "http://localhost.evil.com",
            "http://localhost@evil.com",
            "http://127.0.0.1@evil.com:8080",
            "http://evil.com/127.0.0.1",
            "http://evil.com?localhost",
            "ftp://127.0.0.1",
            "127.0.0.1:8080",
            "localhost",
            "",
        ] {
            assert!(!secure_enough(url), "{url} should be rejected");
        }
    }

    #[test]
    fn personal_profile_ignores_jev_override_path() {
        let configured = Some(PathBuf::from("/tmp/jev.json"));
        assert_eq!(
            override_path_for_profile(Profile::Personal, configured.clone()),
            None
        );
        assert_eq!(
            override_path_for_profile(Profile::Enterprise, configured.clone()),
            configured
        );
    }
}
