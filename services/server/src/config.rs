//! The company server's settings, read from the environment and checked before anything starts:
//! what is dangerous to leave open is refused here, not discovered at run time.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use withhuman_collector::{CollectorConfig, IpNet, parse_admin_allow};
use withhuman_decision::DecisionConfig;
use withhuman_generator::GeneratorConfig;
use withhuman_local::store::StoreSettings;

const DEFAULT_PUBLIC_ADDR: &str = "0.0.0.0:8080";
const DEFAULT_PG_PORT: u16 = 15432;
/// Where the inner services listen: loopback only, whatever the environment says.
const DECISION_ADDR: &str = "127.0.0.1:8082";
const GENERATOR_ADDR: &str = "127.0.0.1:8081";
const EXT_AUTHZ_ADDR: &str = "127.0.0.1:9000";
/// Who may use the admin API unless `WITHHUMAN_ADMIN_ALLOW_FROM` says otherwise: this machine.
const DEFAULT_ADMIN_ALLOW_FROM: &str = "127.0.0.1,::1";

/// A certificate and its private key, as PEM files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

pub struct ServerConfig {
    pub store: StoreSettings,
    /// The password of `withhuman_viewer`, the one PostgreSQL role the security team's app uses.
    pub viewer_password: String,
    /// Where the Collector listens: the only door for the agents.
    pub public_addr: SocketAddr,
    /// The Collector's certificate; none only when it listens on loopback.
    pub tls: Option<TlsFiles>,
    /// The certificate PostgreSQL serves; none only when it listens on loopback.
    pub pg_tls: Option<TlsFiles>,
    /// Whether agents must present a key: on by default (`on`/`true`/`1`), off with
    /// `WITHHUMAN_REQUIRE_KEY` set to `off`, `false`, or `0`.
    pub require_key: bool,
    /// The addresses that may use the admin API (`WITHHUMAN_ADMIN_ALLOW_FROM`, this machine by
    /// default).
    pub admin_allow: Vec<IpNet>,
}

/// Without the passwords: a config printed in a log or a failed test does not leak them.
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("home", &self.store.home)
            .field("pg_listen", &self.store.listen)
            .field("pg_port", &self.store.port)
            .field("public_addr", &self.public_addr)
            .field("tls", &self.tls)
            .field("pg_tls", &self.pg_tls)
            .field("require_key", &self.require_key)
            .field("admin_allow", &self.admin_allow)
            .finish_non_exhaustive()
    }
}

/// Reads the settings through `get` (the process environment in the binary).
pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<ServerConfig, String> {
    let get = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
    let required = |name: &str| get(name).ok_or_else(|| format!("{name} must be set"));

    let home = PathBuf::from(required("WITHHUMAN_HOME")?);
    let pg_password = required("WITHHUMAN_PG_PASSWORD")?;
    let viewer_password = required("WITHHUMAN_VIEWER_PASSWORD")?;
    required("WITHHUMAN_ADMIN_TOKEN")?;

    let public_addr_value =
        get("WITHHUMAN_PUBLIC_ADDR").unwrap_or_else(|| DEFAULT_PUBLIC_ADDR.into());
    let public_addr: SocketAddr = public_addr_value
        .parse()
        .map_err(|e| format!("invalid WITHHUMAN_PUBLIC_ADDR {public_addr_value:?}: {e}"))?;
    let tls = tls_files(&get, "WITHHUMAN_TLS_CERT", "WITHHUMAN_TLS_KEY")?;
    if tls.is_none() && !public_addr.ip().is_loopback() {
        return Err(format!(
            "WITHHUMAN_TLS_CERT and WITHHUMAN_TLS_KEY must be set: the Collector listens on {public_addr}, \
             beyond this machine"
        ));
    }

    // One address: the restart check compares it with the one the running server was started on.
    let listen = get("WITHHUMAN_PG_LISTEN").unwrap_or_else(|| "127.0.0.1".into());
    let listen_loopback = if listen == "localhost" {
        true
    } else {
        listen
            .parse::<IpAddr>()
            .map_err(|_| {
                format!(
                    "invalid WITHHUMAN_PG_LISTEN {listen:?}: one IP address or localhost, not a list"
                )
            })?
            .is_loopback()
    };
    let pg_tls = tls_files(&get, "WITHHUMAN_PG_TLS_CERT", "WITHHUMAN_PG_TLS_KEY")?;
    if pg_tls.is_none() && !listen_loopback {
        return Err(format!(
            "WITHHUMAN_PG_TLS_CERT and WITHHUMAN_PG_TLS_KEY must be set: PostgreSQL listens on {listen}, \
             beyond this machine"
        ));
    }
    let port = match get("WITHHUMAN_PG_PORT") {
        None => DEFAULT_PG_PORT,
        Some(value) => value
            .trim()
            .parse()
            .map_err(|e| format!("invalid WITHHUMAN_PG_PORT {value:?}: {e}"))?,
    };

    let require_key = match get("WITHHUMAN_REQUIRE_KEY") {
        None => true,
        Some(value) => match value.trim() {
            "on" | "true" | "1" => true,
            "off" | "false" | "0" => false,
            _ => {
                return Err(format!(
                    "invalid WITHHUMAN_REQUIRE_KEY {value:?}: use on/true/1 or off/false/0"
                ));
            }
        },
    };

    // Read as given: an empty value is an error, never "from anywhere".
    let admin_allow_value =
        lookup("WITHHUMAN_ADMIN_ALLOW_FROM").unwrap_or_else(|| DEFAULT_ADMIN_ALLOW_FROM.into());
    let admin_allow = parse_admin_allow(&admin_allow_value)
        .map_err(|e| format!("WITHHUMAN_ADMIN_ALLOW_FROM {admin_allow_value:?} {e}"))?;

    Ok(ServerConfig {
        store: StoreSettings {
            home,
            password: pg_password,
            port,
            listen,
            extra: HashMap::new(),
        },
        viewer_password,
        public_addr,
        tls,
        pg_tls,
        require_key,
        admin_allow,
    })
}

/// A certificate and key named together, or neither.
fn tls_files(
    get: &impl Fn(&str) -> Option<String>,
    cert: &str,
    key: &str,
) -> Result<Option<TlsFiles>, String> {
    match (get(cert), get(key)) {
        (Some(cert), Some(key)) => Ok(Some(TlsFiles {
            cert: cert.into(),
            key: key.into(),
        })),
        (None, None) => Ok(None),
        _ => Err(format!("{cert} and {key} must be set together")),
    }
}

/// Puts the server's own addresses, URLs and token into the three services' settings, over
/// whatever the environment gave them: the inner services only listen on loopback and take
/// nothing but the internal token, the Collector's extAuthz port (plaintext, for a gateway this
/// server does not run) is pinned to loopback too, and the Collector has no shared state.
pub fn apply(
    config: &ServerConfig,
    decision: &mut DecisionConfig,
    generator: &mut GeneratorConfig,
    collector: &mut CollectorConfig,
    token: &str,
) {
    decision.bind_address = DECISION_ADDR.parse().expect("loopback address is valid");
    decision.jev_override_path = Some(config.store.home.join("jev.json"));
    generator.bind_address = GENERATOR_ADDR.parse().expect("loopback address is valid");
    generator.decision_url = format!("http://{DECISION_ADDR}");
    collector.bind_address = config.public_addr;
    collector.ext_authz_address = EXT_AUTHZ_ADDR.parse().expect("loopback address is valid");
    collector.generator_url = format!("http://{GENERATOR_ADDR}");
    collector.decision_url = Some(format!("http://{DECISION_ADDR}"));
    collector.redis_url = None;
    collector.require_key = config.require_key;
    collector.admin_allow = Some(config.admin_allow.clone());
    collector.tls = config
        .tls
        .as_ref()
        .map(|tls| (tls.cert.clone(), tls.key.clone()));
    decision.internal_token = Some(token.to_owned());
    generator.internal_token = Some(token.to_owned());
    collector.internal_token = Some(token.to_owned());
}

#[cfg(test)]
mod tests {
    use withhuman_common::profile::Profile;

    use super::*;

    const REQUIRED: [(&str, &str); 4] = [
        ("WITHHUMAN_HOME", "/srv/withhuman"),
        ("WITHHUMAN_PG_PASSWORD", "pg-secret"),
        ("WITHHUMAN_VIEWER_PASSWORD", "viewer-secret"),
        ("WITHHUMAN_ADMIN_TOKEN", "admin-secret"),
    ];

    /// The four required variables with their defaults, `extra` over them.
    fn env(extra: &[(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        let mut vars: HashMap<&str, &str> = REQUIRED.into_iter().collect();
        vars.extend(extra.iter().copied());
        move |name| vars.get(name).map(|value| (*value).to_owned())
    }

    fn without(name: &'static str) -> impl Fn(&str) -> Option<String> {
        let vars: HashMap<&str, &str> = REQUIRED.into_iter().filter(|(n, _)| *n != name).collect();
        move |name| vars.get(name).map(|value| (*value).to_owned())
    }

    /// The services' settings at addresses beyond loopback, with the server's `apply` over them.
    fn applied(
        extra: &[(&'static str, &'static str)],
    ) -> (DecisionConfig, GeneratorConfig, CollectorConfig) {
        let mut vars = vec![("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080")];
        vars.extend(extra.iter().copied());
        let config = from_lookup(env(&vars)).unwrap();
        let open = |addr: &str| addr.parse::<SocketAddr>().unwrap();
        let mut decision = DecisionConfig::from_env_as(Profile::Enterprise).unwrap();
        decision.bind_address = open("0.0.0.0:8082");
        let mut generator = GeneratorConfig::from_env_as(Profile::Enterprise).unwrap();
        generator.bind_address = open("0.0.0.0:8081");
        generator.decision_url = "http://decision.example:8082".into();
        let mut collector = CollectorConfig {
            bind_address: open("0.0.0.0:8083"),
            ext_authz_address: open("0.0.0.0:9000"),
            generator_url: "http://generator.example:8081".into(),
            redis_url: Some("redis://cache.example".into()),
            ..CollectorConfig::default()
        };
        apply(
            &config,
            &mut decision,
            &mut generator,
            &mut collector,
            "inner",
        );
        (decision, generator, collector)
    }

    #[test]
    fn a_remote_store_needs_its_certificate() {
        let e = from_lookup(env(&[
            ("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080"),
            ("WITHHUMAN_PG_LISTEN", "0.0.0.0"),
        ]))
        .unwrap_err();
        assert!(e.contains("WITHHUMAN_PG_TLS_CERT"));
    }

    #[test]
    fn a_public_collector_needs_its_certificate() {
        let e = from_lookup(env(&[])).unwrap_err(); // 0.0.0.0:8080 by default, no certificate
        assert!(e.contains("WITHHUMAN_TLS_CERT"));
        assert!(from_lookup(env(&[("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080")])).is_ok());
    }

    #[test]
    fn the_admin_token_and_viewer_password_are_required() {
        for name in [
            "WITHHUMAN_ADMIN_TOKEN",
            "WITHHUMAN_VIEWER_PASSWORD",
            "WITHHUMAN_PG_PASSWORD",
            "WITHHUMAN_HOME",
        ] {
            assert!(from_lookup(without(name)).unwrap_err().contains(name));
        }
    }

    #[test]
    fn the_inner_services_stay_on_loopback() {
        let (d, g, c) = applied(&[]);
        assert_eq!(d.bind_address.to_string(), "127.0.0.1:8082");
        assert_eq!(
            d.jev_override_path,
            Some(PathBuf::from("/srv/withhuman").join("jev.json"))
        );
        assert_eq!(g.bind_address.to_string(), "127.0.0.1:8081");
        assert_eq!(g.decision_url, "http://127.0.0.1:8082");
        assert_eq!(c.generator_url, "http://127.0.0.1:8081");
        assert_eq!(c.decision_url.as_deref(), Some("http://127.0.0.1:8082"));
        assert_eq!(c.bind_address.to_string(), "127.0.0.1:8080");
        assert!(c.ext_authz_address.ip().is_loopback());
        assert!(c.redis_url.is_none() && c.require_key);
        assert!(c.tls.is_none());
        for token in [&d.internal_token, &g.internal_token, &c.internal_token] {
            assert_eq!(token.as_deref(), Some("inner"));
        }
    }

    #[test]
    fn the_collector_serves_the_certificate_it_is_given() {
        let c = applied(&[
            ("WITHHUMAN_TLS_CERT", "/etc/cert.pem"),
            ("WITHHUMAN_TLS_KEY", "/etc/key.pem"),
        ])
        .2;
        assert_eq!(c.tls, Some(("/etc/cert.pem".into(), "/etc/key.pem".into())));
    }

    #[test]
    fn keys_are_required_unless_switched_off_by_name() {
        assert!(applied(&[]).2.require_key);
        for on in ["", "on", "true", "1"] {
            assert!(
                applied(&[("WITHHUMAN_REQUIRE_KEY", on)]).2.require_key,
                "{on:?}"
            );
        }
        for off in ["off", "false", "0"] {
            assert!(
                !applied(&[("WITHHUMAN_REQUIRE_KEY", off)]).2.require_key,
                "{off:?}"
            );
        }
        for invalid in ["no", "maybe", "yes"] {
            let e = from_lookup(env(&[
                ("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080"),
                ("WITHHUMAN_REQUIRE_KEY", invalid),
            ]))
            .unwrap_err();
            assert!(e.contains("WITHHUMAN_REQUIRE_KEY"), "{invalid:?}: {e}");
        }
    }

    #[test]
    fn the_store_listens_on_one_address() {
        for list in ["127.0.0.1,10.0.0.5", "127.0.0.1 10.0.0.5", "*"] {
            let e = from_lookup(env(&[
                ("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080"),
                ("WITHHUMAN_PG_LISTEN", list),
            ]))
            .unwrap_err();
            assert!(e.contains("WITHHUMAN_PG_LISTEN"), "{list}: {e}");
        }
        let ok = from_lookup(env(&[
            ("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080"),
            ("WITHHUMAN_PG_LISTEN", "localhost"),
        ]))
        .unwrap();
        assert_eq!(ok.store.listen, "localhost");
        assert_eq!(ok.store.port, 15432);
    }

    #[test]
    fn the_admin_api_is_for_this_machine_unless_told_otherwise() {
        let c = applied(&[]).2;
        let allow: Vec<String> = c
            .admin_allow
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(allow, ["127.0.0.1/32", "::1/128"]);

        let c = applied(&[(
            "WITHHUMAN_ADMIN_ALLOW_FROM",
            "10.0.0.5, 192.168.10.0/24,fd00::/8",
        )])
        .2;
        let allow: Vec<String> = c
            .admin_allow
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(allow, ["10.0.0.5/32", "192.168.10.0/24", "fd00::/8"]);
    }

    #[test]
    fn an_empty_or_invalid_admin_allowlist_stops_the_start() {
        for value in ["", " ", ",", "10.0.0.0/33", "anywhere", "10.0.0.5;10.0.0.6"] {
            let e = from_lookup(env(&[
                ("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080"),
                ("WITHHUMAN_ADMIN_ALLOW_FROM", value),
            ]))
            .unwrap_err();
            assert!(e.contains("WITHHUMAN_ADMIN_ALLOW_FROM"), "{value:?}: {e}");
        }
    }

    #[test]
    fn a_certificate_comes_with_its_key() {
        let e = from_lookup(env(&[
            ("WITHHUMAN_PUBLIC_ADDR", "127.0.0.1:8080"),
            ("WITHHUMAN_TLS_CERT", "/etc/cert.pem"),
        ]))
        .unwrap_err();
        assert!(e.contains("WITHHUMAN_TLS_KEY"));
        let ok = from_lookup(env(&[
            ("WITHHUMAN_TLS_CERT", "/etc/cert.pem"),
            ("WITHHUMAN_TLS_KEY", "/etc/key.pem"),
        ]))
        .unwrap();
        assert_eq!(ok.tls.unwrap().cert, PathBuf::from("/etc/cert.pem"));
    }
}
