//! `withhuman-local`: the personal engine (`WITHHUMAN_PROFILE=personal` throughout). Decision,
//! Generator and Collector run in this one process, on a PostgreSQL this binary installs and
//! runs in `WITHHUMAN_HOME`; there is no gateway and no Redis. The personal app starts it (with
//! launchd on a Mac) and hands it its secrets:
//!
//! - `WITHHUMAN_HOME`: the engine's folder, PostgreSQL's installation (`postgresql/`) and data
//!   (`pg/`) in it;
//! - `WITHHUMAN_PG_PASSWORD`: the database's own login, set on the first run;
//! - `WITHHUMAN_VIEWER_PASSWORD`: the app's read-only login (`withhuman_viewer`);
//! - `JEV_API_KEY`, and `JEV_MODEL` / `JEV_URL` when not the defaults.
//!
//! The ports are `withhuman_common::profile::personal`'s; a second engine beside one moves them
//! with the services' own `*_ADDR` and `*_URL` variables and `WITHHUMAN_PG_PORT`. It stops on SIGTERM or Ctrl-C, and
//! exits non-zero when a part of it fails, for launchd to start it again.

use std::{collections::HashMap, env, io, path::PathBuf};

use tokio::sync::watch;
use withhuman_collector::CollectorConfig;
use withhuman_common::{
    graph_store::PostgresSettings,
    profile::{Profile, personal},
};
use withhuman_decision::DecisionConfig;
use withhuman_generator::GeneratorConfig;
use withhuman_local::{
    parts::{internal_token, run_services},
    store::{DATABASE, StoreSettings, start_store},
};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("withhuman-local: {error}");
        std::process::exit(1);
    }
}

async fn run() -> io::Result<()> {
    let profile = Profile::Personal;
    // Every setting first, so a wrong one stops the engine before anything starts.
    let home = PathBuf::from(required("WITHHUMAN_HOME")?);
    let pg_password = required("WITHHUMAN_PG_PASSWORD")?;
    let viewer_password = env::var("WITHHUMAN_VIEWER_PASSWORD")
        .ok()
        .filter(|password| !password.is_empty());
    let mut decision = DecisionConfig::from_env_as(profile)?;
    let mut generator = GeneratorConfig::from_env_as(profile)?;
    let mut collector = CollectorConfig::from_env_as(profile)?;
    // The services take only each other's calls: another user of this machine reaches their
    // ports, and the Generator's routes change the record. A token new at each start.
    let token = Some(internal_token()?);
    decision.internal_token.clone_from(&token);
    generator.internal_token.clone_from(&token);
    collector.internal_token = token;
    let pg_port = match env::var("WITHHUMAN_PG_PORT") {
        Ok(port) => port.parse().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid WITHHUMAN_PG_PORT {port:?}: {error}"),
            )
        })?,
        Err(_) => personal::POSTGRES_PORT,
    };

    let pg = start_store(&StoreSettings {
        home,
        password: pg_password.clone(),
        port: pg_port,
        listen: "127.0.0.1".into(),
        extra: HashMap::new(),
    })
    .await?;
    eprintln!("withhuman-local: PostgreSQL on {pg_port}");
    let settings = PostgresSettings {
        database_url: format!("postgres://postgres:{pg_password}@127.0.0.1:{pg_port}/{DATABASE}"),
        pool_size: personal::POOL_SIZE,
    };

    let (stop, stopped) = watch::channel(false);
    let outcome = run_services(
        decision,
        generator,
        collector,
        settings,
        viewer_password,
        stopped,
        "withhuman-local",
    )
    .await;
    let _ = stop.send(true);
    // Stopped here, its drop finds nothing more to stop.
    if let Err(error) = pg.stop().await {
        eprintln!("withhuman-local: PostgreSQL did not stop cleanly: {error}");
    }
    outcome
}

fn required(name: &str) -> io::Result<String> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{name} must be set")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_personal_engine_listens_on_this_machine_and_stops_nothing() {
        let collector = CollectorConfig::from_env_as(Profile::Personal).unwrap();
        assert_eq!(collector.bind_address.to_string(), "127.0.0.1:47380");
        assert_eq!(collector.generator_url, "http://127.0.0.1:47381");
        assert_ne!(
            collector.enforcement_mode,
            withhuman_collector::CollectorConfig::default().enforcement_mode
        );
        assert!(collector.enforce_mcp_at_hook);
        assert!(collector.redis_url.is_none());
        assert!(collector.admin_token.is_none());
        assert!(!collector.require_key);
        let generator = GeneratorConfig::from_env_as(Profile::Personal).unwrap();
        assert_eq!(generator.bind_address.to_string(), "127.0.0.1:47381");
        assert_eq!(generator.decision_url, "http://127.0.0.1:47382");
        assert!(generator.wazuh.is_none());
    }
}
