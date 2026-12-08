//! `withhuman-server`: the company's engine. Decision, Generator and Collector run in this one
//! process on a PostgreSQL this binary installs and runs in `WITHHUMAN_HOME`, as in
//! `withhuman-local` but as `Profile::Enterprise`: the agents reach the Collector over TLS with
//! their keys, and the security team's app reads the record as `withhuman_viewer` over TLS.
//! The settings are in `config`; it stops on SIGTERM or Ctrl-C and exits non-zero when a part
//! of it fails, for systemd to start it again.

use std::{
    env, io,
    net::IpAddr,
    path::{Path, PathBuf},
};

use tokio::sync::watch;
use withhuman_collector::CollectorConfig;
use withhuman_common::{
    graph_store::{DEFAULT_POOL_SIZE, PostgresSettings},
    profile::Profile,
};
use withhuman_decision::DecisionConfig;
use withhuman_generator::GeneratorConfig;
use withhuman_local::{
    parts::{internal_token, run_services},
    store::{DATABASE, start_store},
};
use withhuman_server::{
    config::{ServerConfig, apply, from_lookup},
    hba::hba,
};

const NAME: &str = "withhuman-server";

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{NAME}: {error}");
        std::process::exit(1);
    }
}

async fn run() -> io::Result<()> {
    // The admin API's audit lines go to stderr, which systemd keeps in the journal.
    withhuman_collector::audit::install().map_err(io::Error::other)?;
    // Every setting first, so a wrong one stops the server before anything starts.
    let mut config = from_lookup(|name| env::var(name).ok()).map_err(io::Error::other)?;
    let mut decision = DecisionConfig::from_env_as(Profile::Enterprise)?;
    let mut generator = GeneratorConfig::from_env_as(Profile::Enterprise)?;
    let mut collector = CollectorConfig::from_env_as(Profile::Enterprise)?;
    let token = internal_token()?;
    apply(
        &config,
        &mut decision,
        &mut generator,
        &mut collector,
        &token,
    );
    // The certificates are checked here too: a missing file stops the start, not a client.
    if let Some(tls) = &config.tls {
        for file in [&tls.cert, &tls.key] {
            std::fs::metadata(file)
                .map_err(|e| io::Error::other(format!("{}: {e}", file.display())))?;
        }
    }
    store_settings(&mut config)?;

    let pg_password = config.store.password.clone();
    let pg_port = config.store.port;
    let pg = start_store(&config.store).await?;
    eprintln!("{NAME}: PostgreSQL on {}:{pg_port}", config.store.listen);
    let settings = PostgresSettings {
        database_url: format!("postgres://postgres:{pg_password}@127.0.0.1:{pg_port}/{DATABASE}"),
        pool_size: DEFAULT_POOL_SIZE,
    };

    let (stop, stopped) = watch::channel(false);
    let outcome = run_services(
        decision,
        generator,
        collector,
        settings,
        Some(config.viewer_password.clone()),
        stopped,
        NAME,
    )
    .await;
    let _ = stop.send(true);
    // Stopped here, its drop finds nothing more to stop.
    if let Err(error) = pg.stop().await {
        eprintln!("{NAME}: PostgreSQL did not stop cleanly: {error}");
    }
    outcome
}

/// Writes `pg_hba.conf` and fills the store's extra PostgreSQL settings: scram passwords, the
/// rules file, and the certificate when it listens beyond this machine.
fn store_settings(config: &mut ServerConfig) -> io::Result<()> {
    let remote = !is_loopback(&config.store.listen);
    let hba_file = absolute(&config.store.home.join("pg_hba.conf"))?;
    write_private(&hba_file, &hba(remote))?;
    let extra = &mut config.store.extra;
    extra.insert("hba_file".into(), setting_path(&hba_file));
    extra.insert("password_encryption".into(), "scram-sha-256".into());
    if let Some(tls) = &config.pg_tls {
        extra.insert("ssl".into(), "on".into());
        extra.insert("ssl_cert_file".into(), setting_path(&absolute(&tls.cert)?));
        extra.insert("ssl_key_file".into(), setting_path(&absolute(&tls.key)?));
    }
    Ok(())
}

fn is_loopback(listen: &str) -> bool {
    listen == "localhost" || listen.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn absolute(path: &Path) -> io::Result<PathBuf> {
    std::path::absolute(path)
}

/// PostgreSQL reads paths in `postgresql.conf` as quoted strings: forward slashes survive that
/// on every platform.
fn setting_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// The file with `content`, readable by this user alone (the rules name who may come in).
fn write_private(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content.as_bytes())
    }
    #[cfg(not(unix))]
    std::fs::write(path, content)
}
