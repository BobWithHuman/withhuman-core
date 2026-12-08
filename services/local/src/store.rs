//! The engine's PostgreSQL: installed on the first run, started in its own folder, and the
//! database the graph lives in.

use std::{collections::HashMap, io, path::PathBuf, time::Duration};

/// PostgreSQL 16, as the enterprise engine's Compose file runs.
pub const PG_VERSION: &str = "=16.16.0";
pub const DATABASE: &str = "withhuman";

/// Where the engine's PostgreSQL lives and how it listens.
pub struct StoreSettings {
    /// The engine's folder: PostgreSQL's installation (`postgresql/`) and data (`pg/`) in it.
    pub home: PathBuf,
    pub password: String,
    pub port: u16,
    /// PostgreSQL's `listen_addresses`: `127.0.0.1` for the personal engine.
    pub listen: String,
    /// More PostgreSQL settings (`ssl`, `hba_file`, ...), on top of `listen_addresses`.
    pub extra: HashMap<String, String>,
}

/// Installs PostgreSQL on the first run, makes its data folder, and starts it with the database
/// the engine keeps its graph in. A server left running by an engine that did not stop cleanly
/// is taken as it is.
pub async fn start_store(s: &StoreSettings) -> io::Result<postgresql_embedded::PostgreSQL> {
    let StoreSettings {
        home,
        password,
        port,
        listen,
        extra,
    } = s;
    let port = *port;
    let password_file = home.join("pg-password");
    // initdb reads the password from a file: written unreadable to others, removed after.
    write_private(&password_file, password)?;
    let settings = postgresql_embedded::Settings {
        version: postgresql_embedded::VersionReq::parse(PG_VERSION).map_err(io::Error::other)?,
        installation_dir: home.join("postgresql"),
        password_file: password_file.clone(),
        data_dir: home.join("pg"),
        host: "127.0.0.1".into(),
        port,
        username: postgresql_embedded::BOOTSTRAP_SUPERUSER.into(),
        password: password.clone(),
        temporary: false,
        timeout: Some(Duration::from_secs(60)),
        // The personal engine listens on 127.0.0.1 alone, the address every part connects to: a
        // server that cannot take it (a program already holds the port) fails to start instead
        // of starting on ::1 alone while the connections go to whatever holds 127.0.0.1.
        configuration: extra
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .chain([("listen_addresses".to_owned(), listen.clone())])
            .collect(),
        ..postgresql_embedded::Settings::default()
    };
    let mut pg = postgresql_embedded::PostgreSQL::new(settings);
    let setup = pg.setup().await;
    let _ = std::fs::remove_file(&password_file);
    setup.map_err(|e| io::Error::other(format!("could not install PostgreSQL: {e}")))?;
    // A server left running by an engine that did not stop cleanly is taken as it is, but only
    // when it is this folder's own: anything else on the port (another user's server, a program
    // waiting for the password) is never connected to.
    if let Err(error) = pg.start().await {
        match runs_here(pg.settings(), port, listen).await {
            Here::Ready => {}
            // This folder's server, left by an earlier engine that let it listen elsewhere than
            // `listen` says: stopped, and started again as configured.
            Here::Elsewhere => {
                pg.stop()
                    .await
                    .map_err(|e| io::Error::other(format!("could not stop PostgreSQL: {e}")))?;
                pg.start().await.map_err(|e| {
                    io::Error::other(format!("could not start PostgreSQL again: {e}"))
                })?;
            }
            Here::No => {
                return Err(io::Error::other(format!(
                    "could not start PostgreSQL, and what holds port {port} is not its server: {error}"
                )));
            }
        }
    }
    let exists = pg
        .database_exists(DATABASE)
        .await
        .map_err(|e| io::Error::other(format!("could not check the database: {e}")))?;
    if !exists {
        pg.create_database(DATABASE)
            .await
            .map_err(|e| io::Error::other(format!("could not create the database: {e}")))?;
    }
    Ok(pg)
}

/// What runs in the data folder of `settings`, for `port`.
#[derive(Debug, PartialEq, Eq)]
enum Here {
    /// Its server, ready on the configured `listen`: for the personal engine 127.0.0.1, the
    /// address every part connects to, is its alone.
    Ready,
    /// Its server, but listening elsewhere too or instead (as `localhost`, ::1 among it): for the
    /// personal engine, what holds 127.0.0.1 may be another program.
    Elsewhere,
    /// Not its server: never connected to.
    No,
}

/// Whether the server on `port` is the one of `settings`' data folder: its `postmaster.pid` names
/// that folder and that port and says it is ready, and `pg_ctl status` finds its process alive;
/// and whether it listens as `listen` says.
async fn runs_here(settings: &postgresql_embedded::Settings, port: u16, listen: &str) -> Here {
    let data = &settings.data_dir;
    let Ok(pid_file) = std::fs::read_to_string(data.join("postmaster.pid")) else {
        return Here::No;
    };
    if !pid_file_is_ours(&pid_file, data, port) {
        return Here::No;
    }
    let pg_ctl = settings.binary_dir().join(if cfg!(windows) {
        "pg_ctl.exe"
    } else {
        "pg_ctl"
    });
    let alive = tokio::process::Command::new(pg_ctl)
        .arg("status")
        .arg("-D")
        .arg(data)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success());
    if alive {
        listen_state(pid_file.lines().nth(5).unwrap_or_default(), listen)
    } else {
        Here::No
    }
}

/// Ready when the listen line of a `postmaster.pid` (its sixth) is the configured `listen_addresses`
/// itself, `Elsewhere` when it is anything else.
fn listen_state(pid_listen: &str, configured: &str) -> Here {
    if pid_listen.trim() == configured {
        Here::Ready
    } else {
        Here::Elsewhere
    }
}

/// Whether a `postmaster.pid` is the one of a server of `data` on `port`, ready: its second line
/// is the data folder, its fourth the port, and a line says `ready`.
fn pid_file_is_ours(pid_file: &str, data: &std::path::Path, port: u16) -> bool {
    let lines: Vec<&str> = pid_file.lines().map(str::trim).collect();
    let same_folder = lines.get(1).is_some_and(|folder| {
        let canonical = |p: &std::path::Path| std::fs::canonicalize(p).ok();
        let named = std::path::Path::new(folder);
        named == data || (canonical(named).is_some() && canonical(named) == canonical(data))
    });
    let same_port = lines.get(3).and_then(|p| p.parse::<u16>().ok()) == Some(port);
    same_folder && same_port && lines.contains(&"ready")
}

fn write_private(path: &std::path::Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_bytes())
    }
    #[cfg(not(unix))]
    std::fs::write(path, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_folders_ready_server_on_this_port_is_taken() {
        let data = std::env::temp_dir();
        let folder = data.display().to_string();
        let file = |folder: &str, port: &str, status: &str| {
            format!(
                "81358\n{folder}\n1795759641\n{port}\n/tmp\nlocalhost\n149183947    983040\n{status}\n"
            )
        };
        assert!(pid_file_is_ours(
            &file(&folder, "47432", "ready"),
            &data,
            47432
        ));
        assert!(!pid_file_is_ours(
            &file(&folder, "5432", "ready"),
            &data,
            47432
        ));
        assert!(!pid_file_is_ours(
            &file("/elsewhere/pg", "47432", "ready"),
            &data,
            47432
        ));
        assert!(!pid_file_is_ours(
            &file(&folder, "47432", "starting"),
            &data,
            47432
        ));
        assert!(!pid_file_is_ours("", &data, 47432));
    }

    #[test]
    fn a_server_on_the_listen_it_was_given_is_ready() {
        // The listen line of postmaster.pid is "0.0.0.0" and so is the setting: ready.
        assert_eq!(listen_state("0.0.0.0", "0.0.0.0"), Here::Ready);
        // A setting of "127.0.0.1" and a pid file saying "*" (or `localhost`): elsewhere, as
        // before.
        assert_eq!(listen_state("*", "127.0.0.1"), Here::Elsewhere);
        assert_eq!(listen_state("localhost", "127.0.0.1"), Here::Elsewhere);
        assert_eq!(listen_state("127.0.0.1", "127.0.0.1"), Here::Ready);
    }
}
