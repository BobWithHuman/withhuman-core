//! Runs the built binary in a temporary folder. It downloads PostgreSQL on the first run, so it
//! is ignored by default: `cargo test -p withhuman-server -- --ignored --test-threads=1`.

use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::json;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The server process, stopped when this drops, also when an assertion fails.
struct Server(Child, std::path::PathBuf);

impl Drop for Server {
    fn drop(&mut self) {
        // On unix a SIGTERM lets it stop PostgreSQL; elsewhere the whole tree is killed, or
        // PostgreSQL would outlive the test.
        let pid = self.0.id().to_string();
        let _ = if cfg!(unix) {
            Command::new("kill").args(["-TERM", &pid]).status()
        } else {
            Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid])
                .status()
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.0.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
        // Killed outright (no signals on Windows) the server leaves its PostgreSQL running.
        if !cfg!(unix) {
            if let Ok(pidfile) = std::fs::read_to_string(self.1.join("pg").join("postmaster.pid")) {
                if let Some(pid) = pidfile.lines().next() {
                    let _ = Command::new("taskkill")
                        .args(["/F", "/T", "/PID", pid])
                        .status();
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "downloads and runs PostgreSQL"]
async fn the_server_starts_and_refuses_a_hook_without_a_key() {
    let home = std::env::temp_dir().join(format!("wh-server-test-{}", std::process::id()));
    let (public, pg_port) = (free_port(), free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_withhuman-server"))
        .env("WITHHUMAN_HOME", &home)
        .env("WITHHUMAN_PG_PASSWORD", "pg-test-password")
        .env("WITHHUMAN_VIEWER_PASSWORD", "viewer-test-password")
        .env("WITHHUMAN_ADMIN_TOKEN", "admin-test-token")
        .env("WITHHUMAN_PUBLIC_ADDR", format!("127.0.0.1:{public}"))
        .env("WITHHUMAN_PG_PORT", pg_port.to_string())
        .stdout(Stdio::null())
        .spawn()
        .expect("the server binary starts");
    let mut server = Server(child, home.clone());

    let base = format!("http://127.0.0.1:{public}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(600);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            panic!("the server exited early: {status}");
        }
        if let Ok(response) = client.get(format!("{base}/healthz")).send().await {
            if response.status() == 200 {
                break;
            }
        }
        assert!(Instant::now() < deadline, "the server did not come up");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let hook = client
        .post(format!("{base}/v1/hooks/PreToolUse"))
        .json(&json!({
            "hook_event_name": "PreToolUse", "session_id": "s1", "cwd": "/repo",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "t1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(hook.status(), 200, "a refused PreToolUse is a 200 deny");
    let body: serde_json::Value = hook.json().await.unwrap();
    let output = &body["hookSpecificOutput"];
    assert_eq!(output["permissionDecision"], "deny", "{body}");
    assert_eq!(
        output["permissionDecisionReason"],
        withhuman_collector::keys::KEY_MISSING,
        "{body}"
    );

    let admin = client
        .get(format!("{base}/v1/admin/clients"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin.status(), 401);

    // A user's own records need their key, whatever else is configured.
    let me = client.get(format!("{base}/v1/me")).send().await.unwrap();
    assert_eq!(me.status(), 401);

    // The viewer's login exists and reads the record.
    let (db, connection) = tokio_postgres::connect(
        &format!(
            "host=127.0.0.1 port={pg_port} user=withhuman_viewer password=viewer-test-password dbname=withhuman"
        ),
        tokio_postgres::NoTls,
    )
    .await
    .expect("the viewer logs in");
    tokio::spawn(connection);
    let row = db
        .query_one("select count(*) from sessions", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 0);

    drop(server);
    let _ = std::fs::remove_dir_all(home);
}
