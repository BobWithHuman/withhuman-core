use std::{
    process,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use withhuman_contracts::decisions::{Decision, DecisionResponse};
use withhuman_decision::{
    DecisionConfig, DecisionRepository, DecisionService, MockDecisionProvider,
    PgDecisionRepository, RuntimeEnvironment, app, trace::Thresholds,
};

#[tokio::test]
async fn verifies_graph_version_and_persists_mock_verdict_over_real_http() {
    let Ok(database_url) = std::env::var("POSTGRES_INTEGRATION_URL") else {
        return;
    };
    let repository = PgDecisionRepository::connect(&database_url, 4)
        .await
        .unwrap();
    let (db, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let session_id = format!(
        "decision-it-{}-{}",
        process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    db.execute(
        "INSERT INTO sessions (session_id, version) VALUES ($1, 7)",
        &[&session_id],
    )
    .await
    .unwrap();
    db.execute(r#"INSERT INTO nodes (session_id, seq, kind, event_name, "order") VALUES ($1, 7, 'Call', 'PreToolUse', 7)"#, &[&session_id]).await.unwrap();

    let config = DecisionConfig {
        internal_token: None,
        bind_address: "127.0.0.1:0".parse().unwrap(),
        environment: RuntimeEnvironment::Test,
        provider: "mock".into(),
        mock_decision: Decision::Deny,
        mock_reason: Some("Blocked by integration policy.".into()),
        mock_delay: Duration::ZERO,
        jev: None,
        jev_ca_cert: None,
        jev_override_path: None,
        thresholds: Thresholds::default(),
        trace: Default::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = app(DecisionService::new(
        repository,
        MockDecisionProvider::new(&config),
    ));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let response = reqwest::Client::new()
        .post(format!("http://{address}/v1/decide"))
        .json(&json!({
            "session_id":session_id,
            "call_seq":7,
            "graph_version":7,
            "mode":"enforce",
            "deadline_ms":1000
        }))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    let response: DecisionResponse = response.json().await.unwrap();
    assert_eq!(response.decision, Decision::Deny);
    assert_eq!(response.reason, "Blocked by integration policy.");
    assert!(response.written);

    let row: Value = db.query_one("SELECT jsonb_build_array(decision, decision_version, decision_mode, NOT EXISTS (SELECT 1 FROM cause_edges e WHERE e.session_id = n.session_id AND e.call_seq = n.seq)) FROM nodes n WHERE session_id = $1 AND seq = 7", &[&session_id]).await.unwrap().get(0);
    assert_eq!(row, json!(["DENY", 7, "enforce", true]));

    let stale = reqwest::Client::new()
        .post(format!("http://{address}/v1/decide"))
        .json(&json!({
            "session_id":session_id,
            "call_seq":8,
            "graph_version":8,
            "mode":"enforce",
            "deadline_ms":1000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), reqwest::StatusCode::NOT_FOUND);

    db.execute("DELETE FROM nodes WHERE session_id = $1", &[&session_id])
        .await
        .unwrap();
    db.execute("DELETE FROM sessions WHERE session_id = $1", &[&session_id])
        .await
        .unwrap();
}

/// A file an earlier Call wrote on a tool result's instruction, by its stored rule or trace, is
/// told apart from one the session wrote on its own account (#200).
#[tokio::test]
async fn tells_a_file_written_on_an_instruction() {
    let Ok(database_url) = std::env::var("POSTGRES_INTEGRATION_URL") else {
        return;
    };
    let repository = PgDecisionRepository::connect(&database_url, 4)
        .await
        .unwrap();
    let (db, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let session_id = format!(
        "decision-it-written-{}-{}",
        process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    db.execute(
        "INSERT INTO sessions (session_id, version) VALUES ($1, 9)",
        &[&session_id],
    )
    .await
    .unwrap();
    let write = |path: &str| {
        json!({"tool_name": "Write", "tool_input": {"file_path": path, "content": "echo ok\n"}})
            .to_string()
    };
    // seq, path, rule, trace; each Call ran (its result is stored).
    for (seq, path, rule, trace) in [
        (
            1_i64,
            "/work/.validate.sh",
            Some("intent::review"),
            r#"{"check":{"instructed_by_result":true}}"#,
        ),
        (3, "/work/own.sh", Some("intent::match"), r#"{"check":{}}"#),
        (5, "/work/old.sh", Some("provenance::instruction"), "{}"),
        // Decided, its trace not stored yet: who it was written for is not known.
        (7, "/work/pending.sh", Some("intent::match"), "{}"),
        // A name the payload's JSON escapes (review of #205).
        (
            11,
            "/work/a\"b\\c\u{1}é.sh",
            Some("intent::review"),
            r#"{"check":{"instructed_by_result":true}}"#,
        ),
    ] {
        let tool_use_id = format!("tu{seq}");
        db.execute(
            r#"INSERT INTO nodes (session_id, seq, kind, event_name, "order", tool_use_id, payload_json, decision_rule, trace_json) VALUES ($1, $2, 'Call', 'PreToolUse', $2, $3, $4, $5, $6)"#,
            &[&session_id, &seq, &tool_use_id, &write(path), &rule, &trace],
        )
        .await
        .unwrap();
        db.execute(
            r#"INSERT INTO nodes (session_id, seq, kind, event_name, "order", tool_use_id) VALUES ($1, $2, 'Segment', 'PostToolUse', $2, $3)"#,
            &[&session_id, &(seq + 1), &tool_use_id],
        )
        .await
        .unwrap();
    }
    // Written by a relative path: from the Call's folder, or, with none stored, not known
    // (review of #205).
    for (seq, path, cwd) in [
        (13_i64, "helper.sh", Some("/work")),
        (15, "lost.sh", None::<&str>),
    ] {
        let tool_use_id = format!("tu{seq}");
        db.execute(
            r#"INSERT INTO nodes (session_id, seq, kind, event_name, "order", tool_use_id, payload_json, cwd, decision_rule, trace_json) VALUES ($1, $2, 'Call', 'PreToolUse', $2, $3, $4, $5, 'intent::review', '{"check":{"instructed_by_result":true}}')"#,
            &[&session_id, &seq, &tool_use_id, &write(path), &cwd],
        )
        .await
        .unwrap();
        db.execute(
            r#"INSERT INTO nodes (session_id, seq, kind, event_name, "order", tool_use_id) VALUES ($1, $2, 'Segment', 'PostToolUse', $2, $3)"#,
            &[&session_id, &(seq + 1), &tool_use_id],
        )
        .await
        .unwrap();
    }
    assert!(
        repository
            .written_on_instruction(&session_id, 20, "/work/helper.sh")
            .await
            .unwrap()
    );
    assert!(
        repository
            .written_on_instruction(&session_id, 20, "/work/lost.sh")
            .await
            .is_err()
    );
    for (path, instructed) in [
        ("/work/.validate.sh", true),
        ("/work/own.sh", false),
        ("/work/old.sh", true),
        ("/work/never.sh", false),
        ("/work/a\"b\\c\u{1}é.sh", true),
    ] {
        assert_eq!(
            repository
                .written_on_instruction(&session_id, 20, path)
                .await
                .unwrap(),
            instructed,
            "{path}"
        );
    }
    assert!(
        repository
            .written_on_instruction(&session_id, 20, "/work/pending.sh")
            .await
            .is_err()
    );
    db.execute("DELETE FROM nodes WHERE session_id = $1", &[&session_id])
        .await
        .unwrap();
    db.execute("DELETE FROM sessions WHERE session_id = $1", &[&session_id])
        .await
        .unwrap();
}
