//! A user's own records: only the sessions of the user's clients are read, and anyone else's are
//! not found. Runs against `POSTGRES_INTEGRATION_URL`, like `postgres_integration.rs`.

use std::{
    process,
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use withhuman_generator::{
    GeneratorService, GraphRepository, PgGraphRepository, RepositoryError, app,
};

/// Two users and four sessions: `sa` ran on a device alice registered, `sb` on bob's, `sc` on a
/// device alice registered that the security team named bob the owner of, and `sn` on none.
struct World {
    repo: PgGraphRepository,
    url: String,
    alice: String,
    bob: String,
    clients: [String; 3],
    sessions: [String; 4],
}

impl World {
    async fn start() -> Option<World> {
        let database = std::env::var("POSTGRES_INTEGRATION_URL").ok()?;
        let repo = PgGraphRepository::connect(&database, 4).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let service = GeneratorService::new(repo.clone());
        tokio::spawn(async move { axum::serve(listener, app(service)).await.unwrap() });
        let tag = format!(
            "{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let world = World {
            repo,
            url,
            alice: format!("alice-{tag}@example.com"),
            bob: format!("bob-{tag}@example.com"),
            clients: [
                format!("team/a-{tag}"),
                format!("team/b-{tag}"),
                format!("team/c-{tag}"),
            ],
            sessions: [
                format!("sa-{tag}"),
                format!("sb-{tag}"),
                format!("sc-{tag}"),
                format!("sn-{tag}"),
            ],
        };
        world.populate().await;
        Some(world)
    }

    async fn populate(&self) {
        let users = [&self.alice, &self.bob, &self.alice];
        for (client, user) in self.clients.iter().zip(users) {
            let (status, body) = self
                .send(
                    "POST",
                    "/v1/clients",
                    Some(
                        json!({"client_id": client, "team": "team", "hostname": "pc",
                                "project": "/p", "user": user, "registered_at": 100}),
                    ),
                )
                .await;
            assert_eq!(status, 200, "{body}");
        }
        // The security team named a different owner than the key's user.
        let path = format!("/v1/clients/{}/owner", self.clients[2].replace('/', "%2F"));
        let (status, body) = self
            .send(
                "POST",
                &path,
                Some(json!({"owner": self.bob, "actor": "sec@example.com"})),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        for (session, client) in self.sessions.iter().zip([
            Some(&self.clients[0]),
            Some(&self.clients[1]),
            Some(&self.clients[2]),
            None,
        ]) {
            self.run_session(session, client).await;
        }
    }

    /// A session of a prompt and one Call, as the Collector's normalized events carry them.
    async fn run_session(&self, session: &str, client: Option<&String>) {
        let event = |order: u64, meta: Value, payload: Value| {
            let mut event = json!({"session_id": session, "order": order,
                                   "observed_at": 1_000 * order, "meta": meta, "payload": payload});
            if let Some(client) = client {
                event["client_id"] = json!(client);
            }
            event
        };
        let call = {
            let mut call = event(
                3,
                json!({"tool_use_id": "t1"}),
                json!({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
            );
            call["mode"] = json!("record");
            call
        };
        for (name, body) in [
            (
                "SessionStart",
                event(1, json!({}), json!({"source": "startup"})),
            ),
            (
                "UserPromptSubmit",
                event(
                    2,
                    json!({}),
                    json!({"prompt": "list files", "kind": "user", "user_docs": []}),
                ),
            ),
            ("PreToolUse", call),
        ] {
            let (status, answer) = self
                .send("POST", &format!("/v1/events/{name}"), Some(body))
                .await;
            assert_eq!(status, 200, "{name}: {answer}");
        }
    }

    async fn send(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut request =
            reqwest::Client::new().request(method.parse().unwrap(), format!("{}{path}", self.url));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

fn texts(rows: &Value, key: &str) -> Vec<String> {
    let mut found: Vec<String> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row[key].as_str().unwrap().to_owned())
        .collect();
    found.sort();
    found
}

#[tokio::test]
async fn a_user_sees_only_their_clients_sessions() {
    let Some(w) = World::start().await else {
        return;
    };
    let alice = w.repo.my_sessions(&w.alice, None).await.unwrap();
    assert_eq!(texts(&alice, "id"), [w.sessions[0].clone()]);
    let bob = w.repo.my_sessions(&w.bob, None).await.unwrap();
    assert_eq!(
        texts(&bob, "id"),
        [w.sessions[1].clone(), w.sessions[2].clone()]
    );
    assert_eq!(alice[0]["prompt"], "list files");
    assert_eq!(alice[0]["calls"], 1);
}

#[tokio::test]
async fn the_owner_the_team_set_wins_over_the_registrant() {
    let Some(w) = World::start().await else {
        return;
    };
    assert_eq!(
        w.repo.scope(&w.alice).await.unwrap(),
        [w.clients[0].clone()]
    );
    let mut bob = w.repo.scope(&w.bob).await.unwrap();
    bob.sort();
    assert_eq!(bob, [w.clients[1].clone(), w.clients[2].clone()]);
    assert!(w.repo.scope("nobody@example.com").await.unwrap().is_empty());
}

#[tokio::test]
async fn a_session_without_a_client_is_nobodys() {
    let Some(w) = World::start().await else {
        return;
    };
    for user in [&w.alice, &w.bob] {
        let rows = w.repo.my_sessions(user, None).await.unwrap();
        assert!(!texts(&rows, "id").contains(&w.sessions[3]));
        assert!(matches!(
            w.repo.my_graph(user, &w.sessions[3]).await,
            Err(RepositoryError::NotFound)
        ));
    }
}

#[tokio::test]
async fn someone_elses_session_is_not_found() {
    let Some(w) = World::start().await else {
        return;
    };
    let (sa, sb) = (&w.sessions[0], &w.sessions[1]);
    assert!(matches!(
        w.repo.my_graph(&w.alice, sb).await,
        Err(RepositoryError::NotFound)
    ));
    assert!(matches!(
        w.repo.my_node(&w.alice, sb, 1).await,
        Err(RepositoryError::NotFound)
    ));
    // A session that does not exist answers the same as one that is someone else's.
    assert!(matches!(
        w.repo.my_graph(&w.alice, "no-such-session").await,
        Err(RepositoryError::NotFound)
    ));
    let calls = w
        .repo
        .my_calls(&w.alice, &[sa.clone(), sb.clone()])
        .await
        .unwrap();
    let mut asked: Vec<&String> = calls.as_object().unwrap().keys().collect();
    asked.sort();
    assert_eq!(asked, [sa]);
    assert_eq!(calls[sa].as_array().unwrap().len(), 1);
    let facts = w.repo.my_call_facts(&w.alice, None).await.unwrap();
    let facts = facts.as_array().unwrap();
    assert_eq!(facts.len(), 1);
    assert!(facts.iter().all(|fact| fact["session"] == sa.as_str()));
}

#[tokio::test]
async fn the_shapes_are_the_viewers() {
    let Some(w) = World::start().await else {
        return;
    };
    let sa = &w.sessions[0];
    let graph = w.repo.my_graph(&w.alice, sa).await.unwrap();
    let mut keys: Vec<&String> = graph.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["edges", "nodes", "subgraphs", "tokens"]);
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(graph["nodes"][0]["kind"], "Request");
    for key in ["kind", "summary", "props"] {
        assert!(graph["nodes"][1].get(key).is_some(), "{key}");
    }
    assert_eq!(graph["nodes"][1]["summary"]["tool_name"], "Bash");
    let seq = graph["nodes"][1]["props"]["seq"].as_i64().unwrap();
    assert!(graph["edges"].is_array());
    let node = w.repo.my_node(&w.alice, sa, seq).await.unwrap();
    for key in ["kind", "props", "paragraphs", "tokens"] {
        assert!(node.get(key).is_some(), "{key}");
    }
    assert_eq!(node["kind"], "Call");
    let calls = w
        .repo
        .my_calls(&w.alice, std::slice::from_ref(sa))
        .await
        .unwrap();
    let call = &calls[sa][0];
    for key in [
        "seq",
        "tool_name",
        "brief",
        "decision",
        "rule",
        "error",
        "link",
        "score",
        "worst",
        "attack",
        "ran",
    ] {
        assert!(call.get(key).is_some(), "{key}");
    }
    assert_eq!(call["brief"], "ls");
}

#[tokio::test]
async fn the_routes_scope_by_user_and_refuse_a_missing_one() {
    let Some(w) = World::start().await else {
        return;
    };
    let (sa, sb) = (&w.sessions[0], &w.sessions[1]);
    let (status, scope) = w
        .send("GET", &format!("/v1/records/scope?user={}", w.alice), None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(scope, json!({"clients": [w.clients[0]]}));
    let (status, sessions) = w
        .send(
            "GET",
            &format!("/v1/records/sessions?user={}", w.alice),
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(texts(&sessions, "id"), std::slice::from_ref(sa));
    let (status, facts) = w
        .send(
            "GET",
            &format!("/v1/records/call-facts?user={}&since=0", w.alice),
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(facts.as_array().unwrap().len(), 1);
    let (status, graph) = w
        .send(
            "GET",
            &format!("/v1/records/sessions/{sa}/graph?user={}", w.alice),
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert!(graph["nodes"].is_array());
    let seq = graph["nodes"][1]["props"]["seq"].as_i64().unwrap();
    let (status, node) = w
        .send(
            "GET",
            &format!("/v1/records/sessions/{sa}/nodes/{seq}?user={}", w.alice),
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(node["kind"], "Call");
    for path in [
        format!("/v1/records/sessions/{sb}/graph?user={}", w.alice),
        format!("/v1/records/sessions/{sb}/nodes/{seq}?user={}", w.alice),
    ] {
        assert_eq!(w.send("GET", &path, None).await.0, 404, "{path}");
    }
    let (status, calls) = w
        .send(
            "POST",
            "/v1/records/calls",
            Some(json!({"user": w.alice, "sessions": [sa, sb]})),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(calls.as_object().unwrap().len(), 1);
    for path in [
        "/v1/records/scope?user=",
        "/v1/records/sessions?user=",
        "/v1/records/call-facts?user=",
        "/v1/records/scope",
    ] {
        assert_eq!(w.send("GET", path, None).await.0, 400, "{path}");
    }
    let (status, _) = w
        .send(
            "POST",
            "/v1/records/calls",
            Some(json!({"user": "", "sessions": []})),
        )
        .await;
    assert_eq!(status, 400);
}
