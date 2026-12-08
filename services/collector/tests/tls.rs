use std::{net::TcpListener, time::Duration};

use withhuman_collector::{CollectorConfig, serve};

fn free_address() -> std::net::SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

#[tokio::test]
async fn serves_over_tls_when_given_a_certificate() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let dir = std::env::temp_dir().join(format!("wh-collector-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();

    let address = free_address();
    let config = CollectorConfig {
        bind_address: address,
        ext_authz_address: free_address(),
        tls: Some((cert, key)),
        ..CollectorConfig::default()
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(config, async move {
        let _ = stopped.await;
    }));

    let trusted = reqwest::Certificate::from_pem(certified.cert.pem().as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(trusted)
        .resolve("localhost", address)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/healthz", address.port());
    let mut answer = None;
    for _ in 0..50 {
        match client.get(&url).send().await {
            Ok(response) => {
                answer = Some(response);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    assert_eq!(answer.expect("TLS answer").status(), 200);

    let plain = reqwest::Client::new()
        .get(format!("http://{address}/healthz"))
        .timeout(Duration::from_secs(5))
        .send()
        .await;
    assert!(plain.is_err(), "plain http must not be served: {plain:?}");

    // A plaintext client does not take the server down.
    let again = client.get(&url).send().await.expect("TLS still answers");
    assert_eq!(again.status(), 200);

    // The server stops when told to, finishing cleanly.
    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("stops")
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// The admin allowlist reads the peer's address from the connection, over TLS and plain TCP
/// alike: a loopback client allowed by `127.0.0.1` gets past it (to a 404 of the Jev
/// administration, which has no Decision service here), one allowed by nothing gets the answer
/// of a disabled admin API.
#[tokio::test]
async fn the_admin_allowlist_sees_the_peer_on_both_listeners() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let dir = std::env::temp_dir().join(format!("wh-collector-tls-admin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
    let trusted = reqwest::Certificate::from_pem(certified.cert.pem().as_bytes()).unwrap();

    for (tls, allow, expected) in [
        (true, "127.0.0.1", "jev_admin_disabled"),
        (true, "10.0.0.0/8", "admin_api_disabled"),
        (false, "127.0.0.1", "jev_admin_disabled"),
        (false, "10.0.0.0/8", "admin_api_disabled"),
    ] {
        let address = free_address();
        let config = CollectorConfig {
            bind_address: address,
            ext_authz_address: free_address(),
            tls: tls.then(|| (cert.clone(), key.clone())),
            admin_token: Some("admin-token".into()),
            admin_allow: Some(withhuman_collector::parse_admin_allow(allow).unwrap()),
            ..CollectorConfig::default()
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(config, async move {
            let _ = stopped.await;
        }));
        let client = reqwest::Client::builder()
            .add_root_certificate(trusted.clone())
            .resolve("localhost", address)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let scheme = if tls { "https" } else { "http" };
        let url = format!("{scheme}://localhost:{}/v1/admin/jev", address.port());
        let mut answer = None;
        for _ in 0..50 {
            match client.get(&url).bearer_auth("admin-token").send().await {
                Ok(response) => {
                    answer = Some(response);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        let answer = answer.expect("an answer");
        assert_eq!(answer.status(), 404, "tls={tls} allow={allow}");
        let body: serde_json::Value = answer.json().await.unwrap();
        assert_eq!(body["error"], expected, "tls={tls} allow={allow}");
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("stops")
            .unwrap()
            .unwrap();
    }
    let _ = std::fs::remove_dir_all(dir);
}
