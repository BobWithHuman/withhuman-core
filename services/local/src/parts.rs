//! The three services in one process: started one after the other, each once the one before it
//! listens, and stopped together.

use std::{io, net::SocketAddr, time::Duration};

use tokio::{sync::watch, task::JoinHandle};
use withhuman_collector::CollectorConfig;
use withhuman_common::{graph_store::PostgresSettings, shutdown::shutdown_signal};
use withhuman_decision::DecisionConfig;
use withhuman_generator::{GeneratorConfig, PgGraphRepository};

/// How long a part may take to listen before the next one starts anyway.
const READY_WAIT: Duration = Duration::from_secs(60);
/// How long one look at a part's port may take. Windows answers a connection to a loopback port
/// nothing listens on yet with silence, not a refusal, and that connection never completes, even
/// once the port listens: without a bound, the first look, made before the part has bound its
/// port, waits forever and the parts after it never start.
const CONNECT_WAIT: Duration = Duration::from_millis(500);

/// The three services, each started once the one before it listens, until the signal or until
/// one of them fails.
/// `name` prefixes what it prints.
pub async fn run_services(
    decision: DecisionConfig,
    generator: GeneratorConfig,
    collector: CollectorConfig,
    settings: PostgresSettings,
    viewer_password: Option<String>,
    stopped: watch::Receiver<bool>,
    name: &'static str,
) -> io::Result<()> {
    let (stop_all, all_stopped) = watch::channel(false);
    let until = || wait_for(all_stopped.clone());

    let decision_at = decision.bind_address;
    let decision = tokio::spawn(withhuman_decision::serve(
        decision,
        settings.clone(),
        until(),
    ));
    listening(name, "Decision", decision_at, &decision).await?;

    // The Generator lays out the schema and the viewer's login before it serves.
    let repository = PgGraphRepository::connect_with_viewer(
        &settings.database_url,
        settings.pool_size,
        viewer_password.as_deref(),
    )
    .await
    .map_err(io::Error::other)?;
    let generator_at = generator.bind_address;
    let generator = tokio::spawn(withhuman_generator::serve(generator, repository, until()));
    listening(name, "Generator", generator_at, &generator).await?;

    let collector_at = collector.bind_address;
    let collector = tokio::spawn(withhuman_collector::serve(collector, until()));
    listening(name, "Collector", collector_at, &collector).await?;
    eprintln!("{name}: hooks at http://{collector_at}");

    let mut parts = [
        ("Decision", Some(decision)),
        ("Generator", Some(generator)),
        ("Collector", Some(collector)),
    ];
    let failed = tokio::select! {
        () = signal_or(stopped) => None,
        (part, result) = first_to_end(&mut parts) => Some((part, result)),
    };
    let _ = stop_all.send(true);
    end_the_rest(&mut parts).await;
    match failed {
        None => Ok(()),
        Some((part, Ok(Ok(())))) => Err(io::Error::other(format!("{part} stopped by itself"))),
        Some((part, Ok(Err(error)))) => Err(io::Error::other(format!("{part}: {error}"))),
        Some((part, Err(error))) => Err(io::Error::other(format!("{part}: {error}"))),
    }
}

/// A service and its task; `None` once its end has been taken (a finished `JoinHandle` awaited
/// again panics: "JoinHandle polled after completion", #258).
type Part = (&'static str, Option<JoinHandle<io::Result<()>>>);

/// The first part to end, and how it ended; its handle is taken out of `parts`.
async fn first_to_end(
    parts: &mut [Part],
) -> (&'static str, Result<io::Result<()>, tokio::task::JoinError>) {
    loop {
        for (name, part) in parts.iter_mut() {
            if part.as_ref().is_some_and(JoinHandle::is_finished) {
                let ended = part.take().expect("a finished part");
                return (name, ended.await);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Waits for the parts still running, once they were told to stop.
async fn end_the_rest(parts: &mut [Part]) {
    for (_, part) in parts.iter_mut() {
        if let Some(part) = part.take() {
            let _ = part.await;
        }
    }
}

/// SIGTERM or Ctrl-C, or the caller's own stop.
async fn signal_or(mut stopped: watch::Receiver<bool>) {
    tokio::select! {
        () = shutdown_signal() => {}
        _ = stopped.wait_for(|stopped| *stopped) => {}
    }
}

async fn wait_for(mut stopped: watch::Receiver<bool>) {
    let _ = stopped.wait_for(|stopped| *stopped).await;
}

/// Waits until `part` takes connections at `address`, for a minute at most; an error when it
/// ended first.
async fn listening(
    prefix: &str,
    name: &str,
    address: SocketAddr,
    part: &JoinHandle<io::Result<()>>,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + READY_WAIT;
    while tokio::time::Instant::now() < deadline {
        if part.is_finished() {
            return Err(io::Error::other(format!("{name} did not start")));
        }
        if let Ok(Ok(_)) =
            tokio::time::timeout(CONNECT_WAIT, tokio::net::TcpStream::connect(address)).await
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("{prefix}: {name} is slow to start; going on");
    Ok(())
}

/// 32 random bytes in hex.
pub fn internal_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_part_that_ends_first_is_reported_and_the_rest_end_without_a_panic() {
        let (stop, stopped) = watch::channel(false);
        let failing = tokio::spawn(async { Err(io::Error::other("address in use")) });
        let running = tokio::spawn(async move {
            wait_for(stopped).await;
            Ok(())
        });
        let mut parts = [("Decision", Some(running)), ("Collector", Some(failing))];
        let (name, result) = first_to_end(&mut parts).await;
        assert_eq!(name, "Collector");
        assert_eq!(
            result.expect("joined").expect_err("failed").to_string(),
            "address in use"
        );
        let _ = stop.send(true);
        end_the_rest(&mut parts).await;
        assert!(parts.iter().all(|(_, part)| part.is_none()));
    }

    #[tokio::test]
    async fn a_part_that_binds_its_port_late_is_found_listening() {
        // A free port, nothing on it yet: the first look is made before the part binds, as the
        // Decision's is while it connects to PostgreSQL. On Windows that look gets no answer.
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|probe| probe.local_addr())
            .expect("a free port");
        let part: JoinHandle<io::Result<()>> = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let listener = tokio::net::TcpListener::bind(address).await?;
            loop {
                listener.accept().await?;
            }
        });
        tokio::time::timeout(
            Duration::from_secs(10),
            listening("test", "Late", address, &part),
        )
        .await
        .expect("found listening well before READY_WAIT")
        .expect("listening");
        part.abort();
    }
}
