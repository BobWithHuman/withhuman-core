//! Decision run until `shutdown`, on PostgreSQL. The service's own binary and `withhuman-local`
//! run it alike.

use std::{future::Future, io, sync::Arc};

use withhuman_common::graph_store::PostgresSettings;

use crate::{
    DecisionConfig, DecisionRepository, DecisionService, JevAdmin, PgDecisionRepository, app,
};

pub async fn serve(
    config: DecisionConfig,
    settings: PostgresSettings,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    // A table of known tools, read before their names are: what each one does.
    if let Some(path) = std::env::var_os("WITHHUMAN_TOOL_CATEGORIES") {
        let count = crate::category::load(std::path::Path::new(&path))?;
        eprintln!("decision read {count} tool categories");
    }
    let repository: Arc<dyn DecisionRepository> = Arc::new(
        PgDecisionRepository::connect(&settings.database_url, settings.pool_size)
            .await
            .map_err(io::Error::other)?,
    );
    let jev_admin = Arc::new(JevAdmin::from_config(&config, repository.clone())?);
    let listener = tokio::net::TcpListener::bind(config.bind_address).await?;
    eprintln!(
        "decision listening on {} with PostgreSQL",
        config.bind_address
    );

    axum::serve(
        listener,
        guarded(
            app(DecisionService::with_jev_admin(repository, jev_admin)),
            config.internal_token.clone(),
        ),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

/// The router, taking only the engine's own calls (and `/healthz`) when a token is set.
fn guarded(router: axum::Router, token: Option<String>) -> axum::Router {
    let Some(token) = token else { return router };
    router.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let token = token.clone();
            async move {
                let given = request
                    .headers()
                    .get(withhuman_common::internal::HEADER)
                    .and_then(|value| value.to_str().ok());
                if withhuman_common::internal::admits(request.uri().path(), given, &token) {
                    next.run(request).await
                } else {
                    axum::response::IntoResponse::into_response(
                        axum::http::StatusCode::UNAUTHORIZED,
                    )
                }
            }
        },
    ))
}
