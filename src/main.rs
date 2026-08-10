use anyhow::Result;
use tracing_subscriber::EnvFilter;

/// SIGTERM/SIGINT → drain (#11): stop accepting, close relay sessions with
/// 1001 Going Away (never 4401 — that latches terminal revocation), flush
/// SQLite, exit 0 well inside Kubernetes's default 30s grace period.
const SHUTDOWN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await.ok();
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = hermes_relay_connector::config::Config::from_env()?;
    let listen = cfg.listen.clone();
    let admin_listen = cfg.admin_listen.clone();
    let (state, merged_router) = hermes_relay_connector::build(cfg).await?;
    hermes_relay_connector::spawn_discord_ingress(&state);
    hermes_relay_connector::spawn_buffer_retention(&state);

    // One signal watcher fans out to every listener's graceful shutdown, then
    // closes the live sessions and arms a hard exit deadline (a hung
    // connection must not ride out the kubelet's grace period).
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    {
        let state = state.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            tracing::info!("shutdown signal: draining (sessions close 1001 Going Away)");
            let _ = shutdown_tx.send(true);
            hermes_relay_connector::close_all_sessions(
                &state,
                hermes_relay_connector::relay_ws::CLOSE_GOING_AWAY,
            )
            .await;
            tokio::time::sleep(SHUTDOWN_DEADLINE).await;
            tracing::warn!("shutdown deadline reached; exiting with connections still open");
            std::process::exit(0);
        });
    }
    let graceful = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|fired| *fired).await;
    };

    // ConnectInfo feeds the audit log's source field.
    let make = |r: axum::Router| r.into_make_service_with_connect_info::<std::net::SocketAddr>();

    if let Some(admin_listen) = admin_listen {
        // #18: operator plane on its own bind, firewallable separately.
        let gateway = hermes_relay_connector::http_api::gateway_router(state.clone());
        let admin = hermes_relay_connector::http_api::admin_router(state.clone());
        let gw_listener = tokio::net::TcpListener::bind(&listen).await?;
        let admin_listener = tokio::net::TcpListener::bind(&admin_listen).await?;
        tracing::info!(%listen, %admin_listen, "hermes-relay-connector listening (split planes)");
        tokio::try_join!(
            axum::serve(gw_listener, make(gateway))
                .with_graceful_shutdown(graceful(shutdown_rx.clone())),
            axum::serve(admin_listener, make(admin)).with_graceful_shutdown(graceful(shutdown_rx)),
        )?;
    } else {
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        tracing::info!(%listen, "hermes-relay-connector listening");
        axum::serve(listener, make(merged_router))
            .with_graceful_shutdown(graceful(shutdown_rx))
            .await?;
    }
    state.store.close().await;
    tracing::info!("shutdown complete");
    Ok(())
}
