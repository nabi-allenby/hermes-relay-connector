use anyhow::Result;
use tracing_subscriber::EnvFilter;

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
            axum::serve(gw_listener, make(gateway)),
            axum::serve(admin_listener, make(admin)),
        )?;
    } else {
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        tracing::info!(%listen, "hermes-relay-connector listening");
        axum::serve(listener, make(merged_router)).await?;
    }
    Ok(())
}
