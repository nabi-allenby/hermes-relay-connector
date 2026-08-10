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
    let (state, router) = hermes_relay_connector::build(cfg).await?;
    hermes_relay_connector::spawn_discord_ingress(&state);
    hermes_relay_connector::spawn_buffer_retention(&state);

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(%listen, "hermes-relay-connector listening");
    axum::serve(listener, router).await?;
    Ok(())
}
