//! hermes-relay-connector — a community-built, open-source connector for
//! Hermes Relay. Not affiliated with Nous Research or the Hermes project.
//!
//! Implements the connector side of `relay-connector-contract.md`
//! (CONTRACT_VERSION 1) from NousResearch/hermes-agent, against the pinned
//! counterparty in `conformance/HERMES_PIN`. See `docs/DESIGN.md`.

pub mod auth;
pub mod config;
pub mod deliver;
pub mod discord;
pub mod http_api;
pub mod metrics;
pub mod protocol;
pub mod provision;
pub mod relay_ws;
pub mod state;
pub mod store;

use anyhow::{Context, Result};

/// Build the full application state + router (shared by `main` and tests).
/// When a Discord token is configured the adapter authenticates here (fail
/// fast on a bad token); the ingress shard is spawned by the caller via
/// [`spawn_discord_ingress`].
///
/// The returned router is the MERGED single-listener surface. With
/// `HRC_ADMIN_LISTEN` set, `main` instead serves `http_api::gateway_router`
/// and `http_api::admin_router` on their own binds (#18).
pub async fn build(cfg: config::Config) -> Result<(state::AppState, axum::Router)> {
    let store = store::Store::open(&cfg.db_path).await?;
    let discord = match cfg.discord_token.clone() {
        Some(token) => Some(
            discord::Discord::connect(token)
                .await
                .context("discord token configured but authentication failed")?,
        ),
        None => None,
    };
    let state = state::AppState::new(cfg, store, discord);
    let router = http_api::router(state.clone());
    Ok((state, router))
}

/// Start the Discord gateway ingress task, if the adapter is armed.
pub fn spawn_discord_ingress(state: &state::AppState) {
    if let (Some(discord), Some(token)) = (state.discord.clone(), state.cfg.discord_token.clone()) {
        tokio::spawn(discord.run_ingress(state.clone(), token));
    }
}

/// Graceful-shutdown helper (#11): ask every live relay session to close
/// with `code` (1001 Going Away on SIGTERM — never 4401, which latches
/// terminal revocation client-side).
pub async fn close_all_sessions(state: &state::AppState, code: u16) {
    for gateway_id in state.connected_gateway_ids() {
        for session in state.sessions_for(&gateway_id) {
            let _ = session.tx.send(state::SessionCommand::Close(code)).await;
        }
    }
}

/// Start the buffer retention sweeper (HRC_BUFFER_MAX_AGE_SECS): purge
/// undelivered buffered events older than the cap, at startup and hourly.
/// No-op when the cap is 0.
pub fn spawn_buffer_retention(state: &state::AppState) {
    let max_age = state.cfg.buffer_max_age_secs;
    if max_age == 0 {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let period = std::time::Duration::from_secs(3600.min(max_age.max(1)));
        loop {
            let cutoff = store::now_unix().saturating_sub(max_age);
            match state.store.purge_buffer_older_than(cutoff).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(purged = n, max_age, "buffer retention purge"),
                Err(err) => tracing::warn!(%err, "buffer retention purge failed"),
            }
            tokio::time::sleep(period).await;
        }
    });
}
