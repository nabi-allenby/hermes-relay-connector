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
pub mod protocol;
pub mod relay_ws;
pub mod state;
pub mod store;

use anyhow::{Context, Result};

/// Build the full application state + router (shared by `main` and tests).
/// When a Discord token is configured the adapter authenticates here (fail
/// fast on a bad token); the ingress shard is spawned by the caller via
/// [`spawn_discord_ingress`].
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
