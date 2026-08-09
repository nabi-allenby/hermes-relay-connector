//! hermes-relay-connector — a community-built, open-source connector for
//! Hermes Relay. Not affiliated with Nous Research or the Hermes project.
//!
//! Implements the connector side of `relay-connector-contract.md`
//! (CONTRACT_VERSION 1) from NousResearch/hermes-agent, against the pinned
//! counterparty in `conformance/HERMES_PIN`. See `docs/DESIGN.md`.

pub mod auth;
pub mod config;
pub mod http_api;
pub mod protocol;
pub mod relay_ws;
pub mod state;
pub mod store;

use anyhow::Result;

/// Build the full application state + router (shared by `main` and tests).
pub async fn build(cfg: config::Config) -> Result<(state::AppState, axum::Router)> {
    let store = store::Store::open(&cfg.db_path).await?;
    let state = state::AppState::new(cfg, store);
    let router = http_api::router(state.clone());
    Ok((state, router))
}
