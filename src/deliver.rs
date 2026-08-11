//! Shared inbound delivery: route one normalized MessageEvent to a gateway —
//! through its live session actor when connected (which decides
//! live-vs-buffered per §3.2), or straight to the durable buffer (+ wake poke,
//! §3.3) when it is not. Used by both the echo test API and the Discord
//! ingress, so every platform gets identical buffering semantics.

use crate::state::{AppState, SessionCommand};
use crate::store::GatewayRecord;
use serde_json::Value;
use tracing::{info, warn};

#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Handed to the live session actor (it may still buffer if flipped).
    Delivered,
    /// Durably buffered while disconnected; carries the bufferId.
    Buffered(i64),
    UnknownGateway,
    StoreError,
}

pub async fn deliver_or_buffer(state: &AppState, gateway_id: &str, event: Value) -> Delivery {
    state
        .metrics
        .inbound_events
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Connected: the session actor owns the live-vs-buffered decision. A send
    // failure means the session closed under us — fall through to the durable
    // path rather than dropping the event.
    let mut event = event;
    if let Some(session) = state.session_for(gateway_id) {
        match session.tx.send(SessionCommand::Inbound(event)).await {
            Ok(()) => return Delivery::Delivered,
            Err(tokio::sync::mpsc::error::SendError(SessionCommand::Inbound(ev))) => event = ev,
            Err(_) => unreachable!("we sent Inbound"),
        }
    }

    match state.store.get_gateway(gateway_id).await {
        Ok(Some(record)) => match state.store.append_buffer(gateway_id, &event).await {
            Ok((seq, was_empty)) => {
                if was_empty {
                    maybe_wake(state, &record);
                }
                Delivery::Buffered(seq)
            }
            Err(err) => {
                warn!(%err, gateway_id, "buffer append failed");
                Delivery::StoreError
            }
        },
        Ok(None) => Delivery::UnknownGateway,
        Err(err) => {
            warn!(%err, gateway_id, "store error resolving gateway");
            Delivery::StoreError
        }
    }
}

/// Contract §3.3: payload-free, unsigned GET to the instance's registered
/// wakeUrl — it carries no tenant data and only means "you have buffered work,
/// reconnect." Best-effort (failures swallowed), rate-limited per instance.
pub fn maybe_wake(state: &AppState, record: &GatewayRecord) {
    let Some(wake_url) = record.wake_url.clone().filter(|u| !u.is_empty()) else {
        return;
    };
    let cooldown = std::time::Duration::from_secs(state.cfg.wake_cooldown_secs);
    if !state.wake_poke_allowed(&record.gateway_id, cooldown) {
        state
            .metrics
            .note_wake(crate::metrics::WakeOutcome::CooldownSuppressed);
        return;
    }
    let gateway_id = record.gateway_id.clone();
    // Timer armed before the GET so the histogram covers the full
    // poke→boot→redial cycle (measured ≈3.6s in the Docker parity run).
    state.metrics.wake_poked(&gateway_id);
    let metrics = state.metrics.clone();
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .expect("reqwest client");
        match client.get(&wake_url).send().await {
            Ok(resp) => {
                metrics.note_wake(crate::metrics::WakeOutcome::Sent);
                info!(gateway_id, status = %resp.status(), "wake poke sent")
            }
            Err(err) => {
                metrics.note_wake(crate::metrics::WakeOutcome::Failed);
                info!(gateway_id, %err, "wake poke failed (best-effort, swallowed)")
            }
        }
    });
}

/// STRICT resolution: explicit route binding only (the chat, then its parent
/// channel for thread messages) — no default-gateway or single-gateway
/// fallback. Used when Discord self-provisioning is enabled, where falling
/// back would deliver one user's messages to another user's agent.
pub async fn resolve_gateway_strict(
    state: &AppState,
    platform: &str,
    chat_id: &str,
    parent_chat_id: Option<&str>,
) -> Option<String> {
    for key in std::iter::once(chat_id).chain(parent_chat_id) {
        match state.store.get_chat_route(platform, key).await {
            Ok(Some(gw)) => return Some(gw),
            Ok(None) => {}
            Err(err) => {
                warn!(%err, "chat route lookup failed");
                return None;
            }
        }
    }
    None
}

/// Resolve which gateway a platform chat belongs to: explicit route binding
/// (the chat itself, then its parent channel for thread messages, #31) →
/// configured default → the single registered gateway → fail-closed None.
pub async fn resolve_gateway(
    state: &AppState,
    platform: &str,
    chat_id: &str,
    parent_chat_id: Option<&str>,
) -> Option<String> {
    for key in std::iter::once(chat_id).chain(parent_chat_id) {
        match state.store.get_chat_route(platform, key).await {
            Ok(Some(gw)) => return Some(gw),
            Ok(None) => {}
            Err(err) => {
                warn!(%err, "chat route lookup failed");
                return None;
            }
        }
    }
    if let Some(default) = state.cfg.default_gateway.clone() {
        return Some(default);
    }
    match state.store.list_gateways().await {
        Ok(gateways) => {
            let mut active = gateways.into_iter().filter(|g| !g.revoked);
            match (active.next(), active.next()) {
                (Some(only), None) => Some(only.gateway_id),
                (None, _) => {
                    warn!(platform, chat_id, "no gateway registered; dropping event");
                    None
                }
                _ => {
                    warn!(
                        platform,
                        chat_id,
                        "multiple gateways and no route binding or HRC_DEFAULT_GATEWAY; dropping event (fail-closed)"
                    );
                    None
                }
            }
        }
        Err(err) => {
            warn!(%err, "gateway list failed");
            None
        }
    }
}
