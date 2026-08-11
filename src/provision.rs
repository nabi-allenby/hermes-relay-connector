//! Discord self-provisioning: the machinery behind the `/provision`, `/bind`
//! and `/unbind` slash commands. An allowlisted user creates their own agent
//! session through the lifecycle-manager (`POST /v1/sessions`, which makes
//! the claim, provisions the gateway on this connector and binds the chat —
//! transactionally, with rollback on failure) and then binds further chats
//! to it. Session id = `s-dc-<discord user id>`: DNS-1123-safe, stable, and
//! collision-free per user.

use crate::state::AppState;
use serde_json::json;
use tracing::{info, warn};

/// What `/provision` did, for the ephemeral reply.
#[derive(Debug, PartialEq, Eq)]
pub enum ProvisionOutcome {
    /// Fresh session created (pod is booting); the invoking chat is bound.
    Created(String),
    /// The user already had a session; the invoking chat is now bound to it.
    Rebound(String),
    /// The lifecycle-manager rejected or failed the create (fail-closed).
    Failed,
}

/// The user's deterministic session id.
pub fn session_id_for(user_id: &str) -> String {
    format!("s-dc-{user_id}")
}

/// Is this author allowed to talk to the bot / provision? Empty list ⇒ no
/// author gate (the operator opted out of gating).
pub fn user_allowed(state: &AppState, user_id: &str) -> bool {
    state.cfg.allowed_users.is_empty() || state.cfg.allowed_users.iter().any(|u| u == user_id)
}

/// Create (or re-bind) the user's session, binding `chat_id` to it.
/// 201 ⇒ Created; 409 (already exists) ⇒ bind the chat locally and report
/// Rebound; anything else ⇒ Failed, and no binding is written.
pub async fn provision_session(
    state: &AppState,
    user_id: &str,
    user_name: &str,
    chat_id: &str,
) -> ProvisionOutcome {
    let Some(lm_url) = state.cfg.lm_url.clone() else {
        warn!("provision requested but HRC_LM_URL is unset");
        return ProvisionOutcome::Failed;
    };
    let gateway_id = session_id_for(user_id);
    let body = json!({
        "id": gateway_id,
        "displayName": user_name,
        "idleTimeoutSeconds": state.cfg.provision_idle_secs,
        "ttlSeconds": state.cfg.provision_ttl_secs,
        "connector": { "routeKeys": [ { "platform": "discord", "chatId": chat_id } ] },
    });
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "provision: http client build failed");
            return ProvisionOutcome::Failed;
        }
    };
    let mut req = client.post(format!("{lm_url}/v1/sessions")).json(&body);
    if let Some(token) = &state.cfg.lm_token {
        req = req.bearer_auth(token);
    }
    match req.send().await {
        Ok(resp) if resp.status().as_u16() == 201 => {
            // The LM already bound the route via the admin API; writing the
            // same row locally is an idempotent upsert and closes the window
            // where this process answers before that write lands.
            let _ = state
                .store
                .set_chat_route("discord", chat_id, &gateway_id)
                .await;
            info!(gateway_id, chat_id, user_id, "provision: session created");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Created);
            ProvisionOutcome::Created(gateway_id)
        }
        Ok(resp) if resp.status().as_u16() == 409 => match state
            .store
            .set_chat_route("discord", chat_id, &gateway_id)
            .await
        {
            Ok(()) => {
                info!(
                    gateway_id,
                    chat_id, user_id, "provision: existing session, chat bound"
                );
                state
                    .metrics
                    .note_provision(crate::metrics::ProvisionOutcomeMetric::Rebound);
                ProvisionOutcome::Rebound(gateway_id)
            }
            Err(err) => {
                warn!(%err, gateway_id, "provision: rebind store write failed");
                state
                    .metrics
                    .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
                ProvisionOutcome::Failed
            }
        },
        Ok(resp) => {
            let status = resp.status();
            let excerpt: String = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            warn!(%status, excerpt, gateway_id, "provision: lifecycle-manager refused");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            ProvisionOutcome::Failed
        }
        Err(err) => {
            warn!(%err, gateway_id, "provision: lifecycle-manager unreachable");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            ProvisionOutcome::Failed
        }
    }
}

/// Bind `chat_id` to the user's EXISTING session. `Ok(gateway_id)` on
/// success; `Err(msg)` carries the user-facing reason.
pub async fn bind_chat(state: &AppState, user_id: &str, chat_id: &str) -> Result<String, String> {
    let gateway_id = session_id_for(user_id);
    match state.store.get_gateway(&gateway_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return Err("you have no agent yet — run /provision first".into()),
        Err(err) => {
            warn!(%err, gateway_id, "bind: gateway lookup failed");
            return Err("internal error, try again later".into());
        }
    }
    match state
        .store
        .set_chat_route("discord", chat_id, &gateway_id)
        .await
    {
        Ok(()) => {
            info!(gateway_id, chat_id, "bind: chat bound");
            Ok(gateway_id)
        }
        Err(err) => {
            warn!(%err, gateway_id, "bind: store write failed");
            Err("internal error, try again later".into())
        }
    }
}

/// What `/deprovision` did, for the ephemeral reply.
#[derive(Debug, PartialEq, Eq)]
pub enum DeprovisionOutcome {
    /// Session (claim, PVC, connector pairing, chat bindings) destroyed.
    Deleted,
    /// The user had no session to delete.
    NotFound,
    /// The lifecycle-manager couldn't complete it — nothing was torn down
    /// locally; retrying (or the LM's own retry) is safe.
    Failed,
}

/// Permanently destroy the user's session through the lifecycle-manager's
/// single destruction path (`DELETE /v1/sessions/{id}`) — cascades the
/// claim, its PVC (home directory), and the connector-side pairing +
/// every chat binding for it. There is no undo.
pub async fn deprovision_session(state: &AppState, user_id: &str) -> DeprovisionOutcome {
    let Some(lm_url) = state.cfg.lm_url.clone() else {
        warn!("deprovision requested but HRC_LM_URL is unset");
        return DeprovisionOutcome::Failed;
    };
    let gateway_id = session_id_for(user_id);
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "deprovision: http client build failed");
            return DeprovisionOutcome::Failed;
        }
    };
    let mut req = client.delete(format!("{lm_url}/v1/sessions/{gateway_id}"));
    if let Some(token) = &state.cfg.lm_token {
        req = req.bearer_auth(token);
    }
    match req.send().await {
        Ok(resp) if resp.status().as_u16() == 200 => {
            info!(gateway_id, user_id, "deprovision: session destroyed");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Deprovisioned);
            DeprovisionOutcome::Deleted
        }
        Ok(resp) if resp.status().as_u16() == 404 => {
            info!(gateway_id, user_id, "deprovision: no such session");
            DeprovisionOutcome::NotFound
        }
        Ok(resp) => {
            let status = resp.status();
            let excerpt: String = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            warn!(%status, excerpt, gateway_id, "deprovision: lifecycle-manager refused");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            DeprovisionOutcome::Failed
        }
        Err(err) => {
            warn!(%err, gateway_id, "deprovision: lifecycle-manager unreachable");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            DeprovisionOutcome::Failed
        }
    }
}

/// What `/restart` did, for the ephemeral reply.
#[derive(Debug, PartialEq, Eq)]
pub enum RestartOutcome {
    /// Suspend+wake cycled; the pod is coming back up on the same home PVC.
    Restarted,
    NotFound,
    Failed,
}

/// Cycle the user's session pod through the lifecycle-manager
/// (`POST /v1/sessions/{id}/restart`) — non-destructive: the claim and its
/// home-directory PVC survive, only the pod is torn down and recreated
/// fresh (picking up the connector's current URL/credentials via boot-time
/// self-provision). Useful when an agent looks stuck or was orphaned by an
/// operator-side change.
pub async fn restart_session(state: &AppState, user_id: &str) -> RestartOutcome {
    let Some(lm_url) = state.cfg.lm_url.clone() else {
        warn!("restart requested but HRC_LM_URL is unset");
        return RestartOutcome::Failed;
    };
    let gateway_id = session_id_for(user_id);
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "restart: http client build failed");
            return RestartOutcome::Failed;
        }
    };
    let mut req = client.post(format!("{lm_url}/v1/sessions/{gateway_id}/restart"));
    if let Some(token) = &state.cfg.lm_token {
        req = req.bearer_auth(token);
    }
    match req.send().await {
        Ok(resp) if resp.status().as_u16() == 200 => {
            info!(gateway_id, user_id, "restart: session cycled");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Restarted);
            RestartOutcome::Restarted
        }
        Ok(resp) if resp.status().as_u16() == 404 => {
            info!(gateway_id, user_id, "restart: no such session");
            RestartOutcome::NotFound
        }
        Ok(resp) => {
            let status = resp.status();
            let excerpt: String = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            warn!(%status, excerpt, gateway_id, "restart: lifecycle-manager refused");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            RestartOutcome::Failed
        }
        Err(err) => {
            warn!(%err, gateway_id, "restart: lifecycle-manager unreachable");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            RestartOutcome::Failed
        }
    }
}

/// What `/dashboard` did, for the ephemeral reply.
#[derive(Debug, PartialEq, Eq)]
pub enum DashboardOutcome {
    /// The pod was poked awake; `url` is the user's dashboard link.
    Ready {
        url: String,
    },
    /// `HRC_DASHBOARD_URL_TEMPLATE` is unset — nothing to hand out.
    NotConfigured,
    NotFound,
    Failed,
}

/// Wake the user's session and hand back its dashboard URL. Idle sessions
/// get suspended, so a suspended pod's dashboard would be a dead 503 —
/// issue #2 (hermes-private-cluster): pre-wake before handing out the
/// dashboard URL. The LM's `POST /wake/{session}` is unauthenticated by
/// design (no bearer guard; 200 `{"ok":true}`, 404 `{"error":"unknown
/// session"}`), but the bearer is attached anyway when configured, matching
/// the sibling commands.
pub async fn dashboard_session(state: &AppState, user_id: &str) -> DashboardOutcome {
    let gateway_id = session_id_for(user_id);
    // No template ⇒ nothing to hand out; don't bother waking the pod.
    let Some(template) = state.cfg.dashboard_url_template.clone() else {
        return DashboardOutcome::NotConfigured;
    };
    let Some(lm_url) = state.cfg.lm_url.clone() else {
        warn!("dashboard requested but HRC_LM_URL is unset");
        return DashboardOutcome::Failed;
    };
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "dashboard: http client build failed");
            return DashboardOutcome::Failed;
        }
    };
    let mut req = client.post(format!("{lm_url}/wake/{gateway_id}"));
    if let Some(token) = &state.cfg.lm_token {
        req = req.bearer_auth(token);
    }
    match req.send().await {
        Ok(resp) if resp.status().as_u16() == 200 => {
            info!(gateway_id, user_id, "dashboard: session woken");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Woken);
            DashboardOutcome::Ready {
                url: template.replace("{session}", &gateway_id),
            }
        }
        Ok(resp) if resp.status().as_u16() == 404 => {
            info!(gateway_id, user_id, "dashboard: no such session");
            DashboardOutcome::NotFound
        }
        Ok(resp) => {
            let status = resp.status();
            let excerpt: String = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            warn!(%status, excerpt, gateway_id, "dashboard: lifecycle-manager refused wake");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            DashboardOutcome::Failed
        }
        Err(err) => {
            warn!(%err, gateway_id, "dashboard: lifecycle-manager unreachable");
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Failed);
            DashboardOutcome::Failed
        }
    }
}

/// Remove this chat's binding — only if it points at the user's own session.
pub async fn unbind_chat(state: &AppState, user_id: &str, chat_id: &str) -> Result<(), String> {
    let gateway_id = session_id_for(user_id);
    match state.store.get_chat_route("discord", chat_id).await {
        Ok(Some(bound)) if bound == gateway_id => {}
        Ok(Some(_)) => return Err("this chat is bound to a different agent".into()),
        Ok(None) => return Err("this chat is not bound to any agent".into()),
        Err(err) => {
            warn!(%err, "unbind: route lookup failed");
            return Err("internal error, try again later".into());
        }
    }
    match state.store.delete_chat_route("discord", chat_id).await {
        Ok(_) => {
            info!(gateway_id, chat_id, "unbind: chat unbound");
            Ok(())
        }
        Err(err) => {
            warn!(%err, "unbind: store delete failed");
            Err("internal error, try again later".into())
        }
    }
}
