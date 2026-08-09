//! HTTP surface: enrollment/provision, the admin plane, and the R1 echo test
//! API. Routes and response shapes mirror what the pinned Hermes gateway
//! expects (`hermes_cli/gateway_enroll.py` `_post_enroll`,
//! `gateway/relay/__init__.py` `_post_provision`).

use crate::relay_ws::{self, CLOSE_UNAUTHORIZED};
use crate::state::{AppState, SessionCommand};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::{info, warn};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/relay", get(relay_ws::relay_upgrade))
        .route("/relay/enroll", post(relay_enroll))
        .route("/relay/provision", post(relay_provision))
        .route("/admin/v1/enroll-tokens", post(admin_mint_enroll_token))
        .route("/admin/v1/instances", get(admin_list_instances))
        .route(
            "/admin/v1/instances/{gateway_id}/revoke",
            post(admin_revoke),
        )
        .route("/echo/inbound", post(echo_inbound))
        .route("/echo/outbox", get(echo_outbox).delete(echo_outbox_clear))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

fn error_response(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
}

/// Constant-time-ish token gate for the admin/echo/provision planes.
fn check_static_token(headers: &HeaderMap, expected: &str) -> bool {
    match bearer(headers) {
        Some(got) => {
            // Compare via HMAC to avoid a length/prefix timing oracle.
            crate::auth::sign(got, "gate") == crate::auth::sign(expected, "gate")
        }
        None => false,
    }
}

// ── enrollment ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct EnrollBody {
    #[serde(rename = "enrollmentToken")]
    enrollment_token: String,
    #[serde(rename = "gatewayId")]
    gateway_id: String,
}

/// `POST /relay/enroll` — redeem a single-use enrollment token for per-gateway
/// credentials. The gateway also sends a caller-identity bearer (Nous Portal /
/// OIDC); in R1's single-tenant mode the enrollment token itself is the proof
/// of tenant, so that header is accepted but not introspected
/// (conformance/matrix.md tracks this as a deliberate deviation to close
/// post-gate).
async fn relay_enroll(State(state): State<AppState>, Json(body): Json<EnrollBody>) -> Response {
    let gateway_id = body.gateway_id.trim();
    if gateway_id.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "gatewayId is required");
    }
    let tenant = match state
        .store
        .redeem_enroll_token(body.enrollment_token.trim())
        .await
    {
        Ok(Some(tenant)) => tenant,
        Ok(None) => {
            return error_response(
                StatusCode::FORBIDDEN,
                "Enrollment token invalid, expired, already used, or tenant mismatch",
            )
        }
        Err(err) => {
            warn!(%err, "enroll: store error");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error");
        }
    };
    let (secret, delivery_key) = match state.store.register_gateway(gateway_id, &tenant).await {
        Ok(pair) => pair,
        Err(err) => {
            warn!(%err, gateway_id, "enroll: register failed");
            return error_response(
                StatusCode::FORBIDDEN,
                "gatewayId already registered to another tenant",
            );
        }
    };
    info!(gateway_id, tenant, "gateway enrolled");
    Json(json!({
        "secret": secret,
        "deliveryKey": delivery_key,
        "tenant": tenant,
        "gatewayId": gateway_id,
    }))
    .into_response()
}

// ── provision ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ProvisionBody {
    #[serde(rename = "gatewayId")]
    gateway_id: String,
    platform: String,
    #[serde(rename = "botId")]
    bot_id: String,
    /// Retired inbound-delivery target (contract §3); accepted and ignored.
    #[serde(default, rename = "gatewayEndpoint")]
    _gateway_endpoint: Option<String>,
    #[serde(default, rename = "routeKeys")]
    route_keys: Vec<String>,
    #[serde(default, rename = "instanceId")]
    instance_id: Option<String>,
    #[serde(default, rename = "wakeUrl")]
    wake_url: Option<String>,
    #[serde(default, rename = "displayName")]
    display_name: Option<String>,
}

/// `POST /relay/provision` — runtime self-provision (no enrollment token).
/// Upstream authenticates the caller-identity bearer against NAS/OIDC; R1
/// accepts a pre-shared `HRC_PROVISION_TOKEN` instead and is disabled when
/// none is configured. Repeat provisions rotate the secret (the gateway
/// re-provisions every boot; the rotation window keeps a still-connected prior
/// instance verifying).
async fn relay_provision(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ProvisionBody>,
) -> Response {
    let Some(expected) = state.cfg.provision_token.as_deref() else {
        return error_response(
            StatusCode::FORBIDDEN,
            "provisioning disabled (set HRC_PROVISION_TOKEN to enable)",
        );
    };
    if !check_static_token(&headers, expected) {
        return error_response(StatusCode::UNAUTHORIZED, "invalid provision credential");
    }
    let gateway_id = body.gateway_id.trim();
    if gateway_id.is_empty() || body.platform.trim().is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "gatewayId and platform are required",
        );
    }
    let tenant = state.cfg.tenant.clone();
    let (secret, delivery_key) = match state.store.register_gateway(gateway_id, &tenant).await {
        Ok(pair) => pair,
        Err(err) => {
            warn!(%err, gateway_id, "provision: register failed");
            return error_response(
                StatusCode::FORBIDDEN,
                "gatewayId already registered to another tenant",
            );
        }
    };
    let meta_result = state
        .store
        .set_instance_meta(
            gateway_id,
            body.instance_id.as_deref(),
            body.wake_url.as_deref(),
            body.display_name.as_deref(),
        )
        .await;
    let route_result = state
        .store
        .upsert_route(
            gateway_id,
            body.platform.trim(),
            body.bot_id.trim(),
            &body.route_keys,
        )
        .await;
    if let Err(err) = meta_result.and(route_result) {
        warn!(%err, gateway_id, "provision: metadata/route upsert failed");
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error");
    }
    info!(gateway_id, platform = body.platform, "gateway provisioned");
    Json(json!({
        "secret": secret,
        "deliveryKey": delivery_key,
        "tenant": tenant,
        "gatewayId": gateway_id,
        "routeKeys": body.route_keys,
    }))
    .into_response()
}

// ── admin plane ─────────────────────────────────────────────────────────

/// `Some(denial)` when the admin bearer is missing/wrong, `None` when allowed.
fn admin_denied(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    if check_static_token(headers, &state.cfg.admin_token) {
        None
    } else {
        Some(error_response(
            StatusCode::UNAUTHORIZED,
            "invalid admin credential",
        ))
    }
}

#[derive(Deserialize, Default)]
struct MintTokenBody {
    tenant: Option<String>,
    #[serde(rename = "ttlSeconds")]
    ttl_seconds: Option<u64>,
}

async fn admin_mint_enroll_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<MintTokenBody>>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let tenant = body.tenant.unwrap_or_else(|| state.cfg.tenant.clone());
    let ttl = body.ttl_seconds.unwrap_or(3600).clamp(60, 30 * 24 * 3600);
    match state.store.mint_enroll_token(&tenant, ttl).await {
        Ok((token, expires_at)) => Json(json!({
            "token": token,
            "tenant": tenant,
            "expiresAt": expires_at,
        }))
        .into_response(),
        Err(err) => {
            warn!(%err, "mint enroll token failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

async fn admin_list_instances(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    match state.store.list_gateways().await {
        Ok(gateways) => {
            let connected = state.connected_gateway_ids();
            let list: Vec<Value> = gateways
                .into_iter()
                .map(|g| {
                    json!({
                        "gatewayId": g.gateway_id,
                        "tenant": g.tenant,
                        "instanceId": g.instance_id,
                        "wakeUrl": g.wake_url,
                        "displayName": g.display_name,
                        "revoked": g.revoked,
                        "connected": connected.contains(&g.gateway_id),
                    })
                })
                .collect();
            Json(json!({ "instances": list })).into_response()
        }
        Err(err) => {
            warn!(%err, "list instances failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

/// Revoke a gateway: stored secrets stop verifying AND every live session is
/// closed 4401 — post-handshake, the pinned gateway latches that as terminal
/// revocation and stops reconnecting (contract §3, ws_transport Unit 7d-B).
async fn admin_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gateway_id): Path<String>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    match state.store.revoke_gateway(&gateway_id).await {
        Ok(false) => error_response(StatusCode::NOT_FOUND, "unknown gateway"),
        Ok(true) => {
            let sessions = state.sessions_for(&gateway_id);
            let closed = sessions.len();
            for session in sessions {
                let _ = session
                    .tx
                    .send(SessionCommand::Close(CLOSE_UNAUTHORIZED))
                    .await;
            }
            info!(gateway_id, closed, "gateway revoked");
            Json(json!({ "revoked": true, "closedSessions": closed })).into_response()
        }
        Err(err) => {
            warn!(%err, "revoke failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

// ── echo test API (R1 platform stand-in) ────────────────────────────────

#[derive(Deserialize)]
struct EchoInboundBody {
    #[serde(rename = "gatewayId")]
    gateway_id: String,
    #[serde(rename = "chatId")]
    chat_id: String,
    text: String,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default, rename = "chatType")]
    chat_type: Option<String>,
    #[serde(default, rename = "userId")]
    user_id: Option<String>,
    #[serde(default, rename = "userName")]
    user_name: Option<String>,
}

/// Inject an inbound message for a gateway, as if a platform user had sent it.
/// The event is a contract-§3 `MessageEvent` wire form with every
/// always-present `SessionSource` key populated (null where unknown).
///
/// Delivery follows §3.2: a connected gateway's session actor decides
/// live-vs-buffered; a disconnected (or just-closed) gateway gets a durable
/// buffer append — and, on the FIRST buffered event, a wake poke (§3.3).
async fn echo_inbound(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EchoInboundBody>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    let event = json!({
        "text": body.text,
        "message_type": "text",
        "message_id": state.next_echo_message_id(),
        "source": {
            "platform": body.platform.as_deref().unwrap_or("echo"),
            "chat_id": body.chat_id,
            "chat_type": body.chat_type.as_deref().unwrap_or("dm"),
            "chat_name": Value::Null,
            "user_id": body.user_id.as_deref().unwrap_or("echo-user"),
            "user_name": body.user_name.as_deref().unwrap_or("Echo User"),
            "thread_id": Value::Null,
            "chat_topic": Value::Null,
        },
        "media_urls": [],
    });

    // Connected: route through the session actor (it decides live/buffered).
    // A send failure means the session closed under us — fall through to the
    // durable buffer path rather than dropping the event.
    let mut event = event;
    if let Some(session) = state.session_for(&body.gateway_id) {
        match session.tx.send(SessionCommand::Inbound(event)).await {
            Ok(()) => return Json(json!({ "delivered": true })).into_response(),
            Err(tokio::sync::mpsc::error::SendError(SessionCommand::Inbound(ev))) => event = ev,
            Err(_) => unreachable!("we sent Inbound"),
        }
    }

    // Disconnected: buffer durably; wake on the first buffered event.
    match state.store.get_gateway(&body.gateway_id).await {
        Ok(Some(record)) => match state.store.append_buffer(&body.gateway_id, &event).await {
            Ok((seq, was_empty)) => {
                if was_empty {
                    maybe_wake(&state, &record);
                }
                Json(json!({ "buffered": true, "bufferId": seq.to_string() })).into_response()
            }
            Err(err) => {
                warn!(%err, gateway_id = body.gateway_id, "buffer append failed");
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
            }
        },
        Ok(None) => error_response(StatusCode::NOT_FOUND, "unknown gateway"),
        Err(err) => {
            warn!(%err, "store error");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

/// Contract §3.3: payload-free, unsigned GET to the instance's registered
/// wakeUrl — it carries no tenant data and only means "you have buffered work,
/// reconnect." Best-effort (failures swallowed), rate-limited per instance.
fn maybe_wake(state: &AppState, record: &crate::store::GatewayRecord) {
    let Some(wake_url) = record.wake_url.clone().filter(|u| !u.is_empty()) else {
        return;
    };
    let cooldown = std::time::Duration::from_secs(state.cfg.wake_cooldown_secs);
    if !state.wake_poke_allowed(&record.gateway_id, cooldown) {
        return;
    }
    let gateway_id = record.gateway_id.clone();
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .expect("reqwest client");
        match client.get(&wake_url).send().await {
            Ok(resp) => info!(gateway_id, status = %resp.status(), "wake poke sent"),
            Err(err) => info!(gateway_id, %err, "wake poke failed (best-effort, swallowed)"),
        }
    });
}

async fn echo_outbox(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    Json(json!({ "actions": state.echo_outbox() })).into_response()
}

async fn echo_outbox_clear(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    state.echo_outbox_clear();
    Json(json!({ "cleared": true })).into_response()
}
