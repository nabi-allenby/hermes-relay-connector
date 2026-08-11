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

/// Everything a GATEWAY talks to: the relay WS, enrollment, and its policy
/// declaration. This is the surface that must stay reachable from agent
/// networks.
pub fn gateway_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/relay", get(relay_ws::relay_upgrade))
        .route("/relay/enroll", post(relay_enroll))
        .route("/relay/policy", post(relay_policy))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            audit_and_throttle,
        ))
        .with_state(state)
}

/// The OPERATOR plane (#18): admin API, provision, and the echo test API.
/// With `HRC_ADMIN_LISTEN` set this binds separately so network policy can
/// firewall it away from agent networks; unset, it merges onto the main
/// listener (single-listener compatibility).
pub fn admin_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics_endpoint))
        .route("/relay/provision", post(relay_provision))
        .route(
            "/admin/v1/routes",
            post(admin_set_route).get(admin_list_routes),
        )
        .route(
            "/admin/v1/routes/{platform}/{chat_id}",
            axum::routing::delete(admin_delete_route),
        )
        .route("/admin/v1/enroll-tokens", post(admin_mint_enroll_token))
        .route("/admin/v1/instances", get(admin_list_instances))
        .route(
            "/admin/v1/instances/{gateway_id}",
            axum::routing::delete(admin_delete_instance).patch(admin_patch_instance),
        )
        .route(
            "/admin/v1/instances/{gateway_id}/revoke",
            post(admin_revoke),
        )
        .route("/echo/inbound", post(echo_inbound))
        .route("/echo/outbox", get(echo_outbox).delete(echo_outbox_clear))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            audit_and_throttle,
        ))
        .with_state(state)
}

/// Single-listener router: gateway surface + operator plane merged (the
/// default when `HRC_ADMIN_LISTEN` is unset).
pub fn router(state: AppState) -> Router {
    gateway_router(state.clone()).merge(admin_router(state))
}

/// #20/#21: audit log + failed-auth throttle for the credentialed planes.
/// Logs every auth-gated mutation (and every denial, including on reads)
/// with method, path, source, and outcome under `target: "audit"`; answers
/// 429 to sources that burned their failed-auth budget. The relay WS and
/// healthz pass through untouched.
async fn audit_and_throttle(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path().to_string();
    let audited = path.starts_with("/admin/")
        || path.starts_with("/echo/")
        || path == "/relay/enroll"
        || path == "/relay/provision"
        || path == "/relay/policy";
    if !audited {
        return next.run(req).await;
    }
    let method = req.method().clone();
    let source = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    if state.auth_throttled(&source) {
        info!(target: "audit", %method, path, source, outcome = "throttled", "admin-plane request");
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed auth attempts; retry later",
        );
    }
    let resp = next.run(req).await;
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        state.note_auth_failure(&source);
    }
    if method != axum::http::Method::GET
        || status == StatusCode::UNAUTHORIZED
        || status == StatusCode::FORBIDDEN
    {
        info!(
            target: "audit",
            %method, path, source, status = status.as_u16(),
            "admin-plane request"
        );
    }
    resp
}

async fn healthz() -> &'static str {
    "ok"
}

/// `GET /metrics` (#14) — Prometheus text exposition. Unauthenticated like
/// `/healthz` (standard scraper posture); it lives on the operator plane, so
/// `HRC_ADMIN_LISTEN` network-isolates it. Counters/histograms come from the
/// metrics registry; gauges are computed here at scrape time.
async fn metrics_endpoint(State(state): State<AppState>) -> Response {
    let mut body = state.metrics.render_base();
    body.push_str("# TYPE hrc_connected_gateways gauge\n");
    body.push_str(&format!(
        "hrc_connected_gateways {}\n",
        state.connected_gateway_ids().len()
    ));
    body.push_str("# TYPE hrc_buffered_events gauge\n");
    if let Ok(gateways) = state.store.list_gateways().await {
        for g in gateways {
            let depth = state.store.buffer_len(&g.gateway_id).await.unwrap_or(0);
            body.push_str(&format!(
                "hrc_buffered_events{{gateway_id=\"{}\"}} {depth}\n",
                g.gateway_id
            ));
        }
    }
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    )
        .into_response()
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
        Err(err) if err.downcast_ref::<crate::store::RevokedGateway>().is_some() => {
            warn!(gateway_id, "enroll: refused for revoked id");
            return error_response(
                StatusCode::CONFLICT,
                "gatewayId is revoked; delete the instance to reuse it",
            );
        }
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
    // #19: in create-only mode a leaked provision token cannot rotate (and so
    // hijack) an existing instance — it can only mint new ids.
    if state.cfg.provision_new_only {
        match state.store.get_gateway(gateway_id).await {
            Ok(Some(_)) => {
                warn!(
                    gateway_id,
                    "provision: refused (create-only mode, id exists)"
                );
                return error_response(
                    StatusCode::CONFLICT,
                    "gatewayId already exists (HRC_PROVISION_NEW_ONLY: provision may only create)",
                );
            }
            Ok(None) => {}
            Err(err) => {
                warn!(%err, gateway_id, "provision: store error");
                return error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error");
            }
        }
    }
    let tenant = state.cfg.tenant.clone();
    let (secret, delivery_key) = match state.store.register_gateway(gateway_id, &tenant).await {
        Ok(pair) => pair,
        Err(err) if err.downcast_ref::<crate::store::RevokedGateway>().is_some() => {
            warn!(gateway_id, "provision: refused for revoked id");
            return error_response(
                StatusCode::CONFLICT,
                "gatewayId is revoked; delete the instance to reuse it",
            );
        }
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
            let mut list: Vec<Value> = Vec::with_capacity(gateways.len());
            for g in gateways {
                let buffered = state
                    .store
                    .buffer_len(&g.gateway_id)
                    .await
                    .unwrap_or_default();
                // Activity fields (#7) power external idle sweepers. They are
                // in-memory: absent after a connector restart, which a sweeper
                // must read as "unknown — don't suspend yet". turnInFlight is
                // the conservative v1 heuristic (an inbound delivered with no
                // later outbound action), at unix-second granularity.
                let activity = state.activity_for(&g.gateway_id);
                let turn_in_flight = match (activity.last_inbound_at, activity.last_outbound_at) {
                    (Some(inbound), Some(outbound)) => inbound > outbound,
                    (Some(_), None) => true,
                    (None, _) => false,
                };
                list.push(json!({
                    "gatewayId": g.gateway_id,
                    "tenant": g.tenant,
                    "instanceId": g.instance_id,
                    "wakeUrl": g.wake_url,
                    "displayName": g.display_name,
                    "revoked": g.revoked,
                    "connected": connected.contains(&g.gateway_id),
                    "bufferedCount": buffered,
                    "lastInboundAt": activity.last_inbound_at,
                    "lastOutboundAt": activity.last_outbound_at,
                    "turnInFlight": turn_in_flight,
                }));
            }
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
            warn!(%err, gateway_id, "revoke failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

#[derive(Deserialize)]
struct PatchInstanceBody {
    #[serde(default, rename = "wakeUrl")]
    wake_url: Option<String>,
    #[serde(default, rename = "displayName")]
    display_name: Option<String>,
}

/// `PATCH /admin/v1/instances/{id}` — partial update of mutable instance
/// fields (#10): `wakeUrl` (a warm-pool spare learns its session-specific wake
/// target at adoption time) and `displayName`. Omitted fields are untouched;
/// the next §3.3 poke reads the stored record, so an update takes effect
/// immediately. 404 unknown, 409 revoked.
async fn admin_patch_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gateway_id): Path<String>,
    Json(body): Json<PatchInstanceBody>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    let record = match state.store.get_gateway(&gateway_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "unknown gateway"),
        Err(err) => {
            warn!(%err, gateway_id, "patch: get failed");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error");
        }
    };
    if record.revoked {
        return error_response(StatusCode::CONFLICT, "gateway is revoked");
    }
    if let Err(err) = state
        .store
        .set_instance_meta(
            &gateway_id,
            None,
            body.wake_url.as_deref(),
            body.display_name.as_deref(),
        )
        .await
    {
        warn!(%err, gateway_id, "patch: update failed");
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error");
    }
    info!(gateway_id, "instance patched");
    match state.store.get_gateway(&gateway_id).await {
        Ok(Some(g)) => Json(json!({
            "gatewayId": g.gateway_id,
            "instanceId": g.instance_id,
            "wakeUrl": g.wake_url,
            "displayName": g.display_name,
            "revoked": g.revoked,
        }))
        .into_response(),
        _ => error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
    }
}

/// `DELETE /admin/v1/instances/{id}` — deprovision: close live sessions with
/// 4401, then cascade-purge the instance (buffer, chat bindings, routes,
/// policy, secrets, row). The ONLY path that reclaims a revoked id (#15/#16).
async fn admin_delete_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gateway_id): Path<String>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    // Sockets first: an open session must not outlive (or race a drain
    // against) the purge of its backing rows.
    let sessions = state.sessions_for(&gateway_id);
    let closed = sessions.len();
    for session in sessions {
        let _ = session
            .tx
            .send(SessionCommand::Close(CLOSE_UNAUTHORIZED))
            .await;
    }
    match state.store.delete_gateway(&gateway_id).await {
        Ok(false) => error_response(StatusCode::NOT_FOUND, "unknown gateway"),
        Ok(true) => {
            info!(gateway_id, closed, "gateway deleted (cascade purge)");
            Json(json!({ "deleted": true, "closedSessions": closed })).into_response()
        }
        Err(err) => {
            warn!(%err, gateway_id, "delete failed");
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
    /// When set, the injected event reads as a thread message (#31):
    /// `source.thread_id` = this value, `chat_type` defaults to "thread".
    #[serde(default, rename = "threadId")]
    thread_id: Option<String>,
    #[serde(default, rename = "parentChatId")]
    parent_chat_id: Option<String>,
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
    let default_chat_type = if body.thread_id.is_some() {
        "thread"
    } else {
        "dm"
    };
    let mut event = json!({
        "text": body.text,
        "message_type": "text",
        "message_id": state.next_echo_message_id(),
        "source": {
            "platform": body.platform.as_deref().unwrap_or("echo"),
            "chat_id": body.chat_id,
            "chat_type": body.chat_type.as_deref().unwrap_or(default_chat_type),
            "chat_name": Value::Null,
            "user_id": body.user_id.as_deref().unwrap_or("echo-user"),
            "user_name": body.user_name.as_deref().unwrap_or("Echo User"),
            "thread_id": body.thread_id,
            "chat_topic": Value::Null,
        },
        "media_urls": [],
    });
    if let Some(parent) = &body.parent_chat_id {
        event["source"]["parent_chat_id"] = json!(parent);
    }

    match crate::deliver::deliver_or_buffer(&state, &body.gateway_id, event).await {
        crate::deliver::Delivery::Delivered => Json(json!({ "delivered": true })).into_response(),
        crate::deliver::Delivery::Buffered(seq) => {
            Json(json!({ "buffered": true, "bufferId": seq.to_string() })).into_response()
        }
        crate::deliver::Delivery::UnknownGateway => {
            error_response(StatusCode::NOT_FOUND, "unknown gateway")
        }
        crate::deliver::Delivery::StoreError => {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

// ── relay policy (contract §7.3) ────────────────────────────────────────

#[derive(Deserialize)]
struct PolicyBody {
    platform: String,
    #[serde(default = "default_true", rename = "requireAddress")]
    require_address: bool,
    #[serde(default, rename = "freeResponseScopes")]
    free_response_scopes: Vec<String>,
    #[serde(default, rename = "allowOtherBots")]
    allow_other_bots: bool,
}

fn default_true() -> bool {
    true
}

/// `POST /relay/policy` — the gateway declares its relevance policy at boot,
/// authenticated with its per-gateway upgrade token (§7.2 dual-auth; the
/// instance is resolved from OUR store via the verified token, never from the
/// body). Full replace, idempotent.
async fn relay_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PolicyBody>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return error_response(StatusCode::UNAUTHORIZED, "missing bearer");
    };
    let Some(gateway_id) = crate::auth::peek_payload(token) else {
        return error_response(StatusCode::UNAUTHORIZED, "malformed token");
    };
    let record = match state.store.get_gateway(&gateway_id).await {
        Ok(Some(r)) if !r.revoked => r,
        Ok(_) => return error_response(StatusCode::UNAUTHORIZED, "unknown or revoked gateway"),
        Err(err) => {
            warn!(%err, "policy: store error");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error");
        }
    };
    if crate::auth::verify_token(token, &record.secrets, crate::store::now_unix()).is_none() {
        return error_response(StatusCode::UNAUTHORIZED, "bad signature");
    }
    match state
        .store
        .set_relay_policy(
            &gateway_id,
            body.platform.trim(),
            body.require_address,
            &body.free_response_scopes,
            body.allow_other_bots,
        )
        .await
    {
        Ok(()) => {
            info!(
                gateway_id,
                platform = body.platform,
                "relevance policy declared"
            );
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => {
            warn!(%err, "policy write failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

// ── chat routing (R3 multi-instance) ────────────────────────────────────

#[derive(Deserialize)]
struct RouteBody {
    #[serde(default = "default_platform")]
    platform: String,
    #[serde(rename = "chatId")]
    chat_id: String,
    #[serde(rename = "gatewayId")]
    gateway_id: String,
}

fn default_platform() -> String {
    "discord".to_string()
}

/// `GET /admin/v1/routes[?gatewayId=…]` — list chat bindings (#12): a
/// stateless external controller audits and reconciles routing state from
/// this instead of mirroring its writes.
async fn admin_list_routes(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    let filter = query.get("gatewayId").map(String::as_str);
    match state.store.list_chat_routes(filter).await {
        Ok(routes) => {
            let list: Vec<Value> = routes
                .into_iter()
                .map(|(platform, chat_id, gateway_id)| {
                    json!({ "platform": platform, "chatId": chat_id, "gatewayId": gateway_id })
                })
                .collect();
            Json(json!({ "routes": list })).into_response()
        }
        Err(err) => {
            warn!(%err, "list routes failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

/// `DELETE /admin/v1/routes/{platform}/{chat_id}` — unbind a chat (#12); it
/// falls back to default-gateway / fail-closed resolution.
async fn admin_delete_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((platform, chat_id)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    match state.store.delete_chat_route(&platform, &chat_id).await {
        Ok(true) => {
            info!(platform, chat_id, "chat route deleted");
            Json(json!({ "deleted": true })).into_response()
        }
        Ok(false) => error_response(StatusCode::NOT_FOUND, "no such binding"),
        Err(err) => {
            warn!(%err, "route delete failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

/// `POST /admin/v1/routes` — bind a platform chat to a gateway instance
/// (per-chat routing; G-AC #4 two-instance isolation).
async fn admin_set_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RouteBody>,
) -> Response {
    if let Some(resp) = admin_denied(&state, &headers) {
        return resp;
    }
    match state.store.get_gateway(&body.gateway_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "unknown gateway"),
        Err(err) => {
            warn!(%err, "route: store error");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error");
        }
    }
    match state
        .store
        .set_chat_route(
            body.platform.trim(),
            body.chat_id.trim(),
            body.gateway_id.trim(),
        )
        .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => {
            warn!(%err, "route write failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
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
