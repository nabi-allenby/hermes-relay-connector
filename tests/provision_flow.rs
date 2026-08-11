//! Discord self-provisioning (`/provision` core): the connector calls the
//! lifecycle-manager, binds chats, and routes strictly. The Discord
//! interaction plumbing is thin glue over `provision::*` — these tests
//! exercise that core against a mock LM.

mod common;

use axum::extract::{Path, State};
use axum::routing::{delete, post};
use hermes_relay_connector::deliver::{resolve_gateway, resolve_gateway_strict};
use hermes_relay_connector::provision::{
    bind_chat, dashboard_session, deprovision_session, provision_session, restart_session,
    session_id_for, unbind_chat, user_allowed, DashboardOutcome, DeprovisionOutcome,
    ProvisionOutcome, RestartOutcome,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};

/// Mock lifecycle-manager: records every create body + bearer, answers with a
/// scripted status. On 201 it does what the real LM does transactionally —
/// provisions the gateway on the connector (via /relay/provision) and binds
/// the route (via the admin routes API). DELETE mirrors the real LM's
/// Decommission: on 200 it also deprovisions the connector-side instance
/// (cascading its chat bindings), matching `DELETE /admin/v1/instances/{id}`.
struct MockLm {
    requests: Mutex<Vec<(Value, Option<String>)>>,
    status: Mutex<u16>,
    delete_status: Mutex<u16>,
    deleted: Mutex<Vec<String>>,
    restart_status: Mutex<u16>,
    restarted: Mutex<Vec<String>>,
    wake_status: Mutex<u16>,
    woken: Mutex<Vec<String>>,
    connector_base: String,
    http: reqwest::Client,
}

async fn create_session(
    State(lm): State<Arc<MockLm>>,
    headers: axum::http::HeaderMap,
    axum::Json(body): axum::Json<Value>,
) -> (axum::http::StatusCode, String) {
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    lm.requests.lock().unwrap().push((body.clone(), bearer));
    let status = *lm.status.lock().unwrap();
    if status == 201 {
        let id = body["id"].as_str().unwrap().to_string();
        let chat = body["connector"]["routeKeys"][0]["chatId"]
            .as_str()
            .unwrap()
            .to_string();
        lm.http
            .post(format!("{}/relay/provision", lm.connector_base))
            .bearer_auth(common::PROVISION_TOKEN)
            .json(&serde_json::json!({
                "gatewayId": id, "platform": "discord", "botId": "test-bot",
                "routeKeys": [], "wakeUrl": "",
            }))
            .send()
            .await
            .expect("mock provision");
        lm.http
            .post(format!("{}/admin/v1/routes", lm.connector_base))
            .bearer_auth(common::ADMIN_TOKEN)
            .json(&serde_json::json!({ "platform": "discord", "chatId": chat, "gatewayId": id }))
            .send()
            .await
            .expect("mock bind");
    }
    (
        axum::http::StatusCode::from_u16(status).unwrap(),
        "{}".into(),
    )
}

async fn delete_session(
    State(lm): State<Arc<MockLm>>,
    Path(id): Path<String>,
) -> (axum::http::StatusCode, String) {
    // Idempotent like the real LM: a second delete of an already-deleted
    // claim is a clean 404, regardless of the scripted status.
    if lm.deleted.lock().unwrap().contains(&id) {
        return (axum::http::StatusCode::NOT_FOUND, "{}".into());
    }
    let status = *lm.delete_status.lock().unwrap();
    if status == 200 {
        lm.deleted.lock().unwrap().push(id.clone());
        lm.http
            .delete(format!("{}/admin/v1/instances/{id}", lm.connector_base))
            .bearer_auth(common::ADMIN_TOKEN)
            .send()
            .await
            .expect("mock deprovision");
    }
    (
        axum::http::StatusCode::from_u16(status).unwrap(),
        "{}".into(),
    )
}

async fn restart_session_handler(
    State(lm): State<Arc<MockLm>>,
    Path(id): Path<String>,
) -> (axum::http::StatusCode, String) {
    let status = *lm.restart_status.lock().unwrap();
    if status == 200 {
        lm.restarted.lock().unwrap().push(id);
    }
    (
        axum::http::StatusCode::from_u16(status).unwrap(),
        "{}".into(),
    )
}

async fn wake_session_handler(
    State(lm): State<Arc<MockLm>>,
    Path(id): Path<String>,
) -> (axum::http::StatusCode, String) {
    let status = *lm.wake_status.lock().unwrap();
    if status == 200 {
        lm.woken.lock().unwrap().push(id);
    }
    (
        axum::http::StatusCode::from_u16(status).unwrap(),
        "{}".into(),
    )
}

async fn start_mock_lm(connector_base: String) -> (Arc<MockLm>, String) {
    let lm = Arc::new(MockLm {
        requests: Mutex::new(Vec::new()),
        status: Mutex::new(201),
        delete_status: Mutex::new(200),
        deleted: Mutex::new(Vec::new()),
        restart_status: Mutex::new(200),
        restarted: Mutex::new(Vec::new()),
        wake_status: Mutex::new(200),
        woken: Mutex::new(Vec::new()),
        connector_base,
        http: reqwest::Client::new(),
    });
    let router = axum::Router::new()
        .route("/v1/sessions", post(create_session))
        .route("/v1/sessions/{id}", delete(delete_session))
        .route("/v1/sessions/{id}/restart", post(restart_session_handler))
        .route("/wake/{id}", post(wake_session_handler))
        .with_state(lm.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (lm, format!("http://{addr}"))
}

/// Full happy path: /provision creates the session at the LM, the chat is
/// bound, and strict resolution finds it.
#[tokio::test]
async fn provision_creates_and_binds() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.lm_token = Some("lm-secret".into());
        cfg.discord_provision = true;
        cfg.allowed_users = vec!["777".into()];
        server.state.with_config(cfg)
    };

    assert!(user_allowed(&state, "777"));
    assert!(!user_allowed(&state, "888"));

    let out = provision_session(&state, "777", "Friend", "dm-chat-1").await;
    assert_eq!(out, ProvisionOutcome::Created(session_id_for("777")));

    // The LM saw exactly one create with the right shape + bearer.
    let reqs = lm.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    let (body, bearer) = &reqs[0];
    assert_eq!(body["id"], "s-dc-777");
    assert_eq!(body["displayName"], "Friend");
    assert_eq!(body["idleTimeoutSeconds"], 1800);
    assert_eq!(body["connector"]["routeKeys"][0]["chatId"], "dm-chat-1");
    assert_eq!(bearer.as_deref(), Some("lm-secret"));

    // Strict routing resolves the DM to the fresh session; an unbound chat
    // resolves to nothing even though a gateway now exists (no fallback).
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "dm-chat-1", None).await,
        Some("s-dc-777".to_string())
    );
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "other-chat", None).await,
        None
    );
    // Legacy resolution WOULD have fallen back — the exact leak strict mode closes.
    assert_eq!(
        resolve_gateway(&state, "discord", "other-chat", None).await,
        Some("s-dc-777".to_string())
    );
}

/// 409 from the LM (session already exists) rebinds the invoking chat.
#[tokio::test]
async fn provision_conflict_rebinds() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };

    *lm.status.lock().unwrap() = 409;
    let out = provision_session(&state, "777", "Friend", "dm-chat-2").await;
    assert_eq!(out, ProvisionOutcome::Rebound("s-dc-777".to_string()));
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "dm-chat-2", None).await,
        Some("s-dc-777".to_string())
    );
}

/// LM failure ⇒ Failed, and no binding is written (fail-closed).
#[tokio::test]
async fn provision_failure_writes_nothing() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };

    *lm.status.lock().unwrap() = 500;
    let out = provision_session(&state, "777", "Friend", "dm-chat-3").await;
    assert_eq!(out, ProvisionOutcome::Failed);
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "dm-chat-3", None).await,
        None
    );
}

/// /bind requires an existing session; /unbind only detaches your own chat.
#[tokio::test]
async fn bind_and_unbind_lifecycle() {
    let server = common::TestServer::start().await;
    let (_lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };

    // No session yet: bind refuses with the run-/provision-first hint.
    let err = bind_chat(&state, "777", "chan-1").await.unwrap_err();
    assert!(err.contains("/provision"), "got: {err}");

    // Provision, then bind a server channel to the same session.
    assert!(matches!(
        provision_session(&state, "777", "Friend", "dm-chat-4").await,
        ProvisionOutcome::Created(_)
    ));
    assert_eq!(
        bind_chat(&state, "777", "chan-1").await,
        Ok("s-dc-777".to_string())
    );
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "chan-1", None).await,
        Some("s-dc-777".to_string())
    );

    // Someone else cannot unbind another user's chat.
    let err = unbind_chat(&state, "999", "chan-1").await.unwrap_err();
    assert!(err.contains("different agent"), "got: {err}");
    // The owner can.
    assert_eq!(unbind_chat(&state, "777", "chan-1").await, Ok(()));
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "chan-1", None).await,
        None
    );
}

/// /deprovision on a nonexistent session reports NotFound and touches nothing.
#[tokio::test]
async fn deprovision_without_a_session_is_not_found() {
    let server = common::TestServer::start().await;
    let (_lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };
    *_lm.delete_status.lock().unwrap() = 404;

    assert_eq!(
        deprovision_session(&state, "777").await,
        DeprovisionOutcome::NotFound
    );
}

/// Full lifecycle: provision, bind a second chat, deprovision — the LM's
/// cascade (mirrored by the mock) deprovisions the connector instance too,
/// so every route this user bound resolves to nothing afterward.
#[tokio::test]
async fn deprovision_destroys_session_and_all_its_bindings() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };

    assert!(matches!(
        provision_session(&state, "777", "Friend", "dm-chat-5").await,
        ProvisionOutcome::Created(_)
    ));
    assert_eq!(
        bind_chat(&state, "777", "chan-5").await,
        Ok("s-dc-777".to_string())
    );

    assert_eq!(
        deprovision_session(&state, "777").await,
        DeprovisionOutcome::Deleted
    );
    assert_eq!(lm.deleted.lock().unwrap().as_slice(), ["s-dc-777"]);

    // Both bindings — the DM that created it and the channel bound after —
    // are gone; nothing resolves to the deleted agent anymore.
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "dm-chat-5", None).await,
        None
    );
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "chan-5", None).await,
        None
    );

    // Deleting again is a clean NotFound, not an error.
    assert_eq!(
        deprovision_session(&state, "777").await,
        DeprovisionOutcome::NotFound
    );
}

/// LM failure ⇒ Failed, and nothing local is torn down (fail-closed: safe
/// to retry, the LM's own claim/PVC state is untouched too).
#[tokio::test]
async fn deprovision_failure_leaves_bindings_intact() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };

    assert!(matches!(
        provision_session(&state, "777", "Friend", "dm-chat-6").await,
        ProvisionOutcome::Created(_)
    ));
    *lm.delete_status.lock().unwrap() = 502;

    assert_eq!(
        deprovision_session(&state, "777").await,
        DeprovisionOutcome::Failed
    );
    assert!(lm.deleted.lock().unwrap().is_empty());
    // The binding survives — nothing was torn down on our side.
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "dm-chat-6", None).await,
        Some("s-dc-777".to_string())
    );
}

/// /restart on a nonexistent session reports NotFound.
#[tokio::test]
async fn restart_without_a_session_is_not_found() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };
    *lm.restart_status.lock().unwrap() = 404;

    assert_eq!(
        restart_session(&state, "777").await,
        RestartOutcome::NotFound
    );
}

/// Happy path: restart hits the LM's per-session restart endpoint and
/// leaves the chat binding untouched — unlike deprovision, nothing here
/// is destroyed, so the route to the (still-existing) agent still resolves.
#[tokio::test]
async fn restart_cycles_the_pod_and_keeps_bindings() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };

    assert!(matches!(
        provision_session(&state, "777", "Friend", "dm-chat-7").await,
        ProvisionOutcome::Created(_)
    ));

    assert_eq!(
        restart_session(&state, "777").await,
        RestartOutcome::Restarted
    );
    assert_eq!(lm.restarted.lock().unwrap().as_slice(), ["s-dc-777"]);

    // The binding is untouched — restart doesn't cascade like deprovision.
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "dm-chat-7", None).await,
        Some("s-dc-777".to_string())
    );
}

/// LM failure ⇒ Failed; nothing about the session's bindings changes.
#[tokio::test]
async fn restart_failure_is_reported_and_nondestructive() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        server.state.with_config(cfg)
    };

    assert!(matches!(
        provision_session(&state, "777", "Friend", "dm-chat-8").await,
        ProvisionOutcome::Created(_)
    ));
    *lm.restart_status.lock().unwrap() = 500;

    assert_eq!(restart_session(&state, "777").await, RestartOutcome::Failed);
    assert!(lm.restarted.lock().unwrap().is_empty());
    assert_eq!(
        resolve_gateway_strict(&state, "discord", "dm-chat-8", None).await,
        Some("s-dc-777".to_string())
    );
}

/// /dashboard pre-wakes the pod through the LM's unauthenticated wake
/// endpoint BEFORE handing out the URL — issue #2 (hermes-private-cluster):
/// a suspended pod's dashboard would be a dead 503 otherwise.
#[tokio::test]
async fn dashboard_wakes_the_pod_and_returns_the_url() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        cfg.dashboard_url_template = Some("https://{session}.example.test".into());
        server.state.with_config(cfg)
    };

    assert_eq!(
        dashboard_session(&state, "777").await,
        DashboardOutcome::Ready {
            url: "https://s-dc-777.example.test".to_string()
        }
    );
    assert_eq!(lm.woken.lock().unwrap().as_slice(), ["s-dc-777"]);
}

/// /dashboard on a nonexistent session reports NotFound (LM wake ⇒ 404).
#[tokio::test]
async fn dashboard_without_a_session_is_not_found() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        cfg.dashboard_url_template = Some("https://{session}.example.test".into());
        server.state.with_config(cfg)
    };
    *lm.wake_status.lock().unwrap() = 404;

    assert_eq!(
        dashboard_session(&state, "777").await,
        DashboardOutcome::NotFound
    );
}

/// No `HRC_DASHBOARD_URL_TEMPLATE` ⇒ NotConfigured, and the LM is never
/// poked — there is nothing to hand out, so waking would be pure waste.
#[tokio::test]
async fn dashboard_unconfigured_template_short_circuits() {
    let server = common::TestServer::start().await;
    let (lm, lm_url) = start_mock_lm(server.base.clone()).await;
    let state = {
        let mut cfg = (*server.state.cfg).clone();
        cfg.lm_url = Some(lm_url);
        cfg.discord_provision = true;
        cfg.dashboard_url_template = None;
        server.state.with_config(cfg)
    };

    assert_eq!(
        dashboard_session(&state, "777").await,
        DashboardOutcome::NotConfigured
    );
    assert!(lm.woken.lock().unwrap().is_empty());
}
