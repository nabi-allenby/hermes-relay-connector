//! Discord self-provisioning (`/provision` core): the connector calls the
//! lifecycle-manager, binds chats, and routes strictly. The Discord
//! interaction plumbing is thin glue over `provision::*` — these tests
//! exercise that core against a mock LM.

mod common;

use axum::extract::State;
use axum::routing::post;
use hermes_relay_connector::deliver::{resolve_gateway, resolve_gateway_strict};
use hermes_relay_connector::provision::{
    bind_chat, provision_session, session_id_for, unbind_chat, user_allowed, ProvisionOutcome,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};

/// Mock lifecycle-manager: records every create body + bearer, answers with a
/// scripted status. On 201 it does what the real LM does transactionally —
/// provisions the gateway on the connector (via /relay/provision) and binds
/// the route (via the admin routes API).
struct MockLm {
    requests: Mutex<Vec<(Value, Option<String>)>>,
    status: Mutex<u16>,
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

async fn start_mock_lm(connector_base: String) -> (Arc<MockLm>, String) {
    let lm = Arc::new(MockLm {
        requests: Mutex::new(Vec::new()),
        status: Mutex::new(201),
        connector_base,
        http: reqwest::Client::new(),
    });
    let router = axum::Router::new()
        .route("/v1/sessions", post(create_session))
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
