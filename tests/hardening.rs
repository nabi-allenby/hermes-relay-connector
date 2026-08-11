//! Chunk C admin-plane hardening (#13/#18/#19/#20/#21): listener split,
//! provision create-only mode, and the failed-auth throttle.

mod common;

use common::{FakeGateway, TestServer, ADMIN_TOKEN, PROVISION_TOKEN};
use serde_json::{json, Value};

#[tokio::test]
async fn split_listeners_isolate_the_admin_plane() {
    let cfg = hermes_relay_connector::config::Config {
        listen: "127.0.0.1:0".into(),
        admin_listen: Some("127.0.0.1:0".into()),
        db_path: ":memory:".into(),
        admin_token: ADMIN_TOKEN.into(),
        provision_token: Some(PROVISION_TOKEN.into()),
        provision_new_only: false,
        tenant: "test-tenant".into(),
        wake_cooldown_secs: 60,
        discord_token: None,
        default_gateway: None,
        buffer_max_age_secs: 0,
        disable_thread_ops: false,
        lm_url: None,
        lm_token: None,
        discord_provision: false,
        provision_idle_secs: 1800,
        provision_ttl_secs: 0,
        allowed_users: Vec::new(),
        dashboard_url_template: None,
    };
    let (state, _merged) = hermes_relay_connector::build(cfg).await.expect("build");
    let gateway = hermes_relay_connector::http_api::gateway_router(state.clone());
    let admin = hermes_relay_connector::http_api::admin_router(state);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_base = format!("http://{}", gw_listener.local_addr().unwrap());
    let admin_base = format!("http://{}", admin_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(gw_listener, gateway).await.unwrap() });
    tokio::spawn(async move { axum::serve(admin_listener, admin).await.unwrap() });

    let http = reqwest::Client::new();
    // The admin surface does not exist on the gateway listener…
    let resp = http
        .get(format!("{gw_base}/admin/v1/instances"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("gw-plane request");
    assert_eq!(
        resp.status().as_u16(),
        404,
        "admin API absent on gateway plane"
    );
    let resp = http
        .post(format!("{gw_base}/relay/provision"))
        .bearer_auth(PROVISION_TOKEN)
        .json(&json!({ "gatewayId": "gw-x", "platform": "echo", "botId": "b" }))
        .send()
        .await
        .expect("gw-plane provision");
    assert_eq!(
        resp.status().as_u16(),
        404,
        "provision absent on gateway plane"
    );

    // …but works on the admin listener, while the gateway surface stays on its
    // own plane (healthz + a live WS upgrade that answers, i.e. not 404).
    let resp = http
        .get(format!("{admin_base}/admin/v1/instances"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("admin-plane request");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http
        .get(format!("{gw_base}/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(resp.status().as_u16(), 200);
    let mut unauth = FakeGateway::dial(&gw_base, None).await;
    match unauth.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401, "relay WS live on gateway plane"),
        other => panic!("expected 4401 close, got {other:?}"),
    }
}

#[tokio::test]
async fn provision_create_only_mode_blocks_rotation() {
    let server =
        TestServer::start_configured(":memory:", |cfg| cfg.provision_new_only = true).await;

    let provision = |body: Value| {
        let http = server.http.clone();
        let base = server.base.clone();
        async move {
            let resp = http
                .post(format!("{base}/relay/provision"))
                .bearer_auth(PROVISION_TOKEN)
                .json(&body)
                .send()
                .await
                .expect("provision");
            resp.status().as_u16()
        }
    };
    let body = json!({ "gatewayId": "gw-once", "platform": "echo", "botId": "b" });
    assert_eq!(provision(body.clone()).await, 200, "create allowed");
    assert_eq!(provision(body).await, 409, "rotation via provision refused");

    // Enrollment still rotates: the create-only fence is provision-specific.
    let minted = server
        .admin_post("/admin/v1/enroll-tokens", json!({}))
        .await;
    let resp = server
        .http
        .post(format!("{}/relay/enroll", server.base))
        .json(&json!({
            "enrollmentToken": minted["token"].as_str().expect("token"),
            "gatewayId": "gw-once",
        }))
        .send()
        .await
        .expect("enroll");
    assert_eq!(resp.status().as_u16(), 200, "enroll may still rotate");
}

#[tokio::test]
async fn failed_auth_is_throttled_per_source() {
    let server = TestServer::start().await;
    // Burn the 10-failure budget with a bad admin bearer…
    for _ in 0..10 {
        let resp = server
            .http
            .get(format!("{}/admin/v1/instances", server.base))
            .bearer_auth("wrong-token")
            .send()
            .await
            .expect("probe");
        assert_eq!(resp.status().as_u16(), 401);
    }
    // …then the source is cut off, even with CORRECT credentials (the window
    // has to roll before it can talk again).
    let resp = server
        .http
        .get(format!("{}/admin/v1/instances", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("throttled");
    assert_eq!(resp.status().as_u16(), 429);
}
