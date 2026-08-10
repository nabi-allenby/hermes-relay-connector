//! Chunk A lifecycle-integrity flows (#15/#16/#17): terminal revocation on
//! both registration paths, cascade deletion via the admin API, and id
//! reclaim semantics.

mod common;

use common::{upgrade_token, FakeGateway, TestServer, ADMIN_TOKEN, PROVISION_TOKEN};
use serde_json::{json, Value};

async fn enroll_status(server: &TestServer, gateway_id: &str) -> (u16, Value) {
    let minted = server
        .admin_post("/admin/v1/enroll-tokens", json!({}))
        .await;
    let token = minted["token"].as_str().expect("token");
    let resp = server
        .http
        .post(format!("{}/relay/enroll", server.base))
        .json(&json!({ "enrollmentToken": token, "gatewayId": gateway_id }))
        .send()
        .await
        .expect("enroll request");
    (
        resp.status().as_u16(),
        resp.json().await.unwrap_or(json!({})),
    )
}

async fn provision_status(server: &TestServer, gateway_id: &str) -> (u16, Value) {
    let resp = server
        .http
        .post(format!("{}/relay/provision", server.base))
        .bearer_auth(PROVISION_TOKEN)
        .json(&json!({ "gatewayId": gateway_id, "platform": "echo", "botId": "b" }))
        .send()
        .await
        .expect("provision request");
    (
        resp.status().as_u16(),
        resp.json().await.unwrap_or(json!({})),
    )
}

async fn delete_instance(server: &TestServer, gateway_id: &str) -> (u16, Value) {
    let resp = server
        .http
        .delete(format!("{}/admin/v1/instances/{gateway_id}", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("delete request");
    (
        resp.status().as_u16(),
        resp.json().await.unwrap_or(json!({})),
    )
}

#[tokio::test]
async fn revoked_id_refused_on_both_registration_paths() {
    let server = TestServer::start().await;
    server.enroll("gw-term").await;
    let resp = server
        .admin_post("/admin/v1/instances/gw-term/revoke", json!({}))
        .await;
    assert_eq!(resp["revoked"], true);

    // Neither registration path may resurrect the id (#15).
    let (status, body) = enroll_status(&server, "gw-term").await;
    assert_eq!(status, 409, "enroll must refuse a revoked id: {body}");
    let (status, body) = provision_status(&server, "gw-term").await;
    assert_eq!(status, 409, "provision must refuse a revoked id: {body}");

    // The record stays revoked throughout.
    let list = server
        .http
        .get(format!("{}/admin/v1/instances", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("list")
        .json::<Value>()
        .await
        .expect("json");
    let inst = list["instances"]
        .as_array()
        .expect("instances")
        .iter()
        .find(|i| i["gatewayId"] == "gw-term")
        .expect("gw-term listed");
    assert_eq!(inst["revoked"], true);
}

#[tokio::test]
async fn delete_closes_sessions_purges_state_and_reclaims_id() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-del").await;

    // Live session + state to cascade: a chat route and a buffered event
    // would need a second gateway to observe cross-delivery, so we assert on
    // the API surface: session close, list absence, and fresh-seq reclaim.
    let mut gw = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-del", &secret))).await;
    gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "b" }))
        .await;
    gw.next_frame().await.expect("descriptor");

    let (status, body) = delete_instance(&server, "gw-del").await;
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], true);
    assert_eq!(body["closedSessions"], 1);

    // The live socket closes 4401 (sessions die before the rows do).
    match gw.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401),
        other => panic!("expected close 4401, got {other:?}"),
    }
    // Old credentials are dead.
    let mut stale = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-del", &secret))).await;
    match stale.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401),
        other => panic!("expected close 4401 on stale re-dial, got {other:?}"),
    }
    // Gone from the admin list.
    let list = server
        .http
        .get(format!("{}/admin/v1/instances", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("list")
        .json::<Value>()
        .await
        .expect("json");
    assert!(
        !list["instances"]
            .as_array()
            .expect("instances")
            .iter()
            .any(|i| i["gatewayId"] == "gw-del"),
        "deleted instance must not be listed"
    );
    // Deleting again → 404.
    let (status, _) = delete_instance(&server, "gw-del").await;
    assert_eq!(status, 404);

    // Reclaim: the SAME id enrolls fresh — new secret works, bufferIds
    // restart at 1 (fresh identity, no inherited backlog).
    let (secret2, _) = server.enroll("gw-del").await;
    let injected = server.inject("gw-del", "chat-1", "hello again").await;
    assert_eq!(injected["buffered"], true);
    assert_eq!(injected["bufferId"], "1");

    let mut gw2 = FakeGateway::dial_and_handshake(&server.base, "gw-del", &secret2).await;
    let frame = gw2.next_frame().await.expect("buffered replay");
    assert_eq!(frame["type"], "inbound");
    assert_eq!(frame["bufferId"], "1");
}

#[tokio::test]
async fn delete_unknown_id_is_404() {
    let server = TestServer::start().await;
    let (status, _) = delete_instance(&server, "ghost").await;
    assert_eq!(status, 404);
}
