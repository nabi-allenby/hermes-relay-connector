//! Chunk B controller-facing admin API (#7/#10/#12): activity/turn exposure,
//! instance PATCH, and routes CRUD.

mod common;

use common::{FakeGateway, TestServer, ADMIN_TOKEN};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

async fn instance(server: &TestServer, gateway_id: &str) -> Value {
    let list: Value = server
        .http
        .get(format!("{}/admin/v1/instances", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("list")
        .json()
        .await
        .expect("json");
    list["instances"]
        .as_array()
        .expect("instances")
        .iter()
        .find(|i| i["gatewayId"] == gateway_id)
        .cloned()
        .unwrap_or_else(|| panic!("{gateway_id} not listed"))
}

async fn patch_instance(server: &TestServer, gateway_id: &str, body: Value) -> (u16, Value) {
    let resp = server
        .http
        .patch(format!("{}/admin/v1/instances/{gateway_id}", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .json(&body)
        .send()
        .await
        .expect("patch");
    (
        resp.status().as_u16(),
        resp.json().await.unwrap_or(json!({})),
    )
}

#[tokio::test]
async fn activity_fields_power_an_idle_sweeper() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-act").await;

    // Fresh instance: no activity, nothing buffered, no turn in flight.
    let inst = instance(&server, "gw-act").await;
    assert_eq!(inst["bufferedCount"], 0);
    assert!(inst["lastInboundAt"].is_null());
    assert!(inst["lastOutboundAt"].is_null());
    assert_eq!(inst["turnInFlight"], false);

    // Live delivery marks inbound activity: a turn is now in flight.
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-act", &secret).await;
    let resp = server.inject("gw-act", "chat-1", "ping").await;
    assert_eq!(resp["delivered"], true);
    gw.next_frame().await.expect("live inbound");
    let inst = instance(&server, "gw-act").await;
    assert!(inst["lastInboundAt"].is_u64());
    assert_eq!(inst["turnInFlight"], true, "inbound with no reply yet");

    // The gateway acting (outbound) completes the turn.
    gw.send_frame(json!({
        "type": "outbound", "requestId": "r1",
        "action": { "op": "send", "chat_id": "chat-1", "content": "pong" },
    }))
    .await;
    let result = gw.next_frame().await.expect("outbound_result");
    assert_eq!(result["result"]["success"], true);
    let inst = instance(&server, "gw-act").await;
    assert!(inst["lastOutboundAt"].is_u64());
    assert_eq!(inst["turnInFlight"], false, "reply completed the turn");

    // A never-connected gateway accrues bufferedCount instead.
    server.enroll("gw-idle").await;
    server.inject("gw-idle", "chat-2", "queued").await;
    let inst = instance(&server, "gw-idle").await;
    assert_eq!(inst["bufferedCount"], 1);
    assert_eq!(inst["turnInFlight"], false);
}

#[tokio::test]
async fn patched_wake_url_is_used_by_the_next_poke() {
    // Wake target that counts GETs.
    let hits = Arc::new(AtomicU32::new(0));
    let hits_srv = hits.clone();
    let wake_router = axum::Router::new().route(
        "/wake",
        axum::routing::get(move || {
            let hits = hits_srv.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    let wake_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wake_addr = wake_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(wake_listener, wake_router).await.unwrap();
    });

    // Enrollment sets NO wake URL (the warm-spare shape) — PATCH supplies it
    // at "adoption" time, and the next first-buffered-event poke must use it.
    let server = TestServer::start().await;
    server.enroll("gw-adopt").await;
    let (status, body) = patch_instance(
        &server,
        "gw-adopt",
        json!({ "wakeUrl": format!("http://{wake_addr}/wake"), "displayName": "session-42" }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["wakeUrl"], format!("http://{wake_addr}/wake"));
    assert_eq!(body["displayName"], "session-42");

    server.inject("gw-adopt", "chat-1", "wake me").await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "poke hit the patched URL");

    // Partial update: PATCHing one field leaves the other untouched.
    let (status, body) =
        patch_instance(&server, "gw-adopt", json!({ "displayName": "renamed" })).await;
    assert_eq!(status, 200);
    assert_eq!(body["displayName"], "renamed");
    assert_eq!(body["wakeUrl"], format!("http://{wake_addr}/wake"));

    // Unknown → 404; revoked → 409.
    let (status, _) = patch_instance(&server, "ghost", json!({ "displayName": "x" })).await;
    assert_eq!(status, 404);
    server
        .admin_post("/admin/v1/instances/gw-adopt/revoke", json!({}))
        .await;
    let (status, _) = patch_instance(&server, "gw-adopt", json!({ "displayName": "x" })).await;
    assert_eq!(status, 409);
}

#[tokio::test]
async fn routes_are_listable_and_deletable() {
    let server = TestServer::start().await;
    server.enroll("gw-r1").await;
    server.enroll("gw-r2").await;
    server
        .admin_post(
            "/admin/v1/routes",
            json!({ "platform": "echo", "chatId": "chat-9", "gatewayId": "gw-r1" }),
        )
        .await;
    server
        .admin_post(
            "/admin/v1/routes",
            json!({ "platform": "echo", "chatId": "chat-10", "gatewayId": "gw-r2" }),
        )
        .await;

    let all: Value = server
        .http
        .get(format!("{}/admin/v1/routes", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("list")
        .json()
        .await
        .expect("json");
    assert_eq!(all["routes"].as_array().expect("routes").len(), 2);

    // Filter to one gateway.
    let filtered: Value = server
        .http
        .get(format!("{}/admin/v1/routes?gatewayId=gw-r1", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("list")
        .json()
        .await
        .expect("json");
    let routes = filtered["routes"].as_array().expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["chatId"], "chat-9");

    // Delete → gone from the list; repeat delete → 404.
    let resp = server
        .http
        .delete(format!("{}/admin/v1/routes/echo/chat-9", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("delete");
    assert_eq!(resp.status().as_u16(), 200);
    let filtered: Value = server
        .http
        .get(format!("{}/admin/v1/routes?gatewayId=gw-r1", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("list")
        .json()
        .await
        .expect("json");
    assert!(filtered["routes"].as_array().expect("routes").is_empty());
    let resp = server
        .http
        .delete(format!("{}/admin/v1/routes/echo/chat-9", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("delete");
    assert_eq!(resp.status().as_u16(), 404);
}
