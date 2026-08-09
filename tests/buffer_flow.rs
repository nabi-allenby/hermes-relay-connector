//! R2 durable-buffer flows over real sockets (contract §3.2/§3.3): ack-gated
//! in-order replay, stop-and-wait, unacked-tail redelivery, the going_idle
//! flip, connector-restart survival (including mid-replay), and the wake poke.

mod common;

use common::{scratch_db, FakeGateway, TestServer, PROVISION_TOKEN};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

const SHORT: Duration = Duration::from_millis(300);

fn assert_buffered_inbound(frame: &Value, buffer_id: &str, text: &str) {
    assert_eq!(frame["type"], "inbound");
    assert_eq!(
        frame["bufferId"], buffer_id,
        "expected buffered delivery {buffer_id}"
    );
    assert_eq!(frame["event"]["text"], text);
}

#[tokio::test]
async fn offline_backlog_replays_in_order_exactly_once() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-buf").await;

    // No session: three messages buffer durably.
    for (i, text) in ["m1", "m2", "m3"].iter().enumerate() {
        let resp = server.inject("gw-buf", "chat-1", text).await;
        assert_eq!(resp["buffered"], true, "no session ⇒ buffered");
        assert_eq!(resp["bufferId"], (i as i64 + 1).to_string());
    }

    // Reconnect: the handshake triggers the ack-gated drain.
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-buf", &secret).await;

    let first = gw.next_frame().await.expect("first buffered");
    assert_buffered_inbound(&first, "1", "m1");

    // Stop-and-wait: nothing else may arrive until the ack lands.
    assert!(
        gw.next_frame_within(SHORT).await.is_none(),
        "second entry must be ack-gated behind the first"
    );

    gw.ack("1").await;
    let second = gw.next_frame().await.expect("second buffered");
    assert_buffered_inbound(&second, "2", "m2");
    gw.ack("2").await;
    let third = gw.next_frame().await.expect("third buffered");
    assert_buffered_inbound(&third, "3", "m3");
    gw.ack("3").await;

    // Drained: a new message is delivered LIVE (no bufferId), and no replays.
    let resp = server.inject("gw-buf", "chat-1", "m4-live").await;
    assert_eq!(resp["delivered"], true);
    let live = gw.next_frame().await.expect("live inbound");
    assert_eq!(live["type"], "inbound");
    assert!(live.get("bufferId").is_none(), "drained ⇒ live delivery");
    assert_eq!(live["event"]["text"], "m4-live");
    assert!(
        gw.next_frame_within(SHORT).await.is_none(),
        "no duplicate replays"
    );
}

#[tokio::test]
async fn unacked_tail_redelivers_on_reconnect() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-tail").await;
    for text in ["t1", "t2", "t3"] {
        server.inject("gw-tail", "chat-1", text).await;
    }

    // First connection acks only t1; t2 is delivered but never acked.
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-tail", &secret).await;
    let f = gw.next_frame().await.expect("t1");
    assert_buffered_inbound(&f, "1", "t1");
    gw.ack("1").await;
    let f = gw.next_frame().await.expect("t2");
    assert_buffered_inbound(&f, "2", "t2");
    drop(gw); // gateway dies mid-drain without acking t2

    // Reconnect: exactly the unacked tail (t2, t3) redelivers, in order.
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-tail", &secret).await;
    let f = gw.next_frame().await.expect("t2 redelivery");
    assert_buffered_inbound(&f, "2", "t2");
    gw.ack("2").await;
    let f = gw.next_frame().await.expect("t3");
    assert_buffered_inbound(&f, "3", "t3");
    gw.ack("3").await;
    assert!(
        gw.next_frame_within(SHORT).await.is_none(),
        "acked t1 must never redeliver"
    );
}

#[tokio::test]
async fn going_idle_flips_to_buffered_until_rehandshake() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-idle").await;
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-idle", &secret).await;

    // Sanity: live before the flip.
    server.inject("gw-idle", "chat-1", "live-before").await;
    let live = gw.next_frame().await.expect("live inbound");
    assert!(live.get("bufferId").is_none());

    // Flip: after going_idle_ack, delivery MUST stop (that's the guarantee
    // the gateway relies on before tearing down its socket).
    gw.send_frame(json!({ "type": "going_idle" })).await;
    let ack = gw.next_frame().await.expect("going_idle_ack");
    assert_eq!(ack["type"], "going_idle_ack");

    let resp = server.inject("gw-idle", "chat-1", "while-idle-1").await;
    assert_eq!(
        resp["delivered"], true,
        "routed to the live session's actor"
    );
    server.inject("gw-idle", "chat-1", "while-idle-2").await;
    assert!(
        gw.next_frame_within(SHORT).await.is_none(),
        "flipped ⇒ nothing delivered on the old socket"
    );
    drop(gw);

    // Reconnect: the new handshake drains the flip-window backlog in order.
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-idle", &secret).await;
    let f = gw.next_frame().await.expect("idle-1");
    assert_buffered_inbound(&f, "1", "while-idle-1");
    gw.ack("1").await;
    let f = gw.next_frame().await.expect("idle-2");
    assert_buffered_inbound(&f, "2", "while-idle-2");
    gw.ack("2").await;

    // Flip cleared: live again.
    server.inject("gw-idle", "chat-1", "live-after").await;
    let live = gw.next_frame().await.expect("live after drain");
    assert!(live.get("bufferId").is_none());
}

#[tokio::test]
async fn buffer_survives_connector_restart_including_mid_replay() {
    let (dir, db) = scratch_db();

    // Instance 1: enroll + buffer three messages, then crash.
    let server = TestServer::start_with_db(&db).await;
    let (secret, _) = server.enroll("gw-chaos").await;
    for text in ["c1", "c2", "c3"] {
        server.inject("gw-chaos", "chat-1", text).await;
    }
    server.shutdown();

    // Instance 2 (same database): drain starts; crash MID-REPLAY after c1 is
    // delivered but before it is acked.
    let server = TestServer::start_with_db(&db).await;
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-chaos", &secret).await;
    let f = gw.next_frame().await.expect("c1");
    assert_buffered_inbound(&f, "1", "c1");
    server.shutdown(); // connector dies with c1 in flight, unacked
    drop(gw);

    // Instance 3: cursor integrity — the full unacked backlog (c1..c3)
    // replays in order; nothing was lost, nothing acked was invented.
    let server = TestServer::start_with_db(&db).await;
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-chaos", &secret).await;
    for (id, text) in [("1", "c1"), ("2", "c2"), ("3", "c3")] {
        let f = gw.next_frame().await.expect(text);
        assert_buffered_inbound(&f, id, text);
        gw.ack(id).await;
    }
    assert!(gw.next_frame_within(SHORT).await.is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn wake_poke_fires_once_per_cooldown_window() {
    // A tiny wake target that counts GETs.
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

    // Provision (not enroll) so the wakeUrl lands on the instance record.
    let server = TestServer::start().await;
    let resp: Value = server
        .http
        .post(format!("{}/relay/provision", server.base))
        .bearer_auth(PROVISION_TOKEN)
        .json(&json!({
            "gatewayId": "gw-wake", "platform": "echo", "botId": "b",
            "routeKeys": [], "wakeUrl": format!("http://{wake_addr}/wake"),
        }))
        .send()
        .await
        .expect("provision")
        .json()
        .await
        .expect("provision json");
    let secret = resp["secret"].as_str().expect("secret").to_string();

    // First buffered event (no session) pokes; the second is not "first" so
    // it must not.
    server.inject("gw-wake", "chat-1", "w1").await;
    server.inject("gw-wake", "chat-1", "w2").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "exactly one poke for the backlog"
    );

    // Drain the backlog, then strand a NEW first-buffered event: the cooldown
    // (60s in the test config) suppresses the second poke.
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-wake", &secret).await;
    for id in ["1", "2"] {
        let f = gw.next_frame().await.expect("drain");
        assert_eq!(f["bufferId"], *id);
        gw.ack(id).await;
    }
    drop(gw);
    tokio::time::sleep(Duration::from_millis(200)).await; // session deregisters
    server.inject("gw-wake", "chat-1", "w3").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "cooldown suppresses the second poke"
    );
}
