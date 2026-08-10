//! Chunk E (#14): the Prometheus surface, scraped after real traffic —
//! buffering, wake poke, drain, outbound, and an auth failure all leave
//! their marks.

mod common;

use common::{upgrade_token, FakeGateway, TestServer};
use serde_json::json;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

async fn scrape(server: &TestServer) -> String {
    server
        .http
        .get(format!("{}/metrics", server.base))
        .send()
        .await
        .expect("scrape")
        .text()
        .await
        .expect("body")
}

fn metric_value(body: &str, line_prefix: &str) -> Option<f64> {
    body.lines()
        .find(|l| l.starts_with(line_prefix))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
}

#[tokio::test]
async fn metrics_reflect_real_traffic() {
    // Wake stub so the poke path fires for real.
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
    tokio::spawn(async move { axum::serve(wake_listener, wake_router).await.unwrap() });

    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-metrics").await;
    server
        .http
        .patch(format!("{}/admin/v1/instances/gw-metrics", server.base))
        .bearer_auth(common::ADMIN_TOKEN)
        .json(&json!({ "wakeUrl": format!("http://{wake_addr}/wake") }))
        .send()
        .await
        .expect("patch wake url");

    // Offline inbound: buffers durably and pokes.
    let resp = server.inject("gw-metrics", "chat-1", "queued").await;
    assert_eq!(resp["buffered"], true);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let body = scrape(&server).await;
    assert_eq!(
        metric_value(&body, "hrc_buffered_events{gateway_id=\"gw-metrics\"}"),
        Some(1.0),
        "buffer depth gauge:\n{body}"
    );
    assert_eq!(
        metric_value(&body, "hrc_wake_pokes_total{outcome=\"sent\"}"),
        Some(1.0)
    );
    assert_eq!(metric_value(&body, "hrc_connected_gateways"), Some(0.0));

    // Reconnect: drain the backlog (closing the wake→reconnect measurement),
    // then act once (outbound) and fail one auth (4401 close).
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-metrics", &secret).await;
    let frame = gw.next_frame().await.expect("replay");
    gw.ack(frame["bufferId"].as_str().expect("bufferId")).await;
    gw.send_frame(json!({
        "type": "outbound", "requestId": "r1",
        "action": { "op": "send", "chat_id": "chat-1", "content": "hi" },
    }))
    .await;
    gw.next_frame().await.expect("outbound_result");
    let mut bad = FakeGateway::dial(
        &server.base,
        Some(&upgrade_token("gw-metrics", "wrong-secret")),
    )
    .await;
    let _ = bad.next_frame().await;

    let body = scrape(&server).await;
    assert_eq!(
        metric_value(&body, "hrc_buffered_events{gateway_id=\"gw-metrics\"}"),
        Some(0.0),
        "backlog drained"
    );
    assert_eq!(metric_value(&body, "hrc_connected_gateways"), Some(1.0));
    assert!(
        metric_value(&body, "hrc_inbound_events_total").unwrap_or(0.0) >= 1.0,
        "inbound counted"
    );
    assert_eq!(
        metric_value(&body, "hrc_outbound_actions_total{action=\"send\"}"),
        Some(1.0)
    );
    assert!(
        metric_value(&body, "hrc_wake_to_reconnect_seconds_count").unwrap_or(0.0) >= 1.0,
        "wake→reconnect cycle observed:\n{body}"
    );
    assert!(
        metric_value(&body, "hrc_drain_duration_seconds_count").unwrap_or(0.0) >= 1.0,
        "drain observed"
    );
    assert!(
        metric_value(&body, "hrc_closes_4401_total").unwrap_or(0.0) >= 1.0,
        "bad upgrade counted"
    );
}
