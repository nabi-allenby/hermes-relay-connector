//! Thread lifecycle ops (#31) over the echo platform: descriptor advertising,
//! `thread_create` result shape + created-thread memory, both `thread_rename`
//! no-clobber guard flavors, and the `HRC_DISABLE_THREAD_OPS` knob.

mod common;

use common::{upgrade_token, FakeGateway, TestServer};
use serde_json::{json, Value};

async fn outbound(gw: &mut FakeGateway, request_id: &str, action: Value) -> Value {
    gw.send_frame(json!({ "type": "outbound", "requestId": request_id, "action": action }))
        .await;
    let frame = gw.next_frame().await.expect("outbound_result");
    assert_eq!(frame["type"], "outbound_result");
    assert_eq!(frame["requestId"], request_id);
    frame["result"].clone()
}

#[tokio::test]
async fn thread_create_and_guarded_rename_flow() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-threads").await;
    let mut gw = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-threads", &secret))).await;

    gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "bot-1" }))
        .await;
    let descriptor = gw.next_frame().await.expect("descriptor");
    let ops = descriptor["descriptor"]["supported_ops"]
        .as_array()
        .expect("supported_ops");
    for op in ["thread_create", "thread_rename"] {
        assert!(
            ops.iter().any(|v| v == op),
            "descriptor must advertise {op}"
        );
    }
    assert_eq!(descriptor["descriptor"]["supports_threads"], true);

    // Create: contract result carries the new thread id.
    let created = outbound(
        &mut gw,
        "r-create",
        json!({ "op": "thread_create", "chat_id": "chan-1", "thread_name": "  space   talk  " }),
    )
    .await;
    assert_eq!(created["success"], true, "create failed: {created}");
    let thread_id = created["thread_id"]
        .as_str()
        .expect("thread_id")
        .to_string();

    // Connector-created guard passes (name memory matches) and refreshes the
    // memory to the new name.
    let renamed = outbound(
        &mut gw,
        "r-rename-1",
        json!({
            "op": "thread_rename",
            "chat_id": "chan-1",
            "message_id": thread_id,
            "thread_name": "space talk II",
            "only_if_connector_created": true,
        }),
    )
    .await;
    assert_eq!(renamed["success"], true, "guarded rename failed: {renamed}");

    // only_if_current_name against the STALE name now declines structurally.
    let declined = outbound(
        &mut gw,
        "r-rename-2",
        json!({
            "op": "thread_rename",
            "chat_id": "chan-1",
            "message_id": thread_id,
            "thread_name": "clobbered",
            "only_if_current_name": "space talk",
        }),
    )
    .await;
    assert_eq!(declined["success"], false);
    assert!(
        declined["error"]
            .as_str()
            .unwrap_or("")
            .contains("declined"),
        "expected a structured decline, got: {declined}"
    );

    // ...and against the CURRENT name it passes.
    let renamed2 = outbound(
        &mut gw,
        "r-rename-3",
        json!({
            "op": "thread_rename",
            "chat_id": "chan-1",
            "message_id": thread_id,
            "thread_name": "space talk III",
            "only_if_current_name": "space talk II",
        }),
    )
    .await;
    assert_eq!(renamed2["success"], true, "{renamed2}");

    // A thread the connector never created fails the connector-created guard.
    let foreign = outbound(
        &mut gw,
        "r-rename-4",
        json!({
            "op": "thread_rename",
            "chat_id": "chan-1",
            "message_id": "someone-elses-thread",
            "thread_name": "hijack",
            "only_if_connector_created": true,
        }),
    )
    .await;
    assert_eq!(foreign["success"], false);
    assert!(foreign["error"]
        .as_str()
        .unwrap_or("")
        .contains("not created by the connector"));

    // Missing thread_name is a structured error, not a dropped request.
    let unnamed = outbound(
        &mut gw,
        "r-create-2",
        json!({ "op": "thread_create", "chat_id": "chan-1" }),
    )
    .await;
    assert_eq!(unnamed["success"], false);
}

#[tokio::test]
async fn disable_thread_ops_knob_gates_descriptor_and_execution() {
    let server = TestServer::start_configured(":memory:", |cfg| {
        cfg.disable_thread_ops = true;
    })
    .await;
    let (secret, _) = server.enroll("gw-nothreads").await;
    let mut gw =
        FakeGateway::dial(&server.base, Some(&upgrade_token("gw-nothreads", &secret))).await;

    gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "bot-1" }))
        .await;
    let descriptor = gw.next_frame().await.expect("descriptor");
    let ops = descriptor["descriptor"]["supported_ops"]
        .as_array()
        .expect("supported_ops");
    assert!(
        !ops.iter()
            .any(|v| v == "thread_create" || v == "thread_rename"),
        "disabled deployments must not advertise thread ops: {ops:?}"
    );
    assert_eq!(descriptor["descriptor"]["supports_threads"], false);

    // A misbehaving gateway that sends one anyway gets a structured decline.
    let result = outbound(
        &mut gw,
        "r-blocked",
        json!({ "op": "thread_create", "chat_id": "chan-1", "thread_name": "nope" }),
    )
    .await;
    assert_eq!(result["success"], false);
    assert!(result["error"].as_str().unwrap_or("").contains("disabled"));
}
