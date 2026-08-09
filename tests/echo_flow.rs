//! End-to-end R1 flow over real sockets: enroll → authenticated WS upgrade →
//! hello/descriptor handshake → inbound injection → outbound echo →
//! going_idle ack → revocation close 4401 → bad-auth close 4401.
//!
//! The WS client here plays the gateway role with the exact wire behavior of
//! the pinned `WebSocketRelayTransport` (newline-delimited JSON, HMAC bearer
//! upgrade); cross-language conformance against the real Python transport
//! lives in `conformance/`.

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;

const ADMIN_TOKEN: &str = "test-admin-token";

struct TestServer {
    base: String,
    http: reqwest::Client,
}

impl TestServer {
    async fn start() -> Self {
        let cfg = hermes_relay_connector::config::Config {
            listen: "127.0.0.1:0".into(),
            db_path: ":memory:".into(),
            admin_token: ADMIN_TOKEN.into(),
            provision_token: Some("test-provision-token".into()),
            tenant: "test-tenant".into(),
        };
        let (_state, router) = hermes_relay_connector::build(cfg).await.expect("build app");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve");
        });
        Self {
            base: format!("http://{addr}"),
            http: reqwest::Client::new(),
        }
    }

    async fn admin_post(&self, path: &str, body: Value) -> Value {
        self.http
            .post(format!("{}{path}", self.base))
            .bearer_auth(ADMIN_TOKEN)
            .json(&body)
            .send()
            .await
            .expect("request")
            .json()
            .await
            .expect("json body")
    }

    async fn enroll(&self, gateway_id: &str) -> (String, String) {
        let minted = self.admin_post("/admin/v1/enroll-tokens", json!({})).await;
        let token = minted["token"].as_str().expect("token").to_string();
        let resp: Value = self
            .http
            .post(format!("{}/relay/enroll", self.base))
            .json(&json!({ "enrollmentToken": token, "gatewayId": gateway_id }))
            .send()
            .await
            .expect("enroll request")
            .json()
            .await
            .expect("enroll json");
        (
            resp["secret"].as_str().expect("secret").to_string(),
            resp["tenant"].as_str().expect("tenant").to_string(),
        )
    }
}

struct FakeGateway {
    ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    buf: String,
}

impl FakeGateway {
    async fn dial(base: &str, bearer_token: Option<&str>) -> Self {
        let ws_url = format!("{}/relay", base.replace("http://", "ws://"));
        let mut request = ws_url.into_client_request().expect("ws request");
        if let Some(token) = bearer_token {
            request.headers_mut().insert(
                "Authorization",
                format!("Bearer {token}").parse().expect("header"),
            );
        }
        let (ws, _) = tokio_tungstenite::connect_async(request)
            .await
            .expect("ws connect");
        Self {
            ws,
            buf: String::new(),
        }
    }

    async fn send_frame(&mut self, frame: Value) {
        let line = format!("{frame}\n");
        self.ws.send(Message::text(line)).await.expect("ws send");
    }

    /// Next parsed frame, or None if the peer closed. Returns Err(code) on a
    /// Close frame so tests can assert 4401.
    async fn next_frame(&mut self) -> Result<Value, Option<u16>> {
        loop {
            if let Some(idx) = self.buf.find('\n') {
                let line: String = self.buf.drain(..=idx).collect();
                let line = line.trim();
                if !line.is_empty() {
                    return Ok(serde_json::from_str(line).expect("frame json"));
                }
                continue;
            }
            let msg = tokio::time::timeout(std::time::Duration::from_secs(5), self.ws.next())
                .await
                .expect("ws read timed out");
            match msg {
                Some(Ok(Message::Text(t))) => self.buf.push_str(&t),
                Some(Ok(Message::Close(frame))) => {
                    return Err(frame.map(|f| u16::from(f.code)));
                }
                Some(Ok(_)) => continue,
                Some(Err(_)) | None => return Err(None),
            }
        }
    }
}

fn upgrade_token(gateway_id: &str, secret: &str) -> String {
    hermes_relay_connector::auth::make_token(
        gateway_id,
        secret,
        300,
        hermes_relay_connector::store::now_unix(),
    )
}

#[tokio::test]
async fn full_echo_conversation_flow() {
    let server = TestServer::start().await;
    let (secret, tenant) = server.enroll("gw-echo").await;
    assert_eq!(tenant, "test-tenant");

    let mut gw = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-echo", &secret))).await;

    // Handshake: hello → descriptor with the 9 required fields.
    gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "bot-1" }))
        .await;
    let frame = gw.next_frame().await.expect("descriptor frame");
    assert_eq!(frame["type"], "descriptor");
    let d = &frame["descriptor"];
    assert_eq!(d["contract_version"], 1);
    assert_eq!(d["platform"], "echo");
    assert_eq!(d["len_unit"], "chars");
    assert!(d["max_message_length"].as_u64().unwrap() > 0);
    assert!(d["supported_ops"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "send"));

    // Inbound injection via the echo API reaches the gateway as a live
    // (bufferId-less) inbound frame with a well-formed MessageEvent.
    let delivered = server
        .admin_post(
            "/echo/inbound",
            json!({ "gatewayId": "gw-echo", "chatId": "chat-1", "text": "hello agent" }),
        )
        .await;
    assert_eq!(delivered["delivered"], true);
    let inbound = gw.next_frame().await.expect("inbound frame");
    assert_eq!(inbound["type"], "inbound");
    assert!(
        inbound.get("bufferId").is_none(),
        "live delivery must not carry bufferId"
    );
    let event = &inbound["event"];
    assert_eq!(event["text"], "hello agent");
    let source = &event["source"];
    for key in [
        "platform",
        "chat_id",
        "chat_type",
        "chat_name",
        "user_id",
        "user_name",
        "thread_id",
        "chat_topic",
    ] {
        assert!(
            source.get(key).is_some(),
            "always-present SessionSource key {key} missing"
        );
    }

    // Outbound send → success + message_id; edit → success; typing → success.
    gw.send_frame(json!({
        "type": "outbound", "requestId": "r1",
        "action": { "op": "send", "chat_id": "chat-1", "content": "reply!" },
    }))
    .await;
    let result = gw.next_frame().await.expect("outbound_result");
    assert_eq!(result["type"], "outbound_result");
    assert_eq!(result["requestId"], "r1");
    assert_eq!(result["result"]["success"], true);
    let message_id = result["result"]["message_id"]
        .as_str()
        .expect("message_id")
        .to_string();

    gw.send_frame(json!({
        "type": "outbound", "requestId": "r2",
        "action": { "op": "edit", "chat_id": "chat-1", "message_id": message_id, "content": "reply, edited" },
    }))
    .await;
    let result = gw.next_frame().await.expect("edit result");
    assert_eq!(result["result"]["success"], true);

    // Two frames in ONE ws message + a partial continuation must both parse
    // (framing obligation from the verified baseline).
    let combined = format!(
        "{}\n{}\n",
        json!({ "type": "outbound", "requestId": "r3", "action": { "op": "typing", "chat_id": "chat-1" } }),
        json!({ "type": "outbound", "requestId": "r4", "action": { "op": "get_chat_info", "chat_id": "chat-1" } }),
    );
    gw.ws
        .send(Message::text(combined))
        .await
        .expect("send combined");
    let r3 = gw.next_frame().await.expect("r3");
    let r4 = gw.next_frame().await.expect("r4");
    assert_eq!(r3["requestId"], "r3");
    assert_eq!(r4["requestId"], "r4");
    assert_eq!(r4["result"]["chat_info"]["type"], "dm");

    // Unsupported op → structured failure, never a dropped request.
    gw.send_frame(json!({
        "type": "outbound", "requestId": "r5", "action": { "op": "send_media", "chat_id": "c" },
    }))
    .await;
    let r5 = gw.next_frame().await.expect("r5");
    assert_eq!(r5["result"]["success"], false);

    // going_idle → going_idle_ack (contract §3.2).
    gw.send_frame(json!({ "type": "going_idle" })).await;
    let ack = gw.next_frame().await.expect("going_idle_ack");
    assert_eq!(ack["type"], "going_idle_ack");

    // The outbox recorded every executed action for conformance assertion.
    let outbox = server
        .http
        .get(format!("{}/echo/outbox", server.base))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("outbox")
        .json::<Value>()
        .await
        .expect("outbox json");
    let ops: Vec<&str> = outbox["actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["action"]["op"].as_str())
        .collect();
    assert_eq!(
        ops,
        vec!["send", "edit", "typing", "get_chat_info", "send_media"]
    );
}

#[tokio::test]
async fn revocation_closes_live_session_with_4401() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-revoke").await;
    let mut gw = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-revoke", &secret))).await;
    gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "b" }))
        .await;
    gw.next_frame().await.expect("descriptor");

    let resp = server
        .admin_post("/admin/v1/instances/gw-revoke/revoke", json!({}))
        .await;
    assert_eq!(resp["revoked"], true);
    assert_eq!(resp["closedSessions"], 1);

    // The live socket must close with 4401 (post-handshake ⇒ the pinned
    // gateway latches terminal revocation).
    match gw.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401),
        other => panic!("expected close 4401, got {other:?}"),
    }

    // A re-dial with the revoked secret is also rejected 4401.
    let mut gw2 = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-revoke", &secret))).await;
    match gw2.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401),
        other => panic!("expected close 4401 on re-dial, got {other:?}"),
    }
}

#[tokio::test]
async fn bad_or_missing_auth_closes_4401() {
    let server = TestServer::start().await;
    server.enroll("gw-auth").await;

    // No Authorization header at all.
    let mut no_auth = FakeGateway::dial(&server.base, None).await;
    match no_auth.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401),
        other => panic!("expected 4401, got {other:?}"),
    }

    // Well-formed token under the WRONG secret.
    let mut bad = FakeGateway::dial(
        &server.base,
        Some(&upgrade_token("gw-auth", "wrong-secret")),
    )
    .await;
    match bad.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401),
        other => panic!("expected 4401, got {other:?}"),
    }

    // Unknown gateway id.
    let mut ghost = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-ghost", "s"))).await;
    match ghost.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 4401),
        other => panic!("expected 4401, got {other:?}"),
    }
}

#[tokio::test]
async fn secret_rotation_keeps_prior_secret_verifying() {
    let server = TestServer::start().await;
    let (old_secret, _) = server.enroll("gw-rotate").await;
    // Second enrollment (new token) rotates in a new secret.
    let (new_secret, _) = server.enroll("gw-rotate").await;
    assert_ne!(old_secret, new_secret);

    // BOTH secrets authenticate during the rotation window.
    for secret in [&new_secret, &old_secret] {
        let mut gw =
            FakeGateway::dial(&server.base, Some(&upgrade_token("gw-rotate", secret))).await;
        gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "b" }))
            .await;
        let frame = gw.next_frame().await.expect("descriptor");
        assert_eq!(frame["type"], "descriptor");
    }
}

#[tokio::test]
async fn provision_endpoint_round_trip() {
    let server = TestServer::start().await;
    // Wrong/absent provision credential is rejected.
    let denied = server
        .http
        .post(format!("{}/relay/provision", server.base))
        .bearer_auth("nope")
        .json(&json!({ "gatewayId": "gw-p", "platform": "echo", "botId": "b" }))
        .send()
        .await
        .expect("request");
    assert_eq!(denied.status(), 401);

    let resp: Value = server
        .http
        .post(format!("{}/relay/provision", server.base))
        .bearer_auth("test-provision-token")
        .json(&json!({
            "gatewayId": "gw-p", "platform": "echo", "botId": "b",
            "gatewayEndpoint": "", "routeKeys": ["k1"],
            "instanceId": "inst-9", "wakeUrl": "http://localhost:9/wake",
        }))
        .send()
        .await
        .expect("provision")
        .json()
        .await
        .expect("provision json");
    assert!(resp["secret"].as_str().is_some());
    assert_eq!(resp["gatewayId"], "gw-p");
    assert_eq!(resp["routeKeys"][0], "k1");

    // The minted secret authenticates the WS upgrade.
    let secret = resp["secret"].as_str().unwrap();
    let mut gw = FakeGateway::dial(&server.base, Some(&upgrade_token("gw-p", secret))).await;
    gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "b" }))
        .await;
    assert_eq!(
        gw.next_frame().await.expect("descriptor")["type"],
        "descriptor"
    );
}
