//! Shared test harness: an in-process connector instance and a WS client that
//! plays the gateway role with the pinned transport's exact wire behavior
//! (newline-delimited JSON, HMAC bearer upgrade).
//!
//! Compiled separately into each test binary, so any one binary uses only a
//! subset of these helpers.
#![allow(dead_code)]

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;

pub const ADMIN_TOKEN: &str = "test-admin-token";
pub const PROVISION_TOKEN: &str = "test-provision-token";

pub struct TestServer {
    pub base: String,
    pub http: reqwest::Client,
    pub state: hermes_relay_connector::state::AppState,
    serve_task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    /// Fresh server on an in-memory database.
    pub async fn start() -> Self {
        Self::start_with_db(":memory:").await
    }

    /// Server on a specific database path — reuse the path across instances to
    /// simulate a connector restart (the durable-buffer obligation).
    pub async fn start_with_db(db_path: &str) -> Self {
        Self::start_configured(db_path, |_| {}).await
    }

    /// Server with test-specific config tweaks applied on top of the defaults.
    pub async fn start_configured(
        db_path: &str,
        tweak: impl FnOnce(&mut hermes_relay_connector::config::Config),
    ) -> Self {
        let mut cfg = hermes_relay_connector::config::Config {
            listen: "127.0.0.1:0".into(),
            admin_listen: None,
            db_path: db_path.into(),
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
        tweak(&mut cfg);
        let (state, router) = hermes_relay_connector::build(cfg).await.expect("build app");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let serve_task = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .expect("serve");
        });
        Self {
            base: format!("http://{addr}"),
            http: reqwest::Client::new(),
            state,
            serve_task,
        }
    }

    /// Kill this connector instance (simulates a crash — no graceful anything).
    pub fn shutdown(self) {
        self.serve_task.abort();
    }

    pub async fn admin_post(&self, path: &str, body: Value) -> Value {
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

    pub async fn enroll(&self, gateway_id: &str) -> (String, String) {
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

    /// Inject an echo inbound message; returns the response body
    /// (`{delivered:true}` or `{buffered:true, bufferId}`).
    pub async fn inject(&self, gateway_id: &str, chat_id: &str, text: &str) -> Value {
        self.admin_post(
            "/echo/inbound",
            json!({ "gatewayId": gateway_id, "chatId": chat_id, "text": text }),
        )
        .await
    }
}

pub struct FakeGateway {
    pub ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    buf: String,
}

impl FakeGateway {
    pub async fn dial(base: &str, bearer_token: Option<&str>) -> Self {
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

    /// Dial with a valid token and complete the hello→descriptor handshake.
    pub async fn dial_and_handshake(base: &str, gateway_id: &str, secret: &str) -> Self {
        let mut gw = Self::dial(base, Some(&upgrade_token(gateway_id, secret))).await;
        gw.send_frame(json!({ "type": "hello", "platform": "echo", "botId": "bot-1" }))
            .await;
        let frame = gw.next_frame().await.expect("descriptor frame");
        assert_eq!(frame["type"], "descriptor");
        gw
    }

    pub async fn send_frame(&mut self, frame: Value) {
        let line = format!("{frame}\n");
        self.ws.send(Message::text(line)).await.expect("ws send");
    }

    pub async fn ack(&mut self, buffer_id: &str) {
        self.send_frame(json!({ "type": "inbound_ack", "bufferId": buffer_id }))
            .await;
    }

    /// Next parsed frame; Err(Some(code)) on a Close frame, Err(None) on EOF.
    pub async fn next_frame(&mut self) -> Result<Value, Option<u16>> {
        self.next_frame_within(std::time::Duration::from_secs(5))
            .await
            .expect("ws read timed out")
    }

    /// Like `next_frame` but returns None on timeout instead of panicking —
    /// used to assert that NOTHING arrives (e.g. stop-and-wait, idle flip).
    pub async fn next_frame_within(
        &mut self,
        timeout: std::time::Duration,
    ) -> Option<Result<Value, Option<u16>>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(idx) = self.buf.find('\n') {
                let line: String = self.buf.drain(..=idx).collect();
                let line = line.trim();
                if !line.is_empty() {
                    return Some(Ok(serde_json::from_str(line).expect("frame json")));
                }
                continue;
            }
            let msg = match tokio::time::timeout_at(deadline, self.ws.next()).await {
                Ok(msg) => msg,
                Err(_) => return None,
            };
            match msg {
                Some(Ok(Message::Text(t))) => self.buf.push_str(&t),
                Some(Ok(Message::Close(frame))) => {
                    return Some(Err(frame.map(|f| u16::from(f.code))));
                }
                Some(Ok(_)) => continue,
                Some(Err(_)) | None => return Some(Err(None)),
            }
        }
    }
}

pub fn upgrade_token(gateway_id: &str, secret: &str) -> String {
    hermes_relay_connector::auth::make_token(
        gateway_id,
        secret,
        300,
        hermes_relay_connector::store::now_unix(),
    )
}

/// A scratch SQLite path in a fresh temp dir (caller cleans up the dir).
pub fn scratch_db() -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!(
        "hrc-test-{}",
        hermes_relay_connector::store::random_hex_32()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db = dir.join("hrc.db").to_string_lossy().to_string();
    (dir, db)
}
