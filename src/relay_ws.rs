//! The `/relay` WebSocket endpoint: HMAC bearer auth on the upgrade, then the
//! per-connection session loop speaking newline-delimited JSON frames.
//!
//! Auth outcome delivery: the gateway learns rejection from WS close code 4401
//! (private-use). We therefore ACCEPT the upgrade and immediately close 4401
//! rather than failing the HTTP upgrade — an HTTP-level reject would surface as
//! a different exception class in the client and never engage its 4401
//! cold-start/terminal-revocation logic (`ws_transport.py` `_close_code_of`).

use crate::auth;
use crate::protocol::{CapabilityDescriptor, ConnectorFrame, GatewayFrame, LineAssembler};
use crate::state::{AppState, SessionCommand};
use crate::store::now_unix;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// WS close code for unauthorized/revoked upgrades (contract §6.1).
pub const CLOSE_UNAUTHORIZED: u16 = 4401;

pub async fn relay_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let auth_outcome = authenticate(&state, &headers).await;
    ws.on_upgrade(move |socket| session(socket, state, auth_outcome))
}

/// Verify the `Authorization: Bearer` upgrade token against the gateway's
/// stored rotation verify list. Returns the authenticated gateway_id.
async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<String, &'static str> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or("missing bearer")?;
    let gateway_id = auth::peek_payload(token).ok_or("malformed token")?;
    let record = state
        .store
        .get_gateway(&gateway_id)
        .await
        .map_err(|_| "store error")?
        .ok_or("unknown gateway")?;
    if record.revoked {
        return Err("revoked");
    }
    auth::verify_token(token, &record.secrets, now_unix()).ok_or("bad signature")?;
    Ok(gateway_id)
}

async fn session(mut socket: WebSocket, state: AppState, auth: Result<String, &'static str>) {
    let gateway_id = match auth {
        Ok(id) => id,
        Err(reason) => {
            info!(reason, "relay upgrade rejected; closing 4401");
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: CLOSE_UNAUTHORIZED,
                    reason: "unauthorized".into(),
                })))
                .await;
            return;
        }
    };

    // Writer channel: everything leaving this socket goes through one sender so
    // inbound injection (echo API / future buffer replay) and frame replies
    // never interleave partial writes.
    let (tx, mut rx) = mpsc::channel::<SessionCommand>(64);
    let handle = state.register_session(&gateway_id, tx);
    info!(
        gateway_id,
        session_id = handle.session_id,
        "relay session connected"
    );

    let mut assembler = LineAssembler::default();
    // Identities this gateway hello'd (platform, bot_id); first = default.
    let mut identities: Vec<(String, String)> = Vec::new();

    loop {
        tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(SessionCommand::Frame(frame)) => {
                    if socket.send(Message::Text(frame.to_wire().into())).await.is_err() {
                        break;
                    }
                }
                Some(SessionCommand::Close(code)) => {
                    info!(gateway_id, code, "closing relay session by command");
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame { code, reason: "revoked".into() })))
                        .await;
                    break;
                }
                None => break,
            },
            msg = socket.recv() => {
                let Some(Ok(msg)) = msg else { break };
                let chunk = match &msg {
                    Message::Text(t) => t.as_str().to_string(),
                    Message::Binary(b) => match std::str::from_utf8(b) {
                        Ok(s) => s.to_string(),
                        Err(_) => {
                            warn!(gateway_id, "dropping non-utf8 binary ws message");
                            continue;
                        }
                    },
                    Message::Close(_) => break,
                    // Ping/pong handled by axum.
                    _ => continue,
                };
                for line in assembler.push(&chunk) {
                    if let Some(reply_frames) =
                        handle_line(&state, &gateway_id, &mut identities, &line).await
                    {
                        for frame in reply_frames {
                            if socket.send(Message::Text(frame.to_wire().into())).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    state.deregister_session(&handle);
    info!(
        gateway_id,
        session_id = handle.session_id,
        "relay session closed"
    );
}

/// Handle one parsed frame line; returns frames to send back, if any.
async fn handle_line(
    state: &AppState,
    gateway_id: &str,
    identities: &mut Vec<(String, String)>,
    line: &str,
) -> Option<Vec<ConnectorFrame>> {
    let frame: GatewayFrame = match serde_json::from_str(line) {
        Ok(f) => f,
        Err(err) => {
            warn!(gateway_id, %err, "skipping malformed frame");
            return None;
        }
    };
    match frame {
        GatewayFrame::Hello {
            platform,
            bot_id,
            command_manifest,
        } => {
            debug!(gateway_id, platform, bot_id, "hello");
            if command_manifest.is_some() {
                // Consumed by the Discord adapter in R3 (global slash-command
                // reconciliation); accepted and ignored until then.
                debug!(
                    gateway_id,
                    "hello carried a command_manifest (ignored in R1)"
                );
            }
            if !identities.iter().any(|(p, _)| p == &platform) {
                identities.push((platform.clone(), bot_id));
            }
            // One descriptor per hello'd identity; the FIRST resolves the
            // gateway's handshake() (contract §1 / Phase 1.5 Shape A).
            Some(vec![ConnectorFrame::Descriptor {
                descriptor: CapabilityDescriptor::echo(&platform),
            }])
        }
        GatewayFrame::Outbound {
            request_id,
            action,
            platform,
            ..
        } => {
            let result = execute_echo_action(state, gateway_id, &action, platform.as_deref());
            Some(vec![ConnectorFrame::OutboundResult { request_id, result }])
        }
        GatewayFrame::InboundAck { buffer_id } => {
            // R2 wires this to the durable buffer cursor; live deliveries in R1
            // never carry a bufferId, so an ack here is unexpected but harmless.
            debug!(gateway_id, buffer_id, "inbound_ack (buffer lands in R2)");
            None
        }
        GatewayFrame::Interrupt {
            session_key,
            reason,
        } => {
            // Echo has no running turns to stop; record it for test assertion.
            state.echo_record(json!({
                "kind": "interrupt",
                "gateway_id": gateway_id,
                "session_key": session_key,
                "reason": reason,
            }));
            None
        }
        GatewayFrame::GoingIdle {} => {
            // Contract §3.2: ack the buffered-only flip. The durable flip
            // itself lands with the R2 buffer; acking is still correct here
            // because R1 has no live platform traffic to lose.
            info!(gateway_id, "going_idle → ack");
            Some(vec![ConnectorFrame::GoingIdleAck {}])
        }
        GatewayFrame::Unknown => {
            debug!(gateway_id, "ignoring unknown frame type (additive-compat)");
            None
        }
    }
}

/// The echo platform's outbound executor: succeed on the legacy op set, record
/// everything for test assertion, and shape results exactly as the contract §4
/// table specifies.
fn execute_echo_action(
    state: &AppState,
    gateway_id: &str,
    action: &Value,
    platform: Option<&str>,
) -> Value {
    let op = action.get("op").and_then(Value::as_str).unwrap_or("");
    state.echo_record(json!({
        "kind": "outbound",
        "gateway_id": gateway_id,
        "platform": platform,
        "action": action,
    }));
    match op {
        "send" | "follow_up" => json!({
            "success": true,
            "message_id": state.next_echo_message_id(),
        }),
        "edit" | "typing" => json!({ "success": true }),
        "get_chat_info" => {
            let chat_id = action.get("chat_id").and_then(Value::as_str).unwrap_or("");
            json!({
                "success": true,
                "chat_info": { "name": format!("echo:{chat_id}"), "type": "dm" },
            })
        }
        other => json!({
            "success": false,
            "error": format!("unsupported op: {other}"),
        }),
    }
}
