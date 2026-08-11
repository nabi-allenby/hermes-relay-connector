//! The `/relay` WebSocket endpoint: HMAC bearer auth on the upgrade, then the
//! per-connection session actor speaking newline-delimited JSON frames.
//!
//! Auth outcome delivery: the gateway learns rejection from WS close code 4401
//! (private-use). We therefore ACCEPT the upgrade and immediately close 4401
//! rather than failing the HTTP upgrade — an HTTP-level reject would surface as
//! a different exception class in the client and never engage its 4401
//! cold-start/terminal-revocation logic (`ws_transport.py` `_close_code_of`).
//!
//! ## Delivery state machine (contract §3.2)
//!
//! Every inbound event for a connected gateway flows through this actor, which
//! serializes the live-vs-buffered decision (no cross-task races):
//!
//! - Before the first `hello`, and while idle-flipped, events buffer durably.
//! - On `hello`: reply descriptor, then DRAIN — replay the oldest pending
//!   buffer entry with its `bufferId` and wait for the matching `inbound_ack`
//!   before sending the next (stop-and-wait keeps in-order, ack-gated,
//!   exactly-once-observable semantics trivial to reason about).
//! - When the buffer empties, the flip is cleared (guarded against racing
//!   appends) and live delivery (no `bufferId`) resumes.
//! - `going_idle` durably sets the flip FIRST, then acks — after the ack every
//!   event buffers until the next handshake's drain.

use crate::auth;
use crate::protocol::{CapabilityDescriptor, ConnectorFrame, GatewayFrame, LineAssembler};
use crate::state::{AppState, SessionCommand};
use crate::store::now_unix;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::{json, Value};
use tracing::{debug, info, warn};

/// WS close code for unauthorized/revoked upgrades (contract §6.1).
pub const CLOSE_UNAUTHORIZED: u16 = 4401;

/// RFC 6455 "Going Away" — the graceful-shutdown close (#11). Deliberately
/// NOT 4401: a post-handshake 4401 latches terminal revocation client-side,
/// while 1001 leaves the gateway's reconnect supervisor free to redial.
pub const CLOSE_GOING_AWAY: u16 = 1001;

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
    let record = match state
        .store
        .get_gateway(&gateway_id)
        .await
        .map_err(|_| "store error")?
    {
        Some(record) => record,
        None => {
            // #21: burn one HMAC against a dummy secret so an unknown id
            // costs the same as a known-id-bad-signature — response timing
            // must not enumerate which gateway ids exist.
            let dummy = ["dummy-secret-timing-equalizer".to_string()];
            let _ = auth::verify_token(token, &dummy, now_unix());
            return Err("unknown gateway");
        }
    };
    if record.revoked {
        return Err("revoked");
    }
    auth::verify_token(token, &record.secrets, now_unix()).ok_or("bad signature")?;
    Ok(gateway_id)
}

/// Per-connection delivery state. All transitions happen inside the session's
/// single select loop, so live-vs-buffered decisions are serialized.
struct SessionCtx {
    state: AppState,
    gateway_id: String,
    /// (platform, bot_id) pairs hello'd on this connection; first = default.
    identities: Vec<(String, String)>,
    /// First hello seen — drain and delivery are armed only after it.
    helloed: bool,
    /// going_idle received on THIS connection: buffer-only until re-handshake.
    idle_flipped: bool,
    /// Buffer known-empty and flip clear ⇒ live delivery allowed.
    live_ok: bool,
    /// The seq of the buffered delivery currently awaiting its inbound_ack.
    pending: Option<i64>,
    /// First buffered send of this session's drain, for the drain-duration
    /// histogram (observed when the flip clears).
    drain_started: Option<std::time::Instant>,
}

impl SessionCtx {
    /// Advance the drain: send the oldest pending entry as a buffered delivery
    /// and wait for its ack; when the buffer empties, clear the flip and go
    /// live. Stop-and-wait: at most one bufferId in flight.
    async fn pump(&mut self, out: &mut Vec<ConnectorFrame>) {
        if !self.helloed || self.idle_flipped || self.pending.is_some() {
            return;
        }
        match self.state.store.next_unacked(&self.gateway_id).await {
            Ok(Some((seq, event))) => {
                self.pending = Some(seq);
                self.live_ok = false;
                self.drain_started
                    .get_or_insert_with(std::time::Instant::now);
                self.state.touch_inbound(&self.gateway_id);
                out.push(ConnectorFrame::Inbound {
                    event,
                    buffer_id: Some(seq.to_string()),
                });
            }
            Ok(None) => {
                match self.state.store.clear_flip_if_empty(&self.gateway_id).await {
                    Ok(true) => {
                        if let Some(started) = self.drain_started.take() {
                            self.state
                                .metrics
                                .observe_drain(started.elapsed().as_secs_f64());
                        }
                        self.live_ok = true;
                    }
                    Ok(false) => {
                        // An append raced the clear; drain the straggler.
                        Box::pin(self.pump(out)).await;
                    }
                    Err(err) => warn!(gateway_id = self.gateway_id, %err, "flip clear failed"),
                }
            }
            Err(err) => warn!(gateway_id = self.gateway_id, %err, "buffer read failed"),
        }
    }

    /// Route one inbound event: live when the gateway is drained and serving,
    /// durably buffered otherwise.
    async fn deliver(&mut self, event: Value, out: &mut Vec<ConnectorFrame>) {
        if self.live_ok && !self.idle_flipped && self.pending.is_none() {
            self.state.touch_inbound(&self.gateway_id);
            out.push(ConnectorFrame::Inbound {
                event,
                buffer_id: None,
            });
            return;
        }
        if let Err(err) = self
            .state
            .store
            .append_buffer(&self.gateway_id, &event)
            .await
        {
            warn!(gateway_id = self.gateway_id, %err, "buffer append failed; event dropped");
            return;
        }
        self.pump(out).await;
    }

    /// Handle one parsed frame from the gateway; push replies onto `out`.
    async fn handle_frame(&mut self, frame: GatewayFrame, out: &mut Vec<ConnectorFrame>) {
        match frame {
            GatewayFrame::Hello {
                platform,
                bot_id,
                command_manifest,
            } => {
                debug!(gateway_id = self.gateway_id, platform, bot_id, "hello");
                if command_manifest.is_some() {
                    // Consumed by the Discord adapter in R3 (global
                    // slash-command reconciliation); accepted and ignored.
                    debug!(
                        gateway_id = self.gateway_id,
                        "hello carried a command_manifest (ignored)"
                    );
                }
                if !self.identities.iter().any(|(p, _)| p == &platform) {
                    self.identities.push((platform.clone(), bot_id));
                }
                // One descriptor per hello'd identity; the FIRST resolves the
                // gateway's handshake() (contract §1 / Phase 1.5 Shape A). A
                // discord hello gets the real platform descriptor when the
                // adapter is armed; anything else fronts the echo platform.
                let thread_ops = !self.state.cfg.disable_thread_ops;
                let descriptor = if platform == "discord" && self.state.discord.is_some() {
                    CapabilityDescriptor::discord(thread_ops)
                } else {
                    CapabilityDescriptor::echo(&platform, thread_ops)
                };
                out.push(ConnectorFrame::Descriptor { descriptor });
                // A NEW handshake is the §3.2 drain trigger: replay the
                // backlog ack-gated, then flip back to live.
                if !self.helloed {
                    self.helloed = true;
                    self.pump(out).await;
                }
            }
            GatewayFrame::Outbound {
                request_id,
                action,
                platform,
                ..
            } => {
                self.state.touch_outbound(&self.gateway_id);
                let op = action
                    .get("op")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let started = std::time::Instant::now();
                // Per-frame egress platform tag, falling back to the session's
                // default (first hello'd) identity — Phase 1.5 semantics.
                let target = platform
                    .clone()
                    .or_else(|| self.identities.first().map(|(p, _)| p.clone()))
                    .unwrap_or_else(|| "echo".to_string());
                let thread_op_disabled = self.state.cfg.disable_thread_ops
                    && matches!(op.as_str(), "thread_create" | "thread_rename");
                let result = if thread_op_disabled {
                    json!({
                        "success": false,
                        "error": "thread ops are disabled by deployment policy (HRC_DISABLE_THREAD_OPS)",
                    })
                } else {
                    match (&self.state.discord, target.as_str()) {
                        (Some(discord), "discord") => {
                            self.state.echo_record(json!({
                                "kind": "outbound",
                                "gateway_id": self.gateway_id,
                                "platform": "discord",
                                "action": action,
                            }));
                            discord.execute_action(&self.state.store, &action).await
                        }
                        _ => {
                            execute_echo_action(
                                &self.state,
                                &self.gateway_id,
                                &action,
                                platform.as_deref(),
                            )
                            .await
                        }
                    }
                };
                self.state
                    .metrics
                    .note_outbound(&op, started.elapsed().as_secs_f64());
                out.push(ConnectorFrame::OutboundResult { request_id, result });
            }
            GatewayFrame::InboundAck { buffer_id } => match buffer_id.parse::<i64>().ok() {
                Some(seq) if self.pending == Some(seq) => {
                    match self.state.store.ack_buffer(&self.gateway_id, seq).await {
                        Ok(_) => {
                            self.pending = None;
                            self.pump(out).await;
                        }
                        Err(err) => {
                            warn!(gateway_id = self.gateway_id, seq, %err, "buffer ack failed")
                        }
                    }
                }
                _ => {
                    // Stale/duplicate ack (e.g. from a prior connection) —
                    // harmless; the cursor only moves on the expected seq.
                    debug!(
                        gateway_id = self.gateway_id,
                        buffer_id, "ignoring unexpected inbound_ack"
                    );
                }
            },
            GatewayFrame::Interrupt {
                session_key,
                reason,
            } => {
                // Echo has no running turns to stop; record for assertion.
                self.state.echo_record(json!({
                    "kind": "interrupt",
                    "gateway_id": self.gateway_id,
                    "session_key": session_key,
                    "reason": reason,
                }));
            }
            GatewayFrame::GoingIdle {} => {
                // Contract §3.2: the flip is durable BEFORE the ack — after
                // going_idle_ack, an event landing here MUST buffer, so the
                // ack can only follow the committed flip.
                match self
                    .state
                    .store
                    .set_buffered_only(&self.gateway_id, true)
                    .await
                {
                    Ok(()) => {
                        self.idle_flipped = true;
                        self.live_ok = false;
                        info!(
                            gateway_id = self.gateway_id,
                            "going_idle → flipped buffered-only, acking"
                        );
                        out.push(ConnectorFrame::GoingIdleAck {});
                    }
                    Err(err) => {
                        // No durable flip ⇒ no ack; the gateway times out and
                        // proceeds, which the contract tolerates.
                        warn!(gateway_id = self.gateway_id, %err, "flip write failed; withholding going_idle_ack");
                    }
                }
            }
            GatewayFrame::Unknown => {
                debug!(
                    gateway_id = self.gateway_id,
                    "ignoring unknown frame type (additive-compat)"
                );
            }
        }
    }
}

async fn session(mut socket: WebSocket, state: AppState, auth: Result<String, &'static str>) {
    let gateway_id = match auth {
        Ok(id) => id,
        Err(reason) => {
            info!(reason, "relay upgrade rejected; closing 4401");
            state
                .metrics
                .closes_4401
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: CLOSE_UNAUTHORIZED,
                    reason: "unauthorized".into(),
                })))
                .await;
            return;
        }
    };

    // Command channel: inbound injection (echo API / R3 platform ingress) and
    // admin closes route through here so every socket write happens in this
    // one loop.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SessionCommand>(64);
    let handle = state.register_session(&gateway_id, tx);
    info!(
        gateway_id,
        session_id = handle.session_id,
        "relay session connected"
    );
    // Closes the wake→reconnect measurement when a poke preceded this dial.
    state.metrics.session_connected(&gateway_id);

    let mut ctx = SessionCtx {
        state: state.clone(),
        gateway_id: gateway_id.clone(),
        identities: Vec::new(),
        helloed: false,
        idle_flipped: false,
        live_ok: false,
        pending: None,
        drain_started: None,
    };
    let mut assembler = LineAssembler::default();
    let mut out: Vec<ConnectorFrame> = Vec::new();

    'session: loop {
        tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(SessionCommand::Inbound(event)) => ctx.deliver(event, &mut out).await,
                Some(SessionCommand::Frame(frame)) => out.push(frame),
                Some(SessionCommand::Close(code)) => {
                    info!(gateway_id, code, "closing relay session by command");
                    // 4401 latches terminal revocation client-side; 1001 is
                    // the graceful-shutdown goodbye (reconnect welcome).
                    let reason = if code == CLOSE_UNAUTHORIZED {
                        state.metrics.closes_4401.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        "revoked"
                    } else {
                        "going away"
                    };
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame { code, reason: reason.into() })))
                        .await;
                    break 'session;
                }
                None => break 'session,
            },
            msg = socket.recv() => {
                let Some(Ok(msg)) = msg else { break 'session };
                let chunk = match &msg {
                    Message::Text(t) => t.as_str().to_string(),
                    Message::Binary(b) => match std::str::from_utf8(b) {
                        Ok(s) => s.to_string(),
                        Err(_) => {
                            warn!(gateway_id, "dropping non-utf8 binary ws message");
                            continue;
                        }
                    },
                    Message::Close(_) => break 'session,
                    // Ping/pong handled by axum.
                    _ => continue,
                };
                for line in assembler.push(&chunk) {
                    match serde_json::from_str::<GatewayFrame>(&line) {
                        Ok(frame) => ctx.handle_frame(frame, &mut out).await,
                        Err(err) => warn!(gateway_id, %err, "skipping malformed frame"),
                    }
                }
            }
        }
        for frame in out.drain(..) {
            if socket
                .send(Message::Text(frame.to_wire().into()))
                .await
                .is_err()
            {
                break 'session;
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

/// The echo platform's outbound executor: succeed on the advertised op set,
/// record everything for test assertion, and shape results exactly as the
/// contract §4 table specifies. Thread ops (#31) mirror the Discord adapter's
/// guard semantics against the same created-thread memory, so the conformance
/// probe exercises the real decision logic without Discord.
async fn execute_echo_action(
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
    let platform_key = platform.unwrap_or("echo");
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
        "thread_create" => match crate::discord::thread_name(action) {
            Ok(name) => {
                let thread_id = state.next_echo_thread_id();
                if let Err(err) = state
                    .store
                    .remember_thread(platform_key, &thread_id, &name)
                    .await
                {
                    return json!({ "success": false, "error": format!("store error: {err}") });
                }
                json!({ "success": true, "thread_id": thread_id })
            }
            Err(error) => json!({ "success": false, "error": error }),
        },
        "thread_rename" => {
            let name = match crate::discord::thread_name(action) {
                Ok(name) => name,
                Err(error) => return json!({ "success": false, "error": error }),
            };
            let Some(thread_id) = action.get("message_id").and_then(Value::as_str) else {
                return json!({ "success": false, "error": "missing message_id (thread id)" });
            };
            let only_connector = action
                .get("only_if_connector_created")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let only_current = action.get("only_if_current_name").and_then(Value::as_str);
            let memory = match state
                .store
                .thread_memory_name(platform_key, thread_id)
                .await
            {
                Ok(memory) => memory,
                Err(err) => {
                    return json!({ "success": false, "error": format!("store error: {err}") })
                }
            };
            // Echo has no external truth: the current name IS the memory.
            if let Err(reason) = crate::discord::rename_guard(
                only_connector,
                only_current,
                memory.as_deref(),
                memory.as_deref(),
            ) {
                return json!({ "success": false, "error": reason });
            }
            if memory.is_some() {
                if let Err(err) = state
                    .store
                    .remember_thread(platform_key, thread_id, &name)
                    .await
                {
                    return json!({ "success": false, "error": format!("store error: {err}") });
                }
            }
            json!({ "success": true })
        }
        other => json!({
            "success": false,
            "error": format!("unsupported op: {other}"),
        }),
    }
}
