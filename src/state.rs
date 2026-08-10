//! Shared application state: config, store, the live-session registry, and the
//! echo platform's in-memory outbox (R1 test surface, replaced by the Discord
//! adapter in R3).

use crate::config::Config;
use crate::protocol::ConnectorFrame;
use crate::store::Store;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Commands the session actor consumes.
#[derive(Debug)]
pub enum SessionCommand {
    /// An inbound event to route (live or durably buffered — the actor's
    /// delivery state machine decides; see relay_ws.rs).
    Inbound(Value),
    Frame(ConnectorFrame),
    /// Close the socket with this WS close code (4401 for revocation).
    Close(u16),
}

#[derive(Clone)]
pub struct SessionHandle {
    pub session_id: u64,
    pub gateway_id: String,
    pub tx: mpsc::Sender<SessionCommand>,
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub store: Store,
    /// The Discord platform adapter, when a bot token is configured.
    pub discord: Option<Arc<crate::discord::Discord>>,
    inner: Arc<Inner>,
}

struct Inner {
    /// gateway_id → live sessions (a gateway may hold several sockets briefly
    /// across reconnects; newest last).
    sessions: Mutex<HashMap<String, Vec<SessionHandle>>>,
    session_counter: AtomicU64,
    /// Echo platform: every outbound action the connector executed, for test
    /// assertion via GET /echo/outbox.
    echo_outbox: Mutex<Vec<Value>>,
    echo_msg_counter: AtomicU64,
    /// Wake-poke cooldown stamps (contract §3.3: one poke per cooldown window
    /// per instance, in-memory — a restart re-poking once is harmless).
    wake_stamps: Mutex<HashMap<String, std::time::Instant>>,
    /// Per-gateway activity timestamps for external idle sweepers (#7).
    /// In-memory by design: a connector restart clears them, and a sweeper
    /// must treat absent fields as "unknown — don't suspend yet", which is
    /// the conservative direction.
    activity: Mutex<HashMap<String, Activity>>,
}

/// Activity exposure for `GET /admin/v1/instances` (unix seconds).
#[derive(Clone, Copy, Default)]
pub struct Activity {
    /// Last event delivered TO the gateway (live or buffered replay).
    pub last_inbound_at: Option<u64>,
    /// Last outbound action the gateway asked the connector to execute.
    pub last_outbound_at: Option<u64>,
}

impl AppState {
    pub fn new(cfg: Config, store: Store, discord: Option<Arc<crate::discord::Discord>>) -> Self {
        Self {
            cfg: Arc::new(cfg),
            store,
            discord,
            inner: Arc::new(Inner {
                sessions: Mutex::new(HashMap::new()),
                session_counter: AtomicU64::new(1),
                echo_outbox: Mutex::new(Vec::new()),
                echo_msg_counter: AtomicU64::new(1),
                wake_stamps: Mutex::new(HashMap::new()),
                activity: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn register_session(
        &self,
        gateway_id: &str,
        tx: mpsc::Sender<SessionCommand>,
    ) -> SessionHandle {
        let handle = SessionHandle {
            session_id: self.inner.session_counter.fetch_add(1, Ordering::Relaxed),
            gateway_id: gateway_id.to_string(),
            tx,
        };
        self.inner
            .sessions
            .lock()
            .expect("sessions lock")
            .entry(gateway_id.to_string())
            .or_default()
            .push(handle.clone());
        handle
    }

    pub fn deregister_session(&self, handle: &SessionHandle) {
        let mut sessions = self.inner.sessions.lock().expect("sessions lock");
        if let Some(list) = sessions.get_mut(&handle.gateway_id) {
            list.retain(|h| h.session_id != handle.session_id);
            if list.is_empty() {
                sessions.remove(&handle.gateway_id);
            }
        }
    }

    /// The newest live session for a gateway, if any.
    pub fn session_for(&self, gateway_id: &str) -> Option<SessionHandle> {
        self.inner
            .sessions
            .lock()
            .expect("sessions lock")
            .get(gateway_id)
            .and_then(|list| list.last().cloned())
    }

    /// All live sessions for a gateway (used by revocation).
    pub fn sessions_for(&self, gateway_id: &str) -> Vec<SessionHandle> {
        self.inner
            .sessions
            .lock()
            .expect("sessions lock")
            .get(gateway_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn connected_gateway_ids(&self) -> Vec<String> {
        self.inner
            .sessions
            .lock()
            .expect("sessions lock")
            .keys()
            .cloned()
            .collect()
    }

    // ── echo platform ────────────────────────────────────────────────────

    pub fn echo_record(&self, entry: Value) {
        self.inner
            .echo_outbox
            .lock()
            .expect("outbox lock")
            .push(entry);
    }

    pub fn echo_outbox(&self) -> Vec<Value> {
        self.inner.echo_outbox.lock().expect("outbox lock").clone()
    }

    pub fn echo_outbox_clear(&self) {
        self.inner.echo_outbox.lock().expect("outbox lock").clear();
    }

    pub fn next_echo_message_id(&self) -> String {
        format!(
            "echo-msg-{}",
            self.inner.echo_msg_counter.fetch_add(1, Ordering::Relaxed)
        )
    }

    // ── wake poke (contract §3.3) ────────────────────────────────────────

    /// Check-and-stamp the per-instance poke cooldown. Returns true when a
    /// poke is allowed now (and records it as sent).
    pub fn wake_poke_allowed(&self, gateway_id: &str, cooldown: std::time::Duration) -> bool {
        let mut stamps = self.inner.wake_stamps.lock().expect("wake lock");
        let now = std::time::Instant::now();
        match stamps.get(gateway_id) {
            Some(last) if now.duration_since(*last) < cooldown => false,
            _ => {
                stamps.insert(gateway_id.to_string(), now);
                true
            }
        }
    }

    // ── activity exposure (#7) ───────────────────────────────────────────

    pub fn touch_inbound(&self, gateway_id: &str) {
        self.inner
            .activity
            .lock()
            .expect("activity lock")
            .entry(gateway_id.to_string())
            .or_default()
            .last_inbound_at = Some(crate::store::now_unix());
    }

    pub fn touch_outbound(&self, gateway_id: &str) {
        self.inner
            .activity
            .lock()
            .expect("activity lock")
            .entry(gateway_id.to_string())
            .or_default()
            .last_outbound_at = Some(crate::store::now_unix());
    }

    pub fn activity_for(&self, gateway_id: &str) -> Activity {
        self.inner
            .activity
            .lock()
            .expect("activity lock")
            .get(gateway_id)
            .copied()
            .unwrap_or_default()
    }
}
