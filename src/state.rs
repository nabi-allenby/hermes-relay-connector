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

/// Commands the session's writer task consumes.
#[derive(Debug)]
pub enum SessionCommand {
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
}

impl AppState {
    pub fn new(cfg: Config, store: Store) -> Self {
        Self {
            cfg: Arc::new(cfg),
            store,
            inner: Arc::new(Inner {
                sessions: Mutex::new(HashMap::new()),
                session_counter: AtomicU64::new(1),
                echo_outbox: Mutex::new(Vec::new()),
                echo_msg_counter: AtomicU64::new(1),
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
}
