//! Relay wire protocol: newline-delimited JSON frames over WS text messages,
//! plus the `CapabilityDescriptor` handshake payload.
//!
//! Frame set (contract §1–§5, verified against `gateway/relay/ws_transport.py`
//! at the pinned commit):
//!
//!   gateway → connector : hello, outbound, inbound_ack, interrupt, going_idle
//!   connector → gateway : descriptor, inbound, outbound_result,
//!                         interrupt_inbound, going_idle_ack, passthrough_forward
//!
//! Every serialized frame MUST end with `\n` — the gateway's reader holds a
//! frame without the trailing newline forever. The reader side must tolerate
//! partial lines and multiple frames per WS message.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CONTRACT_VERSION: u32 = 1;

/// The handshake payload (contract §2; `gateway/relay/descriptor.py`).
/// 9 required fields + additive optionals. The gateway filters unknown keys,
/// so serializing optionals with their defaults is always safe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityDescriptor {
    pub contract_version: u32,
    pub platform: String,
    pub label: String,
    pub max_message_length: u32,
    pub supports_draft_streaming: bool,
    pub supports_edit: bool,
    pub supports_threads: bool,
    pub markdown_dialect: String,
    /// `"chars"` or `"utf16"`.
    pub len_unit: String,
    pub emoji: String,
    pub platform_hint: String,
    pub pii_safe: bool,
    pub supports_context: bool,
    /// Empty ⇒ the gateway fail-opens to the legacy set (send/edit/typing/
    /// follow_up); a NEW op counts only when advertised. Always advertise
    /// explicitly.
    pub supported_ops: Vec<String>,
}

impl CapabilityDescriptor {
    /// The Discord platform's descriptor (R3): 2000-char limit, edit-based
    /// streaming, Discord markdown dialect. Thread lifecycle ops (#31) are
    /// advertised unless the deployment disables them; the media/prompt/react
    /// ops remain post-gate — correctly not advertised, so the gateway
    /// degrades per `supported_ops` discovery.
    pub fn discord(thread_ops: bool) -> Self {
        let mut supported_ops = vec![
            "send".to_string(),
            "edit".to_string(),
            "typing".to_string(),
            "get_chat_info".to_string(),
        ];
        if thread_ops {
            supported_ops.push("thread_create".to_string());
            supported_ops.push("thread_rename".to_string());
        }
        Self {
            contract_version: CONTRACT_VERSION,
            platform: "discord".to_string(),
            label: "Discord".to_string(),
            max_message_length: 2000,
            supports_draft_streaming: false,
            supports_edit: true,
            supports_threads: thread_ops,
            markdown_dialect: "discord".to_string(),
            len_unit: "chars".to_string(),
            emoji: "\u{1F4AC}".to_string(),
            platform_hint: "Discord".to_string(),
            pii_safe: false,
            supports_context: false,
            supported_ops,
        }
    }

    /// The echo platform's descriptor: what the connector advertises in R1 before the
    /// Discord adapter exists. `platform` echoes the hello'd identity so the
    /// gateway's per-platform descriptor map stays coherent.
    pub fn echo(platform: &str, thread_ops: bool) -> Self {
        let mut supported_ops = vec![
            "send".to_string(),
            "edit".to_string(),
            "typing".to_string(),
            "follow_up".to_string(),
            "get_chat_info".to_string(),
        ];
        if thread_ops {
            supported_ops.push("thread_create".to_string());
            supported_ops.push("thread_rename".to_string());
        }
        Self {
            contract_version: CONTRACT_VERSION,
            platform: platform.to_string(),
            label: "Relay Echo".to_string(),
            max_message_length: 2000,
            supports_draft_streaming: false,
            supports_edit: true,
            supports_threads: thread_ops,
            markdown_dialect: "plain".to_string(),
            len_unit: "chars".to_string(),
            emoji: "\u{1F50C}".to_string(),
            platform_hint: String::new(),
            pii_safe: false,
            supports_context: false,
            supported_ops,
        }
    }
}

/// Frames the gateway sends us. Unknown types deserialize to `Unknown` and are
/// ignored (additive-only forward compat).
#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
pub enum GatewayFrame {
    #[serde(rename = "hello")]
    Hello {
        platform: String,
        #[serde(rename = "botId")]
        bot_id: String,
        /// Phase 4: gateway-declared slash-command set (Discord only). Carried
        /// opaquely until the Discord adapter consumes it.
        #[serde(default)]
        command_manifest: Option<Value>,
    },
    #[serde(rename = "outbound")]
    Outbound {
        #[serde(rename = "requestId")]
        request_id: String,
        action: Value,
        /// Phase 1.5 multi-platform egress tag (absent on single-platform gateways).
        #[serde(default)]
        platform: Option<String>,
        #[serde(default, rename = "botId")]
        bot_id: Option<String>,
    },
    #[serde(rename = "inbound_ack")]
    InboundAck {
        #[serde(rename = "bufferId")]
        buffer_id: String,
    },
    #[serde(rename = "interrupt")]
    Interrupt {
        session_key: String,
        #[serde(default)]
        reason: Option<String>,
    },
    #[serde(rename = "going_idle")]
    GoingIdle {},
    #[serde(other)]
    Unknown,
}

/// Frames we send the gateway.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum ConnectorFrame {
    #[serde(rename = "descriptor")]
    Descriptor { descriptor: CapabilityDescriptor },
    #[serde(rename = "inbound")]
    Inbound {
        event: Value,
        /// Present ⇒ buffered/replayed delivery requiring an `inbound_ack`;
        /// absent ⇒ live delivery (nothing to ack).
        #[serde(rename = "bufferId", skip_serializing_if = "Option::is_none")]
        buffer_id: Option<String>,
    },
    #[serde(rename = "outbound_result")]
    OutboundResult {
        #[serde(rename = "requestId")]
        request_id: String,
        result: Value,
    },
    #[serde(rename = "interrupt_inbound")]
    InterruptInbound {
        session_key: String,
        chat_id: String,
    },
    #[serde(rename = "going_idle_ack")]
    GoingIdleAck {},
}

impl ConnectorFrame {
    /// Serialize as one newline-terminated wire line. The trailing `\n` is
    /// load-bearing: the gateway's reader buffers a partial line forever.
    pub fn to_wire(&self) -> String {
        let mut s = serde_json::to_string(self).expect("frames are always serializable");
        s.push('\n');
        s
    }
}

/// Reassembles newline-delimited frames from WS message chunks: keeps a
/// trailing partial line across messages and yields each complete non-empty
/// line. Mirrors the gateway reader's `*lines, buf = buf.split("\n")`.
#[derive(Default)]
pub struct LineAssembler {
    buf: String,
}

impl LineAssembler {
    pub fn push(&mut self, chunk: &str) -> Vec<String> {
        self.buf.push_str(chunk);
        let mut lines = Vec::new();
        while let Some(idx) = self.buf.find('\n') {
            let line: String = self.buf.drain(..=idx).collect();
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_has_nine_required_fields() {
        let v: Value = serde_json::from_str(
            &serde_json::to_string(&CapabilityDescriptor::echo("echo", true)).unwrap(),
        )
        .unwrap();
        for key in [
            "contract_version",
            "platform",
            "label",
            "max_message_length",
            "supports_draft_streaming",
            "supports_edit",
            "supports_threads",
            "markdown_dialect",
            "len_unit",
        ] {
            assert!(v.get(key).is_some(), "missing required field {key}");
        }
        assert_eq!(v["contract_version"], 1);
        assert_eq!(v["len_unit"], "chars");
    }

    #[test]
    fn gateway_frames_parse() {
        let hello: GatewayFrame =
            serde_json::from_str(r#"{"type":"hello","platform":"discord","botId":"b1"}"#).unwrap();
        assert!(matches!(hello, GatewayFrame::Hello { .. }));

        let outbound: GatewayFrame = serde_json::from_str(
            r#"{"type":"outbound","requestId":"r1","action":{"op":"send","chat_id":"c","content":"hi"}}"#,
        )
        .unwrap();
        match outbound {
            GatewayFrame::Outbound {
                request_id, action, ..
            } => {
                assert_eq!(request_id, "r1");
                assert_eq!(action["op"], "send");
            }
            other => panic!("wrong variant: {other:?}"),
        }

        let ack: GatewayFrame =
            serde_json::from_str(r#"{"type":"inbound_ack","bufferId":"42"}"#).unwrap();
        assert!(matches!(ack, GatewayFrame::InboundAck { .. }));

        let idle: GatewayFrame = serde_json::from_str(r#"{"type":"going_idle"}"#).unwrap();
        assert!(matches!(idle, GatewayFrame::GoingIdle {}));

        // Unknown/future frame types must not error (additive-only evolution).
        let unk: GatewayFrame = serde_json::from_str(r#"{"type":"totally_new","x":1}"#).unwrap();
        assert!(matches!(unk, GatewayFrame::Unknown));
    }

    #[test]
    fn connector_frames_end_with_newline() {
        let wire = ConnectorFrame::GoingIdleAck {}.to_wire();
        assert!(wire.ends_with('\n'));
        assert_eq!(wire.trim(), r#"{"type":"going_idle_ack"}"#);
    }

    #[test]
    fn inbound_omits_absent_buffer_id() {
        let wire = ConnectorFrame::Inbound {
            event: serde_json::json!({"text": "hi"}),
            buffer_id: None,
        }
        .to_wire();
        assert!(!wire.contains("bufferId"));
    }

    #[test]
    fn line_assembler_handles_partials_and_multiples() {
        let mut asm = LineAssembler::default();
        assert!(asm.push("{\"a\":1}").is_empty()); // partial: no newline yet
        assert_eq!(
            asm.push("\n{\"b\":2}\n{\"c\""),
            vec!["{\"a\":1}", "{\"b\":2}"]
        );
        assert_eq!(asm.push(":3}\n"), vec!["{\"c\":3}"]);
        assert!(asm.push("\n  \n").is_empty()); // blank lines skipped
    }
}
