//! The Discord platform adapter (R3): twilight gateway ingress → contract-§3
//! `MessageEvent` normalization → the shared deliver-or-buffer path, plus the
//! twilight-http outbound executor for the §4 op set.
//!
//! Correctness notes pinned by the contract:
//! - `scope_id` = guild id is REQUIRED on guild messages — omitting it
//!   collapses two servers into one session (the #1 High-severity risk).
//! - Relevance (§7.1/§7.3): DMs always deliver; multi-party chats deliver only
//!   when addressed (@mention or reply-to-bot) unless the gateway's declared
//!   policy waives it. Bot authors drop unless `allowOtherBots`.
//! - The platform credential (bot token) lives HERE and never crosses the wire.

use crate::deliver::{deliver_or_buffer, resolve_gateway, Delivery};
use crate::state::AppState;
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::{debug, info, warn};
use twilight_gateway::{EventTypeFlags, Intents, Shard, ShardId, StreamExt as _};
use twilight_model::channel::message::MessageType;
use twilight_model::channel::{ChannelType, Message};
use twilight_model::gateway::event::Event;
use twilight_model::id::marker::{ChannelMarker, MessageMarker, UserMarker};
use twilight_model::id::Id;

pub struct Discord {
    pub http: twilight_http::Client,
    pub bot_user_id: Id<UserMarker>,
    pub bot_user_name: String,
}

impl Discord {
    /// Build the HTTP client and resolve the bot's own identity (needed for
    /// mention gating and self-message filtering).
    pub async fn connect(token: String) -> anyhow::Result<Arc<Self>> {
        let http = twilight_http::Client::new(token);
        let me = http.current_user().await?.model().await?;
        info!(bot = %me.name, id = %me.id, "discord: authenticated");
        Ok(Arc::new(Self {
            http,
            bot_user_id: me.id,
            bot_user_name: me.name,
        }))
    }

    /// Run the gateway shard loop; reconnection is handled by twilight.
    pub async fn run_ingress(self: Arc<Self>, state: AppState, token: String) {
        let intents = Intents::GUILDS
            | Intents::GUILD_MESSAGES
            | Intents::DIRECT_MESSAGES
            | Intents::MESSAGE_CONTENT;
        let mut shard = Shard::new(ShardId::ONE, token, intents);
        info!("discord: gateway shard starting");
        while let Some(item) = shard.next_event(EventTypeFlags::all()).await {
            match item {
                Ok(Event::MessageCreate(msg)) => {
                    self.handle_message(&state, &msg.0).await;
                }
                Ok(Event::Ready(_)) => {
                    state
                        .metrics
                        .discord_up
                        .store(1, std::sync::atomic::Ordering::Relaxed);
                    info!("discord: gateway READY")
                }
                Ok(_) => {}
                Err(err) => {
                    state
                        .metrics
                        .discord_up
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    warn!(%err, "discord: gateway event error")
                }
            }
        }
        warn!("discord: gateway shard loop ended");
    }

    async fn handle_message(&self, state: &AppState, msg: &Message) {
        // The bot's own sends echo back as MessageCreate — never re-ingest.
        if msg.author.id == self.bot_user_id {
            return;
        }
        let chat_id = msg.channel_id.to_string();
        let Some(gateway_id) = resolve_gateway(state, "discord", &chat_id).await else {
            return;
        };

        // Relevance gate (§7.1/§7.3) under the routed gateway's policy.
        let (require_address, free_scopes, allow_bots) = state
            .store
            .get_relay_policy(&gateway_id, "discord")
            .await
            .unwrap_or((true, Vec::new(), false));
        if msg.author.bot && !allow_bots {
            return;
        }
        let is_dm = msg.guild_id.is_none();
        if !is_dm && require_address && !free_scopes.contains(&chat_id) {
            let mentioned = msg.mentions.iter().any(|m| m.id == self.bot_user_id);
            let reply_to_bot = msg
                .referenced_message
                .as_deref()
                .is_some_and(|r| r.author.id == self.bot_user_id);
            if !mentioned && !reply_to_bot {
                debug!(chat_id, "discord: unaddressed channel message ignored");
                return;
            }
        }

        let event = self.normalize(msg);
        match deliver_or_buffer(state, &gateway_id, event).await {
            Delivery::Delivered => debug!(gateway_id, chat_id, "discord: delivered"),
            Delivery::Buffered(seq) => {
                info!(gateway_id, chat_id, seq, "discord: buffered (gateway away)")
            }
            Delivery::UnknownGateway => {
                warn!(gateway_id, "discord: routed to unregistered gateway")
            }
            Delivery::StoreError => {}
        }
    }

    /// Discord Message → contract §3 MessageEvent wire form.
    pub fn normalize(&self, msg: &Message) -> Value {
        let is_dm = msg.guild_id.is_none();
        let text = strip_bot_mention(&msg.content, self.bot_user_id);

        let media_urls: Vec<String> = msg.attachments.iter().map(|a| a.url.clone()).collect();
        let media: Vec<Value> = msg
            .attachments
            .iter()
            .map(|a| {
                json!({
                    "kind": media_kind(a.content_type.as_deref()),
                    "mime": a.content_type,
                    "size": a.size,
                    "filename": a.filename,
                })
            })
            .collect();
        let message_type = match media.first().and_then(|m| m["kind"].as_str()) {
            Some(kind) if !text.starts_with('/') => match kind {
                "image" => "image",
                "audio" => "audio",
                _ => "document",
            },
            _ if text.starts_with('/') => "command",
            _ => "text",
        };

        let mut source = json!({
            "platform": "discord",
            "chat_id": msg.channel_id.to_string(),
            "chat_type": if is_dm { "dm" } else { "group" },
            "chat_name": Value::Null,
            "user_id": msg.author.id.to_string(),
            "user_name": msg.author.global_name.clone().unwrap_or_else(|| msg.author.name.clone()),
            "thread_id": Value::Null,
            "chat_topic": Value::Null,
            "message_id": msg.id.to_string(),
        });
        // scope_id (guild) — REQUIRED for server isolation; never on DMs.
        if let Some(guild_id) = msg.guild_id {
            source["scope_id"] = json!(guild_id.to_string());
        }

        let mut event = json!({
            "text": text,
            "message_type": message_type,
            "message_id": msg.id.to_string(),
            "source": source,
            "media_urls": media_urls,
        });
        if !media.is_empty() {
            event["media"] = json!(media);
        }
        if let Some(referenced) = msg.referenced_message.as_deref() {
            event["reply_to_message_id"] = json!(referenced.id.to_string());
            event["reply_to"] = json!({
                "text": referenced.content,
                "author": referenced.author.global_name.clone().unwrap_or_else(|| referenced.author.name.clone()),
                "is_own": referenced.author.id == self.bot_user_id,
            });
        } else if msg.kind == MessageType::Reply {
            // Reply with an unresolvable referent (deleted): id only if present.
            if let Some(reference) = &msg.reference {
                if let Some(mid) = reference.message_id {
                    event["reply_to_message_id"] = json!(mid.to_string());
                }
            }
        }
        event
    }

    // ── outbound executor (contract §4) ──────────────────────────────────

    pub async fn execute_action(&self, action: &Value) -> Value {
        let op = action.get("op").and_then(Value::as_str).unwrap_or("");
        let result = match op {
            "send" => self.op_send(action).await,
            "edit" => self.op_edit(action).await,
            "typing" => self.op_typing(action).await,
            "get_chat_info" => self.op_chat_info(action).await,
            other => Err(format!("unsupported op: {other}")),
        };
        match result {
            Ok(value) => value,
            Err(error) => json!({ "success": false, "error": error }),
        }
    }

    async fn op_send(&self, action: &Value) -> Result<Value, String> {
        let channel: Id<ChannelMarker> = parse_id(action, "chat_id")?;
        let content = action.get("content").and_then(Value::as_str).unwrap_or("");
        // The relay adapter does NOT chunk non-streamed sends (pinned
        // `gateway/relay/adapter.py` delegates to the connector), so content
        // may exceed Discord's limit — split at word boundaries and send
        // sequentially. The LAST message id is returned: follow-up edits and
        // replies target the tail of the run.
        let chunks = chunk_content(content, DISCORD_MAX_MESSAGE_CHARS);
        let reply_to = action
            .get("reply_to")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok());
        let mut last_id: Option<String> = None;
        for (i, chunk) in chunks.iter().enumerate() {
            let mut req = self.http.create_message(channel).content(chunk);
            if i == 0 {
                if let Some(mid) = reply_to {
                    req = req.reply(Id::<MessageMarker>::new(mid));
                }
            }
            let msg = req
                .await
                .map_err(|e| format!("discord send failed: {e}"))?
                .model()
                .await
                .map_err(|e| format!("discord send parse failed: {e}"))?;
            last_id = Some(msg.id.to_string());
        }
        let message_id = last_id.ok_or("empty content")?;
        Ok(json!({ "success": true, "message_id": message_id }))
    }

    async fn op_edit(&self, action: &Value) -> Result<Value, String> {
        let channel: Id<ChannelMarker> = parse_id(action, "chat_id")?;
        let message: Id<MessageMarker> = parse_id(action, "message_id")?;
        let content = action.get("content").and_then(Value::as_str).unwrap_or("");
        self.http
            .update_message(channel, message)
            .content(Some(content))
            .await
            .map_err(|e| format!("discord edit failed: {e}"))?;
        Ok(json!({ "success": true }))
    }

    async fn op_typing(&self, action: &Value) -> Result<Value, String> {
        let channel: Id<ChannelMarker> = parse_id(action, "chat_id")?;
        self.http
            .create_typing_trigger(channel)
            .await
            .map_err(|e| format!("discord typing failed: {e}"))?;
        Ok(json!({ "success": true }))
    }

    async fn op_chat_info(&self, action: &Value) -> Result<Value, String> {
        let channel_id: Id<ChannelMarker> = parse_id(action, "chat_id")?;
        let channel = self
            .http
            .channel(channel_id)
            .await
            .map_err(|e| format!("discord channel fetch failed: {e}"))?
            .model()
            .await
            .map_err(|e| format!("discord channel parse failed: {e}"))?;
        let kind = match channel.kind {
            ChannelType::Private | ChannelType::Group => "dm",
            ChannelType::PublicThread
            | ChannelType::PrivateThread
            | ChannelType::AnnouncementThread => "thread",
            _ => "group",
        };
        Ok(json!({
            "success": true,
            "chat_info": {
                "name": channel.name.clone().unwrap_or_else(|| channel_id.to_string()),
                "type": kind,
            },
        }))
    }
}

fn parse_id<T>(action: &Value, field: &str) -> Result<Id<T>, String> {
    action
        .get(field)
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .map(Id::new)
        .ok_or_else(|| format!("missing or non-snowflake {field}"))
}

/// Strip the bot's own mention token(s) from message text (`<@id>` / `<@!id>`),
/// mirroring the native adapter: the agent sees the message, not the
/// addressing syntax.
fn strip_bot_mention(content: &str, bot_id: Id<UserMarker>) -> String {
    let plain = format!("<@{bot_id}>");
    let nick = format!("<@!{bot_id}>");
    content
        .replace(&plain, "")
        .replace(&nick, "")
        .trim()
        .to_string()
}

/// Discord's message length limit in characters (our descriptor's
/// `max_message_length`/`len_unit: chars`).
const DISCORD_MAX_MESSAGE_CHARS: usize = 2000;

/// Split `content` into ≤`limit`-char pieces, preferring newline boundaries,
/// then spaces, hard-splitting (at char boundaries) only when a single word
/// exceeds the limit. Never returns an empty vec for non-empty input.
fn chunk_content(content: &str, limit: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut rest = content;
    while rest.chars().count() > limit {
        // Byte index of the char boundary at `limit` chars.
        let hard_end = rest
            .char_indices()
            .nth(limit)
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        let window = &rest[..hard_end];
        let split_at = window
            .rfind('\n')
            .or_else(|| window.rfind(' '))
            .filter(|&i| i > 0)
            .unwrap_or(hard_end);
        chunks.push(rest[..split_at].trim_end().to_string());
        rest = rest[split_at..].trim_start();
    }
    if !rest.is_empty() || chunks.is_empty() {
        chunks.push(rest.to_string());
    }
    chunks.retain(|c| !c.is_empty());
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
}

fn media_kind(content_type: Option<&str>) -> &'static str {
    match content_type {
        Some(ct) if ct.starts_with("image/") => "image",
        Some(ct) if ct.starts_with("audio/") => "audio",
        Some(ct) if ct.starts_with("video/") => "video",
        _ => "document",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOT_ID: u64 = 999_000_999;

    fn adapter() -> Discord {
        Discord {
            http: twilight_http::Client::new("test-token".to_string()),
            bot_user_id: Id::new(BOT_ID),
            bot_user_name: "hermes-bot".to_string(),
        }
    }

    /// Minimal Discord API message JSON that twilight's `Message` accepts;
    /// merge `extra` on top for per-case variations.
    fn message_json(extra: Value) -> Message {
        let mut base = json!({
            "id": "111222333444555666",
            "channel_id": "777888999000111222",
            "author": {
                "id": "123456789012345678",
                "username": "alice",
                "global_name": "Alice",
                "discriminator": "0",
                "avatar": null,
            },
            "content": "hello there",
            "timestamp": "2026-08-10T12:00:00.000000+00:00",
            "edited_timestamp": null,
            "tts": false,
            "mention_everyone": false,
            "mentions": [],
            "mention_roles": [],
            "attachments": [],
            "embeds": [],
            "pinned": false,
            "type": 0,
        });
        if let (Some(base_map), Some(extra_map)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_map {
                base_map.insert(k.clone(), v.clone());
            }
        }
        serde_json::from_value(base).expect("fixture deserializes as twilight Message")
    }

    #[test]
    fn dm_normalizes_with_always_present_source_keys() {
        let event = adapter().normalize(&message_json(json!({})));
        assert_eq!(event["text"], "hello there");
        assert_eq!(event["message_type"], "text");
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
                "missing always-present key {key}"
            );
        }
        assert_eq!(source["platform"], "discord");
        assert_eq!(source["chat_type"], "dm");
        assert_eq!(source["chat_id"], "777888999000111222");
        assert_eq!(source["user_id"], "123456789012345678");
        assert_eq!(source["user_name"], "Alice", "display name preferred");
        assert!(
            source.get("scope_id").is_none(),
            "DMs must not carry scope_id"
        );
    }

    #[test]
    fn guild_message_carries_scope_id_discriminator() {
        // The #1 High-severity risk: two servers must never collide.
        let event = adapter().normalize(&message_json(json!({ "guild_id": "555666777888999000" })));
        assert_eq!(event["source"]["chat_type"], "group");
        assert_eq!(event["source"]["scope_id"], "555666777888999000");
    }

    #[test]
    fn bot_mention_is_stripped_from_text() {
        let event = adapter().normalize(&message_json(json!({
            "guild_id": "1",
            "content": format!("<@{BOT_ID}> what time is it?"),
        })));
        assert_eq!(event["text"], "what time is it?");
        let nick = adapter().normalize(&message_json(json!({
            "content": format!("<@!{BOT_ID}> hi"),
        })));
        assert_eq!(nick["text"], "hi");
    }

    #[test]
    fn attachments_become_media_urls_and_metadata() {
        let event = adapter().normalize(&message_json(json!({
            "content": "",
            "attachments": [{
                "id": "1",
                "filename": "photo.png",
                "size": 4096,
                "url": "https://cdn.discordapp.com/attachments/a/b/photo.png",
                "proxy_url": "https://media.discordapp.net/attachments/a/b/photo.png",
                "content_type": "image/png",
            }],
        })));
        assert_eq!(
            event["media_urls"][0],
            "https://cdn.discordapp.com/attachments/a/b/photo.png"
        );
        assert_eq!(event["media"][0]["kind"], "image");
        assert_eq!(event["media"][0]["filename"], "photo.png");
        assert_eq!(event["message_type"], "image");
    }

    #[test]
    fn reply_enrichment_marks_own_messages() {
        let event = adapter().normalize(&message_json(json!({
            "type": 19,
            "referenced_message": {
                "id": "42",
                "channel_id": "777888999000111222",
                "author": {
                    "id": BOT_ID.to_string(),
                    "username": "hermes-bot",
                    "global_name": null,
                    "discriminator": "0",
                    "avatar": null,
                    "bot": true,
                },
                "content": "my earlier reply",
                "timestamp": "2026-08-10T11:59:00.000000+00:00",
                "edited_timestamp": null,
                "tts": false,
                "mention_everyone": false,
                "mentions": [],
                "mention_roles": [],
                "attachments": [],
                "embeds": [],
                "pinned": false,
                "type": 0,
            },
        })));
        assert_eq!(event["reply_to_message_id"], "42");
        assert_eq!(event["reply_to"]["text"], "my earlier reply");
        assert_eq!(event["reply_to"]["is_own"], true);
    }

    #[test]
    fn slash_text_maps_to_command_type() {
        let event = adapter().normalize(&message_json(json!({ "content": "/help" })));
        assert_eq!(event["message_type"], "command");
    }

    #[test]
    fn chunker_respects_limit_and_boundaries() {
        // Short content: single chunk, untouched.
        assert_eq!(chunk_content("hello", 2000), vec!["hello"]);
        assert_eq!(chunk_content("", 2000), vec![""]);

        // Prefers newline over space over hard split.
        let text = format!("{}\n{}", "a".repeat(1500), "b".repeat(1000));
        let chunks = chunk_content(&text, 2000);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], "a".repeat(1500));
        assert_eq!(chunks[1], "b".repeat(1000));

        // Space boundary when no newline in the window.
        let text = format!("{} {}", "a".repeat(1990), "b".repeat(500));
        let chunks = chunk_content(&text, 2000);
        assert_eq!(chunks, vec!["a".repeat(1990), "b".repeat(500)]);

        // One giant unbroken word: hard split at the limit, nothing lost.
        let chunks = chunk_content(&"x".repeat(4100), 2000);
        assert_eq!(
            chunks.iter().map(|c| c.chars().count()).collect::<Vec<_>>(),
            vec![2000, 2000, 100]
        );
        assert_eq!(chunks.concat(), "x".repeat(4100));

        // Multi-byte chars: splits at char boundaries, every chunk within limit.
        let emoji_text = "🦀".repeat(2500);
        let chunks = chunk_content(&emoji_text, 2000);
        assert!(chunks.iter().all(|c| c.chars().count() <= 2000));
        assert_eq!(chunks.concat(), emoji_text);

        // The real-world failure: 5450 chars of prose all fits under the limit.
        let prose = "How relays work. ".repeat(320); // ~5440 chars
        let chunks = chunk_content(&prose, 2000);
        assert!(chunks.len() >= 3);
        assert!(chunks.iter().all(|c| c.chars().count() <= 2000));
    }
}
