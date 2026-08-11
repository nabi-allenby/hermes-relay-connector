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

use crate::deliver::{deliver_or_buffer, resolve_gateway, resolve_gateway_strict, Delivery};
use crate::state::AppState;
use crate::store::Store;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{debug, info, warn};
use twilight_gateway::{EventTypeFlags, Intents, Shard, ShardId, StreamExt as _};
use twilight_model::application::interaction::application_command::CommandOptionValue;
use twilight_model::application::interaction::{Interaction, InteractionData, InteractionType};
use twilight_model::channel::message::{MessageFlags, MessageType};
use twilight_model::channel::{Channel, ChannelType, Message};
use twilight_model::gateway::event::Event;
use twilight_model::http::interaction::{InteractionResponse, InteractionResponseType};
use twilight_model::id::marker::{ApplicationMarker, ChannelMarker, MessageMarker, UserMarker};
use twilight_model::id::Id;

pub struct Discord {
    pub http: twilight_http::Client,
    pub bot_user_id: Id<UserMarker>,
    pub bot_user_name: String,
    /// The application id, for slash-command registration and responses.
    pub application_id: Id<ApplicationMarker>,
    /// Thread-awareness cache (#31): channel id → `Some(parent)` when the
    /// channel is a thread, `None` when known non-thread. Fed by gateway
    /// thread events (GUILDS intent) with a lazy HTTP lookup fallback for
    /// threads that predate this process.
    thread_parents: tokio::sync::Mutex<HashMap<u64, Option<u64>>>,
}

impl Discord {
    /// Build the HTTP client and resolve the bot's own identity (needed for
    /// mention gating and self-message filtering).
    pub async fn connect(token: String) -> anyhow::Result<Arc<Self>> {
        let http = twilight_http::Client::new(token);
        let me = http.current_user().await?.model().await?;
        let app = http.current_user_application().await?.model().await?;
        info!(bot = %me.name, id = %me.id, "discord: authenticated");
        Ok(Arc::new(Self {
            http,
            bot_user_id: me.id,
            bot_user_name: me.name,
            application_id: app.id,
            thread_parents: tokio::sync::Mutex::new(HashMap::new()),
        }))
    }

    /// Register the self-provisioning slash commands (global; Discord may
    /// take a few minutes to fan them out). Idempotent — set_global_commands
    /// replaces the full set.
    pub async fn register_commands(&self) -> anyhow::Result<()> {
        use twilight_model::application::command::CommandType;
        use twilight_util::builder::command::{BooleanBuilder, CommandBuilder};
        let commands = [
            CommandBuilder::new(
                "provision",
                "Create your personal agent and bind this chat to it",
                CommandType::ChatInput,
            )
            .build(),
            CommandBuilder::new(
                "bind",
                "Bind this channel to your existing agent",
                CommandType::ChatInput,
            )
            .build(),
            CommandBuilder::new(
                "unbind",
                "Unbind this channel from your agent",
                CommandType::ChatInput,
            )
            .build(),
            CommandBuilder::new(
                "deprovision",
                "Permanently delete your agent and everything it remembers",
                CommandType::ChatInput,
            )
            .option(
                BooleanBuilder::new("confirm", "Must be true — this cannot be undone")
                    .required(true),
            )
            .build(),
            CommandBuilder::new(
                "restart",
                "Restart your agent's pod — keeps its memory, just a fresh boot",
                CommandType::ChatInput,
            )
            .build(),
            CommandBuilder::new(
                "dashboard",
                "Wake your session and get its dashboard link",
                CommandType::ChatInput,
            )
            .build(),
        ];
        self.http
            .interaction(self.application_id)
            .set_global_commands(&commands)
            .await?;
        info!("discord: provisioning slash commands registered");
        Ok(())
    }

    /// Run the gateway shard loop; reconnection is handled by twilight.
    pub async fn run_ingress(self: Arc<Self>, state: AppState, token: String) {
        let intents = Intents::GUILDS
            | Intents::GUILD_MESSAGES
            | Intents::DIRECT_MESSAGES
            | Intents::MESSAGE_CONTENT;
        let mut shard = Shard::new(ShardId::ONE, token, intents);
        info!("discord: gateway shard starting");
        if state.cfg.discord_provision {
            if let Err(err) = self.register_commands().await {
                warn!(%err, "discord: slash-command registration failed (will not retry)");
            }
        }
        while let Some(item) = shard.next_event(EventTypeFlags::all()).await {
            match item {
                Ok(Event::MessageCreate(msg)) => {
                    self.handle_message(&state, &msg.0).await;
                }
                Ok(Event::InteractionCreate(ic)) => {
                    self.handle_interaction(&state, ic.0).await;
                }
                Ok(Event::Ready(_)) => {
                    state
                        .metrics
                        .discord_up
                        .store(1, std::sync::atomic::Ordering::Relaxed);
                    info!("discord: gateway READY")
                }
                // Thread lifecycle events (#31) keep the thread→parent cache
                // warm so per-message enrichment rarely needs an HTTP lookup.
                Ok(Event::ThreadCreate(tc)) => self.note_thread(&tc.0).await,
                Ok(Event::ThreadUpdate(tu)) => self.note_thread(&tu.0).await,
                Ok(Event::ThreadDelete(td)) => {
                    self.thread_parents.lock().await.remove(&td.id.get());
                }
                Ok(Event::ThreadListSync(ts)) => {
                    for ch in &ts.threads {
                        self.note_thread(ch).await;
                    }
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

    /// Record a thread channel in the parent cache.
    async fn note_thread(&self, ch: &Channel) {
        if is_thread_kind(ch.kind) {
            self.thread_parents
                .lock()
                .await
                .insert(ch.id.get(), ch.parent_id.map(|p| p.get()));
        }
    }

    /// The containing thread's parent channel, if `channel_id` is a thread.
    /// Cache-first; unknown channels cost one HTTP lookup, cached thereafter
    /// (fetch failures are NOT cached so a transient error can recover).
    async fn thread_parent(&self, channel_id: Id<ChannelMarker>) -> Option<Id<ChannelMarker>> {
        if let Some(cached) = self.thread_parents.lock().await.get(&channel_id.get()) {
            return cached.map(Id::new);
        }
        let parent = match self.http.channel(channel_id).await {
            Ok(resp) => match resp.model().await {
                Ok(ch) if is_thread_kind(ch.kind) => ch.parent_id,
                Ok(_) => None,
                Err(err) => {
                    debug!(%channel_id, %err, "discord: channel parse failed; skipping thread enrichment");
                    return None;
                }
            },
            Err(err) => {
                debug!(%channel_id, %err, "discord: channel fetch failed; skipping thread enrichment");
                return None;
            }
        };
        self.thread_parents
            .lock()
            .await
            .insert(channel_id.get(), parent.map(|p| p.get()));
        parent
    }

    /// Handle a slash command (`/provision`, `/bind`, `/unbind`). Replies are
    /// always ephemeral — provisioning chatter never lands in the channel.
    async fn handle_interaction(&self, state: &AppState, interaction: Interaction) {
        if interaction.kind != InteractionType::ApplicationCommand {
            return;
        }
        let Some(InteractionData::ApplicationCommand(data)) = &interaction.data else {
            return;
        };
        let Some(user_id) = interaction.author_id() else {
            return;
        };
        let user_id = user_id.to_string();
        let user_name = interaction
            .author()
            .map(|u| u.global_name.clone().unwrap_or_else(|| u.name.clone()))
            .unwrap_or_default();
        let Some(chat_id) = interaction.channel.as_ref().map(|c| c.id.to_string()) else {
            return;
        };
        let command = data.name.clone();
        let confirmed = data
            .options
            .iter()
            .any(|o| o.name == "confirm" && matches!(o.value, CommandOptionValue::Boolean(true)));

        if !state.cfg.discord_provision {
            self.ephemeral(
                &interaction,
                "Self-provisioning is disabled on this connector.",
            )
            .await;
            return;
        }
        if !crate::provision::user_allowed(state, &user_id) {
            state
                .metrics
                .note_provision(crate::metrics::ProvisionOutcomeMetric::Denied);
            info!(
                user_id,
                command, "discord: provisioning command from non-allowlisted user"
            );
            self.ephemeral(&interaction, "You are not authorized to use this bot.")
                .await;
            return;
        }

        // Ack within Discord's 3s window; the LM round-trip happens after.
        if !self.defer(&interaction).await {
            return;
        }
        let text = match command.as_str() {
            "provision" => {
                match crate::provision::provision_session(state, &user_id, &user_name, &chat_id)
                    .await
                {
                    crate::provision::ProvisionOutcome::Created(id) => format!(
                        "Fresh agent `{id}` is spinning up and this chat is bound to it. \
                         The first reply can take half a minute while the pod boots."
                    ),
                    crate::provision::ProvisionOutcome::Rebound(id) => {
                        format!("You already have agent `{id}` — this chat is now bound to it.")
                    }
                    crate::provision::ProvisionOutcome::Failed => {
                        "Provisioning failed — try again in a minute or contact the operator."
                            .to_string()
                    }
                }
            }
            "bind" => match crate::provision::bind_chat(state, &user_id, &chat_id).await {
                Ok(id) => format!("This channel is now bound to your agent `{id}`."),
                Err(reason) => reason,
            },
            "unbind" => match crate::provision::unbind_chat(state, &user_id, &chat_id).await {
                Ok(()) => "This channel is no longer bound to your agent.".to_string(),
                Err(reason) => reason,
            },
            "deprovision" if !confirmed => {
                "Pass `confirm: true` to actually delete your agent — this destroys \
                 everything it remembers and cannot be undone."
                    .to_string()
            }
            "deprovision" => match crate::provision::deprovision_session(state, &user_id).await {
                crate::provision::DeprovisionOutcome::Deleted => {
                    "Your agent and everything it remembered are gone.".to_string()
                }
                crate::provision::DeprovisionOutcome::NotFound => {
                    "You don't have an agent to delete.".to_string()
                }
                crate::provision::DeprovisionOutcome::Failed => {
                    "Deletion failed — try again in a minute or contact the operator. \
                     Nothing was deleted."
                        .to_string()
                }
            },
            "restart" => match crate::provision::restart_session(state, &user_id).await {
                crate::provision::RestartOutcome::Restarted => {
                    "Restarting — your agent's memory is untouched, give it a \
                     moment to come back."
                        .to_string()
                }
                crate::provision::RestartOutcome::NotFound => {
                    "You don't have an agent to restart.".to_string()
                }
                crate::provision::RestartOutcome::Failed => {
                    "Restart failed — try again in a minute or contact the operator.".to_string()
                }
            },
            "dashboard" => match crate::provision::dashboard_session(state, &user_id).await {
                crate::provision::DashboardOutcome::Ready { url } => format!(
                    "Your dashboard is waking up: <{url}>\n\
                     If the page shows an error, give it a few seconds and reload."
                ),
                crate::provision::DashboardOutcome::NotConfigured => {
                    "Desktop access isn't configured on this deployment \
                     (HRC_DASHBOARD_URL_TEMPLATE is unset)."
                        .to_string()
                }
                crate::provision::DashboardOutcome::NotFound => {
                    "No session found. Use /provision first.".to_string()
                }
                crate::provision::DashboardOutcome::Failed => {
                    "Couldn't reach the session's dashboard. Try again in a minute.".to_string()
                }
            },
            _ => return,
        };
        self.followup(&interaction, &text).await;
    }

    /// Immediate ephemeral reply (pre-defer). Best-effort.
    async fn ephemeral(&self, interaction: &Interaction, text: &str) {
        let data = twilight_util::builder::InteractionResponseDataBuilder::new()
            .content(text.to_string())
            .flags(MessageFlags::EPHEMERAL)
            .build();
        let resp = InteractionResponse {
            kind: InteractionResponseType::ChannelMessageWithSource,
            data: Some(data),
        };
        if let Err(err) = self
            .http
            .interaction(self.application_id)
            .create_response(interaction.id, &interaction.token, &resp)
            .await
        {
            warn!(%err, "discord: interaction response failed");
        }
    }

    /// Deferred ephemeral ack — buys time past Discord's 3s response window.
    async fn defer(&self, interaction: &Interaction) -> bool {
        let data = twilight_util::builder::InteractionResponseDataBuilder::new()
            .flags(MessageFlags::EPHEMERAL)
            .build();
        let resp = InteractionResponse {
            kind: InteractionResponseType::DeferredChannelMessageWithSource,
            data: Some(data),
        };
        match self
            .http
            .interaction(self.application_id)
            .create_response(interaction.id, &interaction.token, &resp)
            .await
        {
            Ok(_) => true,
            Err(err) => {
                warn!(%err, "discord: interaction defer failed");
                false
            }
        }
    }

    /// Fill in the deferred reply.
    async fn followup(&self, interaction: &Interaction, text: &str) {
        if let Err(err) = self
            .http
            .interaction(self.application_id)
            .update_response(&interaction.token)
            .content(Some(text))
            .await
        {
            warn!(%err, "discord: interaction followup failed");
        }
    }

    async fn handle_message(&self, state: &AppState, msg: &Message) {
        // The bot's own sends echo back as MessageCreate — never re-ingest.
        if msg.author.id == self.bot_user_id {
            return;
        }
        // Operator allowlist: non-allowlisted authors are invisible — their
        // messages never reach any agent, bound or not.
        if !crate::provision::user_allowed(state, &msg.author.id.to_string()) {
            debug!(chat_id = %msg.channel_id, "discord: author not allowlisted; dropped");
            return;
        }
        let chat_id = msg.channel_id.to_string();
        let is_dm = msg.guild_id.is_none();
        // Thread messages arrive with channel_id = the THREAD's id (#31);
        // resolve the parent so routing and relevance can fall back to
        // bindings on the parent channel.
        let thread_parent = if is_dm {
            None
        } else {
            self.thread_parent(msg.channel_id).await
        };
        let parent_str = thread_parent.map(|p| p.to_string());
        // With self-provisioning on, routing is STRICT: explicit bindings
        // only. The default/single-gateway fallback is exactly how one
        // user's DM would land on another user's agent.
        let resolved = if state.cfg.discord_provision {
            resolve_gateway_strict(state, "discord", &chat_id, parent_str.as_deref()).await
        } else {
            resolve_gateway(state, "discord", &chat_id, parent_str.as_deref()).await
        };
        let Some(gateway_id) = resolved else {
            if is_dm && state.cfg.discord_provision {
                debug!(
                    chat_id,
                    "discord: unbound DM ignored (strict mode; /provision creates an agent)"
                );
            }
            return;
        };

        // Relevance gate (§7.1/§7.3) under the routed gateway's policy. A
        // free scope on the parent channel covers its threads.
        let (require_address, free_scopes, allow_bots) = state
            .store
            .get_relay_policy(&gateway_id, "discord")
            .await
            .unwrap_or((true, Vec::new(), false));
        if msg.author.bot && !allow_bots {
            return;
        }
        let in_free_scope = free_scopes.contains(&chat_id)
            || parent_str.as_ref().is_some_and(|p| free_scopes.contains(p));
        if !is_dm && require_address && !in_free_scope {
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

        let event = self.normalize(msg, thread_parent);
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
    /// `thread_parent` is `Some(parent_channel)` when the message lives in a
    /// thread — the source then carries `thread_id`/`parent_chat_id` and
    /// `chat_type: "thread"` per the contract's Discord binding.
    pub fn normalize(&self, msg: &Message, thread_parent: Option<Id<ChannelMarker>>) -> Value {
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

        let chat_type = match (is_dm, thread_parent) {
            (true, _) => "dm",
            (false, Some(_)) => "thread",
            (false, None) => "group",
        };
        let mut source = json!({
            "platform": "discord",
            "chat_id": msg.channel_id.to_string(),
            "chat_type": chat_type,
            "chat_name": Value::Null,
            "user_id": msg.author.id.to_string(),
            "user_name": msg.author.global_name.clone().unwrap_or_else(|| msg.author.name.clone()),
            "thread_id": thread_parent.map(|_| msg.channel_id.to_string()),
            "chat_topic": Value::Null,
            "message_id": msg.id.to_string(),
        });
        if let Some(parent) = thread_parent {
            source["parent_chat_id"] = json!(parent.to_string());
        }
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

    pub async fn execute_action(&self, store: &Store, action: &Value) -> Value {
        let op = action.get("op").and_then(Value::as_str).unwrap_or("");
        let result = match op {
            "send" => self.op_send(action).await,
            "edit" => self.op_edit(action).await,
            "typing" => self.op_typing(action).await,
            "get_chat_info" => self.op_chat_info(action).await,
            "thread_create" => self.op_thread_create(store, action).await,
            "thread_rename" => self.op_thread_rename(store, action).await,
            other => Err(format!("unsupported op: {other}")),
        };
        match result {
            Ok(value) => value,
            Err(error) => json!({ "success": false, "error": error }),
        }
    }

    async fn op_send(&self, action: &Value) -> Result<Value, String> {
        let channel: Id<ChannelMarker> = send_target(action)?;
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
        let channel: Id<ChannelMarker> = send_target(action)?;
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
        let channel: Id<ChannelMarker> = send_target(action)?;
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

    // ── thread lifecycle (contract §4 Phase 4, issue #31) ────────────────

    /// `thread_create`: a public thread on the parent channel (`chat_id`),
    /// message-anchored when `message_id` is present. The created thread is
    /// remembered (name included) so `only_if_connector_created` renames can
    /// be guarded from our own memory.
    async fn op_thread_create(&self, store: &Store, action: &Value) -> Result<Value, String> {
        let parent: Id<ChannelMarker> = parse_id(action, "chat_id")?;
        let name = thread_name(action)?;
        let created: Channel = if action.get("message_id").and_then(Value::as_str).is_some() {
            let anchor: Id<MessageMarker> = parse_id(action, "message_id")?;
            self.http
                .create_thread_from_message(parent, anchor, &name)
                .await
                .map_err(|e| format!("discord thread create failed: {e}"))?
                .model()
                .await
                .map_err(|e| format!("discord thread create parse failed: {e}"))?
        } else {
            self.http
                .create_thread(parent, &name, ChannelType::PublicThread)
                .await
                .map_err(|e| format!("discord thread create failed: {e}"))?
                .model()
                .await
                .map_err(|e| format!("discord thread create parse failed: {e}"))?
        };
        let thread_id = created.id.to_string();
        self.note_thread(&created).await;
        if let Err(err) = store.remember_thread("discord", &thread_id, &name).await {
            warn!(%err, thread_id, "thread memory write failed; only_if_connector_created renames will decline");
        }
        Ok(json!({ "success": true, "thread_id": thread_id }))
    }

    /// `thread_rename`: PATCH the thread channel's name. Per the contract the
    /// THREAD id rides in `message_id` (Discord ignores `chat_id`). Both
    /// no-clobber guards are enforced connector-side against the thread's
    /// CURRENT name — `only_if_current_name` compares the caller's expected
    /// name, `only_if_connector_created` compares our own created-name memory.
    /// A guard miss is a structured `success: false`, not a transport error.
    async fn op_thread_rename(&self, store: &Store, action: &Value) -> Result<Value, String> {
        let thread: Id<ChannelMarker> = parse_id(action, "message_id")?;
        let name = thread_name(action)?;
        let only_connector = action
            .get("only_if_connector_created")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let only_current = action.get("only_if_current_name").and_then(Value::as_str);

        let memory = store
            .thread_memory_name("discord", &thread.to_string())
            .await
            .map_err(|e| format!("thread memory read failed: {e}"))?;

        if only_connector || only_current.is_some() {
            let current = self
                .http
                .channel(thread)
                .await
                .map_err(|e| format!("discord channel fetch failed: {e}"))?
                .model()
                .await
                .map_err(|e| format!("discord channel parse failed: {e}"))?
                .name;
            if let Err(reason) = rename_guard(
                only_connector,
                only_current,
                memory.as_deref(),
                current.as_deref(),
            ) {
                return Ok(json!({ "success": false, "error": reason }));
            }
        }

        self.http
            .update_channel(thread)
            .name(&name)
            .await
            .map_err(|e| format!("discord thread rename failed: {e}"))?;
        // Refresh memory ONLY for threads we created — inserting rows for
        // foreign threads would make them pass the connector-created guard.
        if memory.is_some() {
            if let Err(err) = store
                .remember_thread("discord", &thread.to_string(), &name)
                .await
            {
                warn!(%err, thread = %thread, "thread memory refresh failed");
            }
        }
        Ok(json!({ "success": true }))
    }
}

fn is_thread_kind(kind: ChannelType) -> bool {
    matches!(
        kind,
        ChannelType::PublicThread | ChannelType::PrivateThread | ChannelType::AnnouncementThread
    )
}

/// Outbound destination: `metadata.thread_id` (gateway targeting a thread —
/// on Discord a thread IS a channel id) wins over `chat_id`.
fn send_target(action: &Value) -> Result<Id<ChannelMarker>, String> {
    if let Some(tid) = action
        .get("metadata")
        .and_then(|m| m.get("thread_id"))
        .and_then(Value::as_str)
    {
        return tid
            .parse::<u64>()
            .map(Id::new)
            .map_err(|_| format!("non-snowflake metadata.thread_id {tid:?}"));
    }
    parse_id(action, "chat_id")
}

/// Required `thread_name`, whitespace-collapsed and clamped to Discord's
/// 100-char limit (mirroring the pinned gateway's own clamp).
pub(crate) fn thread_name(action: &Value) -> Result<String, String> {
    let raw = action
        .get("thread_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if raw.is_empty() {
        return Err("missing thread_name".to_string());
    }
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(collapsed.chars().take(100).collect())
}

/// The no-clobber rename decision (pure, contract Phase 4):
/// `only_if_connector_created` requires the thread be in our created-thread
/// memory AND still carry the name we last set; `only_if_current_name`
/// requires the live name to match the caller's expectation. Errors are the
/// structured-decline reasons.
pub(crate) fn rename_guard(
    only_if_connector_created: bool,
    only_if_current_name: Option<&str>,
    memory: Option<&str>,
    current: Option<&str>,
) -> Result<(), String> {
    if only_if_connector_created {
        let Some(remembered) = memory else {
            return Err("thread was not created by the connector; rename declined".to_string());
        };
        if current != Some(remembered) {
            return Err("thread name was changed externally; rename declined".to_string());
        }
    }
    if let Some(expected) = only_if_current_name {
        if current != Some(expected) {
            return Err(
                "thread name does not match only_if_current_name; rename declined".to_string(),
            );
        }
    }
    Ok(())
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
            application_id: Id::new(BOT_ID),
            thread_parents: tokio::sync::Mutex::new(HashMap::new()),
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
        let event = adapter().normalize(&message_json(json!({})), None);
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
        let event = adapter().normalize(
            &message_json(json!({ "guild_id": "555666777888999000" })),
            None,
        );
        assert_eq!(event["source"]["chat_type"], "group");
        assert_eq!(event["source"]["scope_id"], "555666777888999000");
    }

    #[test]
    fn bot_mention_is_stripped_from_text() {
        let event = adapter().normalize(
            &message_json(json!({
                "guild_id": "1",
                "content": format!("<@{BOT_ID}> what time is it?"),
            })),
            None,
        );
        assert_eq!(event["text"], "what time is it?");
        let nick = adapter().normalize(
            &message_json(json!({
                "content": format!("<@!{BOT_ID}> hi"),
            })),
            None,
        );
        assert_eq!(nick["text"], "hi");
    }

    #[test]
    fn attachments_become_media_urls_and_metadata() {
        let event = adapter().normalize(
            &message_json(json!({
                "content": "",
                "attachments": [{
                    "id": "1",
                    "filename": "photo.png",
                    "size": 4096,
                    "url": "https://cdn.discordapp.com/attachments/a/b/photo.png",
                    "proxy_url": "https://media.discordapp.net/attachments/a/b/photo.png",
                    "content_type": "image/png",
                }],
            })),
            None,
        );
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
        let event = adapter().normalize(
            &message_json(json!({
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
            })),
            None,
        );
        assert_eq!(event["reply_to_message_id"], "42");
        assert_eq!(event["reply_to"]["text"], "my earlier reply");
        assert_eq!(event["reply_to"]["is_own"], true);
    }

    #[test]
    fn slash_text_maps_to_command_type() {
        let event = adapter().normalize(&message_json(json!({ "content": "/help" })), None);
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

    // ── thread support (#31) ─────────────────────────────────────────────

    #[test]
    fn thread_message_normalizes_with_thread_source_fields() {
        let msg = message_json(json!({ "guild_id": "555666777888999000" }));
        let parent: Id<ChannelMarker> = Id::new(424_242);
        let event = adapter().normalize(&msg, Some(parent));
        let source = &event["source"];
        assert_eq!(source["chat_type"], "thread");
        assert_eq!(source["thread_id"], msg.channel_id.to_string());
        assert_eq!(source["chat_id"], msg.channel_id.to_string());
        assert_eq!(source["parent_chat_id"], "424242");
        assert_eq!(source["scope_id"], "555666777888999000");

        // Non-thread guild message keeps the old shape.
        let plain = adapter().normalize(&msg, None);
        assert_eq!(plain["source"]["chat_type"], "group");
        assert_eq!(plain["source"]["thread_id"], Value::Null);
        assert!(plain["source"].get("parent_chat_id").is_none());
    }

    #[test]
    fn send_target_prefers_metadata_thread_id() {
        let threaded = json!({
            "op": "send", "chat_id": "111", "metadata": { "thread_id": "222" },
        });
        assert_eq!(
            send_target(&threaded).unwrap(),
            Id::<ChannelMarker>::new(222)
        );

        let plain = json!({ "op": "send", "chat_id": "111" });
        assert_eq!(send_target(&plain).unwrap(), Id::<ChannelMarker>::new(111));

        // A malformed thread target is an error, never a silent fallback to
        // the parent channel (that would post the reply in the wrong place).
        let bad = json!({ "op": "send", "chat_id": "111", "metadata": { "thread_id": "nope" } });
        assert!(send_target(&bad).is_err());
    }

    #[test]
    fn thread_name_is_required_collapsed_and_clamped() {
        assert!(thread_name(&json!({ "op": "thread_create" })).is_err());
        assert!(thread_name(&json!({ "thread_name": "   " })).is_err());
        assert_eq!(
            thread_name(&json!({ "thread_name": "  space \n  talk  " })).unwrap(),
            "space talk"
        );
        let long = "x".repeat(150);
        assert_eq!(
            thread_name(&json!({ "thread_name": long }))
                .unwrap()
                .chars()
                .count(),
            100
        );
    }

    #[test]
    fn rename_guard_matrix() {
        // Unguarded rename always passes.
        assert!(rename_guard(false, None, None, None).is_ok());
        // connector-created: no memory ⇒ decline.
        assert!(rename_guard(true, None, None, Some("current")).is_err());
        // connector-created: memory matches current ⇒ pass.
        assert!(rename_guard(true, None, Some("name"), Some("name")).is_ok());
        // connector-created: renamed externally ⇒ decline.
        assert!(rename_guard(true, None, Some("name"), Some("changed")).is_err());
        // current-name guard: match ⇒ pass, mismatch ⇒ decline.
        assert!(rename_guard(false, Some("name"), None, Some("name")).is_ok());
        assert!(rename_guard(false, Some("name"), None, Some("other")).is_err());
        // Both guards together must BOTH hold.
        assert!(rename_guard(true, Some("name"), Some("name"), Some("name")).is_ok());
        assert!(rename_guard(true, Some("other"), Some("name"), Some("name")).is_err());
    }
}
