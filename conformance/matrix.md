# Relay contract requirements matrix

Sources: `docs/relay-connector-contract.md` + `gateway/relay/` at the pinned
counterparty (`conformance/HERMES_PIN`). Verification = the check runs in
`conformance/probe_transport.py` (real pinned transport) and/or
`tests/echo_flow.rs` (socket-level fake gateway). Legend: ✅ implemented+tested
in R1 · ⏳ deferred to the noted milestone · ⚠ deliberate R1 deviation.

## Framing & transport

| Req | Source | Status |
| --- | --- | --- |
| Newline-delimited JSON over WS text; every frame ends `\n` (a frame without it is held forever by the gateway reader) | ws_transport.py `_send`/`_read_loop` | ✅ `ConnectorFrame::to_wire`, probe end-to-end |
| Reader tolerates partial lines and multiple frames per WS message | ws_transport.py `_read_loop` | ✅ `LineAssembler` + combined-frame test |
| Unknown frame types ignored (additive-only evolution) | contract §9 | ✅ `GatewayFrame::Unknown` |
| Malformed frame skipped, never closes the socket | ws_transport `_handle_frame` posture | ✅ `handle_line` warn+skip |

## Upgrade auth (contract §6.1, auth.py)

| Req | Source | Status |
| --- | --- | --- |
| Bearer token = `base64url_unpadded(payload:exp:sig)`, `sig = HMAC_SHA256("{payload}:{exp}", secret)` hex, `payload = gateway_id` | auth.py `make_token`/`make_upgrade_token` | ✅ cross-language vectors in `src/auth.rs` (generated from pinned auth.py, fixed clock) |
| Right-split parse (payload may contain colons); exp=0 never expires; expired rejected | auth.py `verify_token` | ✅ vector tests |
| Multi-secret rotation verify list indexed by peeked gateway_id; constant-time compare | auth.py `verify_signature` | ✅ rotation depth 2, newest first; `secret_rotation_keeps_prior_secret_verifying` |
| Reject upgrade with WS close **4401** (accept-then-close so the client sees the close code, not an HTTP error) | ws_transport `_RELAY_UNAUTHORIZED_CLOSE_CODE` | ✅ probe: pre-handshake 4401 retryable, post-handshake 4401 latches `auth_revoked` |
| Inbound delivery HTTP signature (`x-relay-timestamp`/`x-relay-signature`) | auth.py `verify_delivery_signature` | ⏳ retained-for-forward-compat upstream, no longer used for inbound (contract §3 note); delivery key minted+returned, signing unimplemented |

## Handshake (contract §1–§2)

| Req | Source | Status |
| --- | --- | --- |
| One `hello {platform, botId}` per fronted identity; one `descriptor` reply per hello; FIRST resolves gateway `handshake()` | ws_transport Shape A | ✅ per-hello descriptor; multi-hello accumulates identities |
| CapabilityDescriptor: 9 required fields + additive optionals | descriptor.py | ✅ echo descriptor, field-presence tests both sides |
| `supported_ops` discovery: empty fail-opens to legacy set; new ops only when advertised | descriptor.py `supports_op` | ✅ advertise explicitly incl. `get_chat_info`; probe asserts `send_media` NOT assumed |
| `hello.command_manifest` (Discord slash commands) | contract §4 Phase 4 | ⏳ R3 (accepted + ignored now) |

## Inbound (contract §3)

| Req | Source | Status |
| --- | --- | --- |
| `inbound {event, bufferId?}`; live delivery has NO bufferId; bufferId ⇒ buffered replay requiring `inbound_ack` | contract §3.2 | ✅ both paths (R2): live when drained, seq-as-bufferId when buffered; probe + buffer_flow tests |
| MessageEvent wire form: always-present SessionSource keys (platform, chat_id, chat_type, chat_name, user_id, user_name, thread_id, chat_topic) | contract §3 table, `_event_from_wire` | ✅ probe parses via the real `_event_from_wire`; Rust test asserts key presence |
| Discord `scope_id` (guild) discriminator — the #1 session-collision risk | contract §3 | ✅ (R3) guild id on every guild message, absent on DMs; fixture-tested |
| `interrupt_inbound`, `passthrough_forward`, `context`/`context_error`, `prompt_response`, `reply_to` enrichment | contract §3/§5 | ⏳ R3+ (post-gate for passthrough/prompt) |

## Outbound (contract §4)

| Req | Source | Status |
| --- | --- | --- |
| `outbound {requestId, action}` → `outbound_result {requestId, result}`; per-frame `platform`/`botId` egress tags accepted | ws_transport `_request_response` | ✅ probe: send/edit/typing round-trip through the real blocking futures |
| Result shapes: send/follow_up `{success, message_id?}`, edit/typing `{success}`, get_chat_info `{chat_info:{name,type}}` | contract §4 table + `get_chat_info` unwrap | ✅ |
| Unsupported op → structured `{success:false, error}` (never a dropped request) | §4 posture | ✅ |
| `thread_create {chat_id, thread_name, message_id?}` → `{success, thread_id}` (public thread; message-anchored when `message_id` set), `thread_rename {message_id: THREAD id, thread_name}` → `{success}` — both advertised via `supported_ops` + `supports_threads` (#31) | contract §4 table + Phase 4 prose | ✅ (R5) probe + `tests/thread_ops.rs`; disable knob `HRC_DISABLE_THREAD_OPS` |
| Rename no-clobber guards enforced CONNECTOR-side: `only_if_current_name` (read-compare live name) and `only_if_connector_created` (compare against the connector's own created-thread memory, `connector_threads` table — the pinned gateway sends this flavor because it cannot reproduce the initial name byte-for-byte); guard miss ⇒ structured `{success:false}` | pinned `adapter.py:2151-2178` + contract Phase 4 | ✅ (R5) both flavors probed |
| Thread-aware inbound: `source.thread_id`/`parent_chat_id`/`chat_type:"thread"` on messages in threads (gateway-event cache + lazy channel lookup); chat routes and free scopes bound to the PARENT channel cover its threads; `metadata.thread_id` on send/edit/typing targets the thread | contract §3 Discord binding | ✅ (R5) unit-tested (fixture + route fallback); live Discord pass pending next G-AC-style run |
| send_media / prompt / react / media re-host | contract §4 | ⏳ post-gate (correctly not advertised) |

## Scale-to-zero primitives (contract §3.2–§3.4)

| Req | Source | Status |
| --- | --- | --- |
| `going_idle` → `going_idle_ack` (gateway stays serving until ack) | §3.2 | ✅ (R2) flip is written durably BEFORE the ack; post-ack events buffer (probe + `going_idle_flips_to_buffered_until_rehandshake`) |
| Durable per-instance buffer, in-order ack-gated replay on reconnect handshake, exactly-once-observable | §3.2 | ✅ (R2) SQLite `buffer_entries` + never-resetting per-gateway seq; stop-and-wait drain in the session actor; survives connector restart incl. mid-replay; proptest over randomized op/crash sequences |
| `wakeUrl` stored at enroll/provision; payload-free GET poke on first buffered event; per-instance cooldown; best-effort | §3.3 | ✅ (R2) poke on first buffered event while disconnected; `HRC_WAKE_COOLDOWN_SECS` cooldown; failures swallowed (`wake_poke_fires_once_per_cooldown_window`) |

## Enroll / provision / revocation

| Req | Source | Status |
| --- | --- | --- |
| `POST /relay/enroll {enrollmentToken, gatewayId}` → `{secret, deliveryKey, tenant, gatewayId}`; 403 + `{error}` on bad token; single-use | gateway_enroll.py `_post_enroll` | ✅ probe uses the exact CLI wire shape |
| Caller-identity bearer (Nous Portal / OIDC) introspected to tenant | §6.1 | ⚠ R1: single-tenant mode — the single-use enrollment token is the proof; identity bearer accepted, not introspected. Real OIDC post-gate. |
| `POST /relay/provision` body incl. routeKeys/instanceId/wakeUrl/displayName → same response + `routeKeys`; re-provision per boot rotates secret within verify window | `_post_provision`, `self_provision_relay` | ✅ mechanics; ⚠ auth is pre-shared `HERMOD_PROVISION_TOKEN` (disabled when unset), not NAS/OIDC |
| Deprovision/revoke: secrets stop verifying AND live sockets close 4401; post-handshake 4401 = terminal client-side | contract §3 opt-out, Unit 7d-B | ✅ probe observed the pinned client latch + stop reconnecting |
| Deprovision "drops its author bindings" (the instance's users stop resolving to it) alongside secret revocation | contract §3 opt-out (`/manage/deprovision`) | ✅ (Chunk A) `DELETE /admin/v1/instances/{id}` cascades chat bindings + routes + policy + buffer + row in one transaction (author bindings proper are `/manage/*`, post-gate). Plain `/revoke` remains the flag-only kill switch. |
| Revoked id re-registration | contract silent (kill-switch design lives in the upstream connector repo's private doc) | ✅ (Chunk A) connector policy: refused `409` until the id is explicitly deleted — strictly server-side; the client's terminal 4401 latch means a conforming gateway never retries registration on its own, so no client-visible behavior changes. |
| §3.2 durable buffer: "no loss" — the gateway drains whenever it next reconnects | contract §3.2 / §3.4.5 | ⚠ (Chunk A) `HRC_BUFFER_MAX_AGE_SECS` (default 14 days) purges undelivered events older than the cap — a deliberate durability bound the contract doesn't have, trading unbounded retention of message bodies for a bounded at-rest window. Set `0` for strict-contract unbounded retention. |
| `POST /relay/policy` relevance declaration (per-gateway token auth, full-replace, absent-row default = native defaults) | contract §7.2/§7.3 | ✅ (R3) applied in the Discord delivery gate |
| `/manage/*` management plane (link codes, scope claims, principal policy) | contract §7.2 | ⏳ post-gate |

## R1 verification runs (2026-08-09)

- `cargo test`: 23/23 (unit + socket integration).
- `conformance/run.sh` vs pinned NousResearch/hermes-agent@c9411b7: **22/22**,
  including the pinned transport's own terminal-revocation log line.
- Forward-compat spot check vs hermes-agent@244d296 (pin+1, no relay-path
  changes): **22/22**.
- **Probe B1 (live, full gateway):** a real, unmodified `hermes gateway`
  process (desktop-managed install @244d296) enrolled via `/relay/enroll`
  (self-host mode), authenticated the WS upgrade, handshook, and held a
  conversation turn end to end — injected inbound → typing indicator +
  onboarding send + LLM-generated reply (OpenRouter) back through the relay,
  with the session visible in the Hermes desktop app. R1 exit criterion met.

## R2 verification runs (2026-08-09)

- `cargo test`: 32/32 — incl. 5 buffer integration flows (in-order exactly-once
  replay, unacked-tail redelivery, going_idle flip, connector-crash mid-replay,
  wake-poke cooldown) and a 64-case proptest over randomized
  append/ack/crash sequences with cursor-integrity assertions.
- The proptest caught a real pre-fix bug: seq derived from MAX(seq)+1 reused
  ids after a full drain, letting a stale duplicate ack delete a NEW entry.
  Fixed with a durable, never-resetting per-gateway `next_seq` counter.
- `conformance/run.sh` vs pinned NousResearch/hermes-agent@244d296: **25/25**,
  now including probe-B5 semantics with the REAL client: flip honored (no live
  delivery post-ack), backlog replayed in order on the new handshake, the real
  transport's auto-`inbound_ack`s advanced the cursor, third connection saw no
  redelivery.

## R3 verification runs (2026-08-10)

- `cargo test`: 40/40 — incl. twilight-model fixture tests (guild `scope_id`
  presence/DM absence, bot-mention stripping, attachment media mapping, reply
  `is_own`, command type) and `/relay/policy` + `/admin/v1/routes` auth tests.
- **Live (R3 exit criterion met):** the connector authenticated a real Discord
  bot ("Apollo") and fronted the user's unmodified desktop gateway: DM and
  @mention server-channel conversations answered end to end (typing indicator,
  relevance gate ignoring unaddressed channel chatter).
- **Two-instance isolation (G-AC #4):** a second headless gateway
  (`HERMES_HOME` recipe, probe B4) enrolled and connected concurrently; a
  channel bound via `/admin/v1/routes` routed to it while DMs stayed on the
  default gateway. Outbox evidence: agent 2 stored "goldfinger" in its memory;
  agent 1, asked in the DM, had no knowledge of it. No cross-talk.

## R4 / G-AC verification runs (2026-08-10) — ALL FIVE GATE CRITERIA LIVE

1. **Enrollment + connected-idle**: unmodified gateways (desktop-managed and
   headless `HERMES_HOME` recipe) enrolled and reached connected-idle. ✅
2. **Real multi-turn Discord conversation**: DM + @mention server channel;
   streamed replies via message edits (send + 15 growing edits observed,
   segment rollover at the 2000-char descriptor bound after the connector-side
   chunking fix); typing indicators; inbound image attachment localized and
   described by the agent. Debug notes: streaming required flipping BOTH
   `streaming.enabled` and the `display.platforms.discord.streaming` override
   (gateway-side config, relay-transparent by design). ✅
3. **Offline buffering on real Discord**: gateway stopped; 3 DMs buffered
   durably (seq 4-6); wake poke fired; stub restarted the gateway after a 20s
   simulated autostart; in-order exactly-once replay; agent answered all
   three. (Connector-restart-in-window durability proven in the R2 run.) ✅
4. **Two gateways, one bot**: per-chat routing via /admin/v1/routes;
   agent 2 memorized state agent 1 provably never saw. No cross-talk. ✅
5. **Revocation**: live 4401 close + terminal client latch
   ("relay_disabled", zero reconnect attempts). ✅

## Containerized parity run (2026-08-10) — Docker end to end

Full re-verification with **both sides containerized under Docker** (no host
processes): connector `hrc:local` (the repo Dockerfile, FROM-scratch image)
and an unmodified `hermes-agent:local` (upstream Dockerfile at the pin) on a
user-defined bridge network. The agent reached the connector by service DNS
(`ws://hrc:8420`), outbound-only; Discord bot token file-mounted read-only
into the connector; SQLite on a named volume.

- **Provision path**: `/relay/provision` (pre-shared token) registered
  `gw-container-1`, set the wake URL, and returned rotated credentials in one
  call. Relevance policy declared; connected-idle reached. ✅
- **Live DM conversation** answered end to end through the container pair. ✅
- **Scale-to-zero loop**: `docker stop` → gateway sent `going_idle` on
  SIGTERM (clean §3.2 suspend); next DM buffered durably (seq 1) → single
  §3.3 wake poke (200 OK) to a host stub running `docker start` → agent
  redialed and drained in order. **Message-to-revived-agent: ≈3.6s.** ✅

## R5 verification runs (2026-08-11) — thread lifecycle (#31)

- `cargo test`: 61/61 — incl. the new `tests/thread_ops.rs` echo-platform
  flows (create → both rename-guard flavors → foreign-thread decline →
  `HRC_DISABLE_THREAD_OPS` gating descriptor AND execution) and discord unit
  tests (thread-source normalization, `metadata.thread_id` send targeting
  with no silent fallback on malformed ids, thread-name collapse/clamp, the
  full `rename_guard` matrix).
- `conformance/run.sh` vs pinned NousResearch/hermes-agent@244d296: **31/31**
  — the real transport discovers `thread_create`/`thread_rename` via
  `supported_ops`, creates a thread (`thread_id` in the result), renames under
  `only_if_connector_created` (the flavor the pinned adapter actually sends),
  and receives structured declines on a stale `only_if_current_name` and on a
  foreign thread.
- Discord-side notes for the next live pass: inbound thread detection uses
  ThreadCreate/Update/Delete/ListSync gateway events plus a lazy
  channel-lookup fallback (cached; fetch failures uncached so they recover);
  chat routes and free scopes bound to the parent channel now cover its
  threads; renames read the live thread name before PATCHing so both guards
  compare against Discord truth, and the connector's created-name memory
  (`connector_threads`) refreshes on every rename it performs.
