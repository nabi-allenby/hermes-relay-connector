# hermes-relay-connector

**A community-built, open-source connector for [Hermes Relay](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/relay)** — front your self-hosted [Hermes agents](https://github.com/NousResearch/hermes-agent) with Discord while keeping all platform credentials out of the agents, with durable offline buffering and wake-on-message for suspended agents.

> **Not affiliated with, endorsed by, or connected to Nous Research or the
> Hermes project.** This is an independent, community-based implementation of
> the connector side of the *published* relay connector contract
> (`docs/relay-connector-contract.md`, CONTRACT_VERSION 1) from the official
> [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent)
> repository. "Hermes" is used only to describe interoperability.

Rust · single static binary (`hrc`) · SQLite state · MIT (matching upstream Hermes)

```
                Discord (bot token lives HERE and only here)
                          │
                          ▼
              ┌───────────────────────────┐
              │   hermes-relay-connector  │   durable buffer · wake poke
              │   /relay WS · HMAC auth   │   per-chat routing · 4401 revoke
              └───────────────────────────┘
                          ▲  outbound-only dials (no inbound ports on agents)
              hermes gateway processes (N agents, zero platform creds)
```

## Status: v0.1.0 — the acceptance gate passed live

Every criterion of the design's final gate ([G-AC](docs/DESIGN.md#2-final-gate--the-one-acceptance-criterion-that-defines-done)) has been verified against **real, unmodified Hermes gateways and a real Discord bot** (see [`conformance/matrix.md`](conformance/matrix.md) for the run log):

1. Enrollment → authenticated WebSocket → connected-idle. ✅
2. Real multi-turn Discord conversations: DMs + @mention channels, **streamed replies via message edits**, typing indicators, inbound image attachments. ✅
3. **Offline buffering**: agent down → messages buffer durably (surviving a connector restart) → wake URL poked → agent revived → in-order, exactly-once replay. ✅
4. **Two agents behind one bot** with per-chat routing and zero cross-talk. ✅
5. **Revocation**: instance deprovisioned → socket closed `4401` → the gateway latches terminal revocation, no reconnect storm. ✅

## Why use this instead of the native Discord adapter?

- **Credential isolation** — the agent box never holds the Discord token; a compromised gateway can impersonate only itself.
- **Suspend without losing messages** — the native adapter drops messages while the agent is down; the connector buffers them durably, pokes a wake URL, and replays exactly once.
- **One bot, many agents** — several gateways front one Discord bot with per-chat routing.
- **Outbound-only agents** — run behind NAT, in containers, anywhere; zero inbound ports.

## Quickstart (Docker)

```bash
docker run -d --name hrc \
  -v hrc-data:/data \
  -e HRC_ADMIN_TOKEN=$(openssl rand -hex 32) \
  -e HRC_DISCORD_TOKEN=your-bot-token \
  -p 8420:8420 \
  ghcr.io/nabi-allenby/hermes-relay-connector
```

Or from source: `cargo build --release` → `target/release/hrc` (set the env below).

### Enroll a gateway

```bash
# 1. Mint a single-use enrollment token (connector admin):
curl -s -X POST localhost:8420/admin/v1/enroll-tokens \
  -H "Authorization: Bearer $HRC_ADMIN_TOKEN"

# 2. Enroll the Hermes gateway with it:
hermes gateway enroll --connector-url http://your-connector:8420 --token <token>

# 3. Tell the gateway it fronts Discord, then restart it:
#    ~/.hermes/.env → GATEWAY_RELAY_PLATFORMS=discord
```

The gateway now dials out to the connector, handshakes, and your Discord bot talks to your agent. To register a wake URL for scale-to-zero, set it on the instance record (or pass `wakeUrl` at `/relay/provision`).

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `HRC_ADMIN_TOKEN` / `_FILE` | *(required)* | Bearer guarding `/admin/v1/*` and the echo test API (file form preferred — the value never enters a process environment). |
| `HRC_LISTEN` | `127.0.0.1:8420` | Listen address (the Docker image defaults to `0.0.0.0:8420`). |
| `HRC_ADMIN_LISTEN` | *(unset)* | Optional second bind for the operator plane (`/admin/v1/*`, `/relay/provision`, echo API) so it can be firewalled separately from the gateway-facing listener. Unset ⇒ everything on `HRC_LISTEN`. |
| `HRC_DB` | `hrc.db` | SQLite path (Docker: `/data/hrc.db`; keep it on a volume). |
| `HRC_DISCORD_TOKEN` / `HRC_DISCORD_TOKEN_FILE` | *(unset)* | Discord bot token (file form preferred). Unset ⇒ Discord adapter disabled; the echo test platform still runs. |
| `HRC_DEFAULT_GATEWAY` | *(unset)* | Gateway receiving chats with no explicit route. Unset ⇒ single registered gateway, else fail-closed drop. |
| `HRC_PROVISION_TOKEN` / `_FILE` | *(unset)* | Pre-shared bearer enabling `/relay/provision`. Unset ⇒ endpoint disabled (use enrollment). |
| `HRC_PROVISION_NEW_ONLY` | `false` | When `true`, provision may **create** gateway ids but not rotate existing ones (`409`) — a leaked provision token can't hijack live instances. |
| `HRC_TENANT` | `default` | Tenant label for enrollments (single-tenant mode). |
| `HRC_WAKE_COOLDOWN_SECS` | `60` | Min seconds between wake pokes per instance. |
| `HRC_BUFFER_MAX_AGE_SECS` | `1209600` (14 days) | Retention cap for undelivered buffered events; older entries are purged hourly (bounds disk growth and at-rest message exposure for gateways that never return). `0` disables. |
| `HRC_DISABLE_THREAD_OPS` | `false` | When `true`, the `thread_create`/`thread_rename` ops are neither advertised nor executed (structured decline) — for servers that don't want agent-created threads. |
| `HRC_ALLOWED_USERS` | *(unset)* | Comma-separated Discord user ids allowed to talk to the bot at all; anyone else's messages are dropped at ingress. Unset ⇒ no author gate. |
| `HRC_DISCORD_PROVISION` | `false` | Enable the `/provision`, `/bind`, `/unbind`, `/deprovision`, `/restart`, `/dashboard` slash commands: allowlisted users create their own agent session (`s-dc-<user id>`) through the lifecycle-manager and bind chats to it. Also switches routing to **strict binding-only** — an unbound chat is dropped, never routed to another user's gateway. Requires `HRC_LM_URL`. |
| `HRC_LM_URL` | *(unset)* | Lifecycle-manager base URL (e.g. `http://hermes-lifecycle-manager:8080`) for self-provisioning. |
| `HRC_LM_TOKEN` / `_FILE` | *(unset)* | Bearer for the LM's optional `/v1/*` guard. |
| `HRC_PROVISION_IDLE_SECS` | `1800` | Idle timeout handed to self-provisioned sessions. |
| `HRC_PROVISION_TTL_SECS` | `0` | TTL handed to self-provisioned sessions (`0` = none). |
| `HRC_DASHBOARD_URL_TEMPLATE` | *(unset)* | Per-session dashboard URL template for `/dashboard`, with a literal `{session}` placeholder (e.g. `https://{session}.agents.example.com`). Unset ⇒ the command reports desktop access as not configured. |

Self-provisioning flow (`HRC_DISCORD_PROVISION=1`): the operator allowlists user
ids via `HRC_ALLOWED_USERS`; an allowlisted user DMs the bot `/provision` to get
their own agent (fresh pod, DM bound automatically), then runs `/bind` inside a
server channel to attach that channel to their agent (`/unbind` detaches).
`/restart` cycles the agent's pod through the lifecycle-manager — the claim
and its home-directory PVC (memory) survive, only the pod is torn down and
recreated fresh; useful when an agent looks stuck. `/deprovision` is the
opposite: it permanently destroys the agent, its claim, and its home
directory (`confirm: true` is a required option — there is no undo).
`/dashboard` hands out the user's dashboard link from
`HRC_DASHBOARD_URL_TEMPLATE` — poking the lifecycle-manager's wake endpoint
first, so a suspended pod is already booting when the link is clicked. Replies
are ephemeral. Note that binding is per-chat: everyone allowlisted in a
bound channel talks to that channel's agent.

Discord bot setup (Developer Portal): enable **Server Members** + **Message Content** intents; invite with the `bot` + `applications.commands` scopes and View Channels / Send Messages (+Threads) / Read History / Embed Links / Attach Files / Add Reactions permissions.

## HTTP / WS surface

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /relay` | per-gateway HMAC bearer | The relay WebSocket (contract v1 frames). Bad/revoked auth ⇒ close `4401`. |
| `POST /relay/enroll` | single-use enrollment token | Redeem for per-gateway credentials. |
| `POST /relay/provision` | `HRC_PROVISION_TOKEN` | Runtime self-provision (rotates the secret within a 2-deep verify window). |
| `POST /relay/policy` | per-gateway bearer | The gateway's relevance-policy declaration (§7.3). |
| `POST /admin/v1/enroll-tokens` | admin | Mint enrollment tokens. |
| `GET /admin/v1/instances` | admin | List instances: connection state plus sweeper telemetry — `bufferedCount`, `lastInboundAt`/`lastOutboundAt` (unix secs, in-memory: absent after a restart ⇒ treat as "don't suspend yet"), and the conservative `turnInFlight` heuristic (inbound delivered, no later outbound action). |
| `PATCH /admin/v1/instances/{id}` | admin | Partial update of `wakeUrl` / `displayName` (warm-pool spares learn their wake target at adoption). Omitted fields untouched; next poke uses the new URL. `404` unknown, `409` revoked. |
| `POST /admin/v1/instances/{id}/revoke` | admin | Revoke: secrets stop verifying, live sockets closed `4401`. **Terminal** — a revoked id refuses re-enroll/re-provision (`409`) until deleted. |
| `DELETE /admin/v1/instances/{id}` | admin | Deprovision: closes sockets `4401`, then cascade-purges the instance (buffered events, chat bindings, routes, policy, secrets, row) in one transaction. The only path that reclaims a revoked id. |
| `POST /admin/v1/routes` | admin | Bind a platform chat to a gateway instance. |
| `GET /admin/v1/routes[?gatewayId=…]` | admin | List chat bindings (stateless controllers reconcile from this). |
| `DELETE /admin/v1/routes/{platform}/{chatId}` | admin | Unbind a chat — it falls back to default-gateway / fail-closed resolution. `404` when unbound. |
| `POST /echo/inbound`, `GET/DELETE /echo/outbox` | admin | Echo test platform (protocol testing without Discord). |

## Semantics worth knowing

- **Buffering** (contract §3.2): while a gateway is disconnected or has flipped `going_idle`, inbound buffers durably in SQLite with a never-reused per-instance sequence. On reconnect the backlog replays **in order, ack-gated, exactly-once-observable** — surviving both gateway and connector restarts (property-tested over randomized crash sequences).
- **Wake** (§3.3): the first buffered event for a disconnected instance triggers one payload-free GET to its registered wake URL (cooldown-limited, best-effort). Measured pipeline overhead ≈ 2s + your wake mechanism's latency.
- **Relevance** (§7.3): DMs always deliver; multi-party channels require @mention or reply-to-bot unless the gateway's declared policy waives it. Bot authors are dropped by default.
- **Revocation is terminal**: matching the client's 4401 latch, no provisioning path can silently resurrect a revoked id (that would hand its chat bindings and undelivered backlog to the new holder). Reclaiming an id requires the explicit admin `DELETE`, which destroys that state first.
- **Chunking**: the relay lane's long non-streamed replies are split into ≤2000-char Discord messages at word boundaries by the connector (the gateway-side adapter deliberately doesn't chunk).

## Observability

`GET /metrics` serves Prometheus text exposition (unauthenticated, like `/healthz`; it lives on the operator plane, so `HRC_ADMIN_LISTEN` network-isolates it). Import [`docs/observability/grafana-dashboard.json`](docs/observability/grafana-dashboard.json) for a ready-made overview (sessions, buffer depth, wake p95, error rates).

| Metric | Type | Meaning |
|---|---|---|
| `hrc_connected_gateways` | gauge | Live relay WS sessions. |
| `hrc_buffered_events{gateway_id}` | gauge | Undelivered backlog per instance — alert on sustained growth (wedged instance). |
| `hrc_discord_gateway_up` | gauge | 1 after the Discord shard's READY, 0 on shard errors / not configured. |
| `hrc_inbound_events_total` | counter | Platform events accepted (live or buffered). |
| `hrc_outbound_actions_total{action}` | counter | Gateway actions executed (`send`, `edit`, …). |
| `hrc_wake_pokes_total{outcome}` | counter | Pokes `sent` / `failed` / `cooldown_suppressed`. |
| `hrc_auth_failures_total`, `hrc_closes_4401_total` | counter | Denials on the credentialed planes; 4401 closes (bad upgrades + revocations). |
| `hrc_outbound_latency_seconds`, `hrc_drain_duration_seconds`, `hrc_wake_to_reconnect_seconds` | histogram | Op latency; reconnect-drain time; full poke→redial cycle (≈3.6s measured with Docker `docker start` wake). |

Scrape config:

```yaml
scrape_configs:
  - job_name: hrc
    static_configs:
      - targets: ["your-connector:8420"]   # or the HRC_ADMIN_LISTEN address
```

## Security notes

- **Audit log**: every auth-gated mutation (and every denial) on the admin/enroll/provision planes emits a structured `target: "audit"` tracing line with method, path, source IP, and status. Failed auth is throttled per source IP (10 failures/60s → `429`).
- **The returned `deliveryKey` is inert**: contract §6.1 retired signed inbound delivery (inbound rides the authenticated WS). It is issued for forward-compat and verified by nothing.
- **SQLite stores gateway secrets and buffered message bodies in plaintext by design** — HMAC verification needs raw secrets, and buffered events must replay verbatim. Encryption at rest is the deployment's job: put `HRC_DB` on an encrypted volume. (Undelivered bodies are additionally bounded by `HRC_BUFFER_MAX_AGE_SECS`.)
- Docker/K8s: prefer the `*_FILE` credential forms (mounted secrets) over env vars, and set `HRC_ADMIN_LISTEN` so network policy can wall off the operator plane.

## Deviations from the upstream deployment model (v0.1.0)

Tracked in [`conformance/matrix.md`](conformance/matrix.md); both are self-host simplifications to be revisited with real OIDC:

1. `/relay/enroll` does **not** introspect the caller-identity bearer (Nous Portal/OIDC) — the single-use enrollment token is the proof, single-tenant.
2. `/relay/provision` is gated by a pre-shared token instead of NAS/OIDC, and disabled when unset.

## Development

```bash
cargo test                                     # 40 tests incl. proptests + socket integration
cargo clippy --all-targets -- -D warnings
HERMES_CHECKOUT=/path/to/hermes-agent ./conformance/run.sh   # 25 checks vs the pinned real client
```

The conformance suite drives the **actual pinned hermes-agent transport** (see `conformance/HERMES_PIN`) against a live connector; CI runs it on every PR, and the pin is bumped only via a PR whose CI proves the suite green against the new commit.
