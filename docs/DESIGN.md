# hermes-relay-connector — an open-source connector for Hermes Relay

**Status:** v0.1.0 — G-AC passed live (all five criteria; see conformance/matrix.md)
**Date:** 2026-08-09
**Scope:** this document covers ONLY the relay connector. It has no Kubernetes, AKS, or platform-orchestration content by design — the connector is a standalone product. (A separate `hermes-cluster` project consumes it later as a pinned dependency; nothing here depends on that.)

---

## 1. What this is

hermes-relay-connector is a standalone, self-hostable implementation of the **connector side of Hermes Relay**, the credential-separating messaging transport of [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent). The formal interface is `docs/relay-connector-contract.md` in that repo (CONTRACT_VERSION = 1, additive-only evolution). Nous's own connector (`gateway-gateway`, Node/TypeScript) is private; as of 2026-08-09 **no open-source implementation exists** and no one has publicly asked for one. hermes-relay-connector aims to be the first.

In one paragraph: a Hermes gateway configured with `GATEWAY_RELAY_URL` dials **out** to hermes-relay-connector over a single authenticated WebSocket and never holds platform credentials. hermes-relay-connector owns the Discord bot token and socket, normalizes Discord messages into contract `MessageEvent`s, relays the agent's replies back (including edit-based streaming), **durably buffers** messages while a gateway is offline/suspended, replays them in order with ack-gated cursors when it reconnects, and optionally pokes a registered wake URL so a sleeping gateway can be started by whatever runs it. The gateway never learns it is fronting Discord; capabilities are negotiated per-handshake via a `CapabilityDescriptor`.

**Language: Rust.** The connector is long-running, credential-holding infrastructure: no GC pauses on the WS hot path, memory safety at the trust boundary, a single static musl binary, distroless multi-arch images, tiny RSS. The open reference for the *other* end of the wire is Python (`gateway/relay/` in hermes-agent) — we port **semantics, never code**, with the conformance suite against a real gateway as ground truth.

## 2. Final gate — the one acceptance criterion that defines "done"

> **G-AC: Discord fully works through hermes-relay-connector into Hermes agents.** On any plain Linux host (laptop, VPS, container — explicitly *no Kubernetes required*):
>
> 1. `hrc` runs with a Discord bot token and its config; one or more **unmodified, version-pinned** `hermes gateway` processes enroll/provision against it and reach connected-idle.
> 2. A Discord user holds a real multi-turn conversation with a Hermes agent: inbound messages (DM and server channel), streamed replies via message edits honoring the negotiated `max_message_length`/dialect, typing indicator, inbound attachments localized for the agent.
> 3. **Offline buffering proven live:** with the gateway process stopped, ≥3 Discord messages are sent; hermes-relay-connector buffers them durably (surviving a hermes-relay-connector restart in the same window), pokes the registered wake URL (a stub script that starts the gateway is sufficient — no orchestrator implied); the restarted gateway receives the backlog **in order, exactly once** (ack-gated), and answers.
> 4. Two gateways front the same bot concurrently with correct per-chat routing and no cross-talk.
> 5. Revocation works: deprovisioning an instance closes it with 4401; the gateway's terminal-revocation behavior engages (no reconnect storm).
>
> Everything else — media re-hosting, native buttons/clarify prompts, reactions, Telegram, multi-tenant hardening — is post-gate roadmap, legitimately deferred through `supported_ops` negotiation. (Thread lifecycle graduated from this list in #31: `thread_create`/`thread_rename` are implemented, advertised, and conformance-covered as of v0.3.0.)

## 3. Verified client baseline (empirical, 2026-08-09 — ground truth over doc-reading)

A stand-in connector drove hermes-agent **HEAD (v0.20.0, commit c9411b7)**'s real `WebSocketRelayTransport` through a full round-trip in a sandbox: authenticated upgrade → `hello` → descriptor handshake → inbound delivery as a well-formed `MessageEvent` → **automatic `inbound_ack {bufferId}` from the gateway**. The ack-gated buffer mechanism is live in the shipped client. Facts every implementer must honor:

- **Framing:** newline-delimited JSON over WS text messages. Every frame is `serde_json::to_string(&f) + "\n"`; the reader must buffer partial lines and accept multiple frames per WS message. A frame without the trailing `\n` is held forever by the gateway's reader (verified the hard way).
- **Frames (observed / contract §):** gateway→connector: `hello {type, platform, botId}` (one per fronted identity; multi-platform "Shape A"), `outbound {type, requestId, action, platform?, botId?}`, `inbound_ack {type, bufferId}`, `interrupt`. connector→gateway: `descriptor {type, descriptor}` (one per hello'd identity; the FIRST resolves the gateway's `handshake()`), `inbound {type, event, bufferId?}` (`bufferId` present ⇒ buffered/replayed delivery requiring an ack; absent ⇒ live), `outbound_result {type, requestId, result}`, `interrupt_inbound {type, session_key, chat_id}`, `going_idle_ack`.
- **Upgrade auth:** `Authorization: Bearer base64(gateway_id ":" exp ":" hmac_sha256_hex)`; HMAC-SHA256 over `"{payload}:{exp}"`; **multi-secret rotation verify list** indexed by the peeked `gateway_id`. A second signed-HTTP scheme (`sig = HMAC(ts "." body_json)`) covers inbound-receiver POSTs. Close code **4401** (private-use): pre-first-handshake = retryable cold-start race; post-handshake = terminal revocation (client latches, stops reconnecting).
- **CapabilityDescriptor:** 9 required fields — `contract_version, platform, label, max_message_length, supports_draft_streaming, supports_edit, supports_threads, markdown_dialect, len_unit ("chars"|"utf16")` — plus additive optionals (`emoji, platform_hint, pii_safe, supports_context, supported_ops`). Empty `supported_ops` fail-opens to the legacy set `(send, edit, typing, follow_up)`; new ops count only when advertised. Unknown keys are filtered by the client (`from_json`) — additive-only works in both directions.
- **Scale-to-zero is client-armed already:** `go_dormant()`, a reconnect supervisor with dormant re-dial cadence, and drain-buffered-backlog-on-new-handshake (`onResume`) all ship in the client. hermes-relay-connector supplies the other half: `going_idle_ack`, durable buffering, wakeUrl storage + payload-free GET poke on the first buffered event.
- **Test topology is cheap:** repo checkout + `websockets` + `httpx` drives the real transport — no full Hermes install, LLM key, or cluster needed for protocol-level conformance.

## 4. Architecture

```
                 Discord (bot token lives HERE and only here)
                          │  twilight shard(s)
                          ▼
        ┌──────────────────────────────────────────────┐
        │             hermes-relay-connector           │
        │  ingress: Discord events → normalizer        │
        │  router: chat/thread → instance              │
        │  per-instance session actor:                 │
        │     { WS sink, buffer cursor, replay state } │
        │  relay WS server  /relay   (axum upgrade +   │
        │     HMAC bearer verify, rotation list)       │
        │  http: /relay/enroll  /relay/provision       │
        │        /admin/v1/* (instances, activity,     │
        │        revoke)                               │
        │  store (SQLite/sqlx): instances, hashed      │
        │        secrets, buffers, cursors, chat maps  │
        │  wake scheduler: GET wakeUrl on 1st buffered │
        │        event per sleeping instance           │
        └──────────────────────────────────────────────┘
                          ▲ outbound-only dials
              hermes gateway processes (N instances)
              GATEWAY_RELAY_URL / _ID / _SECRET; no platform creds
```

Trust model (contract "A2"): hermes-relay-connector is the **sole crypto/identity boundary** and sole holder of platform secrets; gateways are semi-trusted tenants authenticated per-instance; a compromised gateway can impersonate only itself. Auth-gated Discord media URLs are re-hosted hermes-relay-connector-side post-gate so platform credentials never cross the wire.

**Stack:** tokio · axum (HTTP + WS upgrade) · tokio-tungstenite · twilight (Discord — precise gateway/rate-limit control, clean actor decomposition) · sqlx + SQLite (WAL) on a local volume · hmac/sha2 · serde (unknown-field-tolerant, additive-only) · tracing. Distribution: single musl binary; `FROM scratch`-class multi-arch image; `docker run -v hrc-data:/data -e DISCORD_TOKEN=... ghcr.io/nabi-allenby/hermes-relay-connector`.

**The hard 20% is the buffer.** Ack-gated, in-order, exactly-once-observable delivery across gateway restarts *and* hermes-relay-connector restarts, with the ambiguous mid-send case labeled per Hermes's honest at-least-once semantics. Mandated: `proptest` property tests over randomized disconnect/reorder/crash sequences, plus a CI chaos job that kills hermes-relay-connector mid-replay and asserts cursor integrity on restart.

## 5. Milestones (each ends with a running artifact and a tagged pre-release)

| M | Deliverable | Exit criterion |
|---|---|---|
| **R0** | **Requirements matrix** (`conformance/matrix.md`): every frame/field/obligation from the contract doc + `gateway/relay/` source, with source-line refs. Seeded from §3. | Matrix reviewed; doubles as the upstream-Discussion attachment. Post the Discussion (first public ask: are third-party connectors supported? gateway-gateway OSS plans?) |
| **R1** | **Echo connector**: WS server, HMAC auth + rotation, descriptor handshake, echo platform; `/relay/enroll` + `/relay/provision`. | Real pinned `hermes gateway run` (full process, not just the transport — probe B1) enrolls via real `hermes gateway enroll`, handshakes, converses through echo. Outbound frame shapes captured & pinned (probe B3, stub LLM provider). |
| **R2** | **Durable buffer + wake**: SQLite store, cursors, ack-gated replay, `going_idle_ack`, wakeUrl registry + poke. | Kill gateway → buffer 3 → poke stub wake script → fresh gateway process on same state dir → in-order exactly-once replay (probe B5). Chaos: hermes-relay-connector killed mid-replay, restarts clean. proptest suite green. |
| **R3** | **Discord adapter**: twilight ingress, chat routing, send/edit streaming under rate limits per descriptor rules, typing, inbound attachments; multi-instance routing. | Live Discord conversation with a Hermes agent; two concurrent instances isolated. |
| **R4** | **Gate + v0.1.0**: revocation path, headless-gateway recipe (probe B4: non-interactive `HERMES_HOME`), docs, docker quickstart, conformance in CI vs pinned Hermes. | **G-AC passes end-to-end.** Tag v0.1.0, publish multi-arch image to GHCR, announce in the Nous community. |

Sizing: ~4,000–6,000 lines of Rust + tests; ~3–4 focused weekends AI-assisted to the gate.

## 6. Risks & kill criteria (relay-scoped)

- **Contract instability (top):** experimental; changes may land in lockstep with the private repo. Mitigate: pin the Hermes version; conformance suite is the only upgrade gate; weekly `git log -- gateway/relay docs/relay-connector-contract.md` diff against the pin. *Kill/pause criterion:* two breaking bumps between R1 and R3.
- **Private-repo semantics gap:** enroll/provision or outbound behaviors under-specified publicly. Mitigate: resolve empirically against the real gateway (R1 probes B1–B3 are the gate-keepers); escalate ambiguities to the upstream Discussion. *Kill criterion:* a required behavior provably unimplementable from public information.
- **Upstream ships/opens an official connector:** the "first OSS implementation" prize dies; utility and the pivot (contribute wake/self-host features; keep hermes-relay-connector for the self-host niche) survive. Not a kill — a re-scope.
- **Cross-language port drift:** rule — no behavior justified by "the Python does X" without a matrix entry and a conformance test.
- **Naming/branding:** renamed from "Hermod" to "hermes-relay-connector" (2026-08-09, pre-publication): maximally descriptive, and distinct from both the unrelated `hermes-relay` Android app and Cosmos's Hermes. Binary/env prefix: `hrc`/`HRC_*`. The README states prominently that this is a community project implementing the *published* relay connector contract from the official NousResearch/hermes-agent repo, with no affiliation to or endorsement by Nous Research; "Hermes" appears only to describe interoperability. License is MIT to match upstream hermes-agent (community rule: upstream's license or more permissive).

## 7. Repository conventions

MIT (matching upstream hermes-agent; community rule: upstream license or more permissive). Conventional commits. `main` protected; CI = fmt + clippy(-D warnings) + test + proptest + conformance-vs-pinned-hermes + chaos. Semver from v0.1.0 (gate); `CONTRACT_VERSION` compatibility stated per release. Pinned counterparty recorded in `conformance/HERMES_PIN` and bumped only via a PR whose CI proves the suite green against the new pin.
