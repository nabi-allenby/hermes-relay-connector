# hermes-relay-connector

**A community-built, open-source connector for [Hermes Relay](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/relay)** — front your self-hosted [Hermes agents](https://github.com/NousResearch/hermes-agent) with Discord while keeping all platform credentials out of the agents, with durable offline buffering and wake-on-message for suspended agents.

> **Not affiliated with, endorsed by, or connected to Nous Research or the
> Hermes project.** This is an independent, community-based implementation of
> the connector side of the *published* relay connector contract
> (`docs/relay-connector-contract.md`, CONTRACT_VERSION 1) from the official
> [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent)
> repository. "Hermes" is used only to describe interoperability.

> Status: R1 complete. See [`docs/DESIGN.md`](docs/DESIGN.md) for the full design, the verified client baseline, and the milestone plan. The final gate: **Discord fully working through the connector into unmodified Hermes agents — on any plain Linux host, no Kubernetes required.**

## Why

- Agents hold **no Discord token** — the connector is the sole credential and identity boundary.
- Agents dial **out** — they run behind NAT, in containers, anywhere, with zero inbound ports.
- **Suspend without losing messages** — the connector buffers durably while an agent is down, pokes a wake URL, and replays in order, exactly once, when it reconnects.
- One shared Discord bot fronts many agents.

Rust · single static binary (`hrc`) · SQLite state · MIT (matching upstream Hermes)

## Status: R1 (echo connector)

The relay protocol core is implemented and conformance-tested against the
pinned Hermes gateway: HMAC bearer auth with secret rotation, the
hello→descriptor handshake, live inbound delivery, the legacy outbound op set,
`going_idle` ack, enrollment/provision, and 4401 revocation semantics.
Durable buffering + wake (R2) and the Discord adapter (R3) are next — see the
[milestones](docs/DESIGN.md#5-milestones-each-ends-with-a-running-artifact-and-a-tagged-pre-release).

```bash
export HRC_ADMIN_TOKEN=$(openssl rand -hex 32)
cargo run
```

Then mint a single-use enrollment token and enroll a gateway:

```bash
curl -s -X POST localhost:8420/admin/v1/enroll-tokens -H "Authorization: Bearer $HRC_ADMIN_TOKEN"
```

```bash
hermes gateway enroll --connector-url http://localhost:8420 --token <token>
```

Conformance against the pinned counterparty (`conformance/HERMES_PIN`):

```bash
HERMES_CHECKOUT=/path/to/hermes-agent ./conformance/run.sh
```
