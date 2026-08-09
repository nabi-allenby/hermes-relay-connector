# Hermod

**An open-source connector for [Hermes Relay](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/relay)** — front your self-hosted [Hermes agents](https://github.com/NousResearch/hermes-agent) with Discord while keeping all platform credentials out of the agents, with durable offline buffering and wake-on-message for suspended agents.

> Status: pre-implementation. See [`docs/DESIGN.md`](docs/DESIGN.md) for the full design, the verified client baseline, and the milestone plan. The final gate: **Discord fully working through Hermod into unmodified Hermes agents — on any plain Linux host, no Kubernetes required.**

Implements the connector side of `relay-connector-contract.md` (CONTRACT_VERSION 1) from NousResearch/hermes-agent. Not affiliated with Nous Research.

## Why

- Agents hold **no Discord token** — Hermod is the sole credential and identity boundary.
- Agents dial **out** — they run behind NAT, in containers, anywhere, with zero inbound ports.
- **Suspend without losing messages** — Hermod buffers durably while an agent is down, pokes a wake URL, and replays in order, exactly once, when it reconnects.
- One shared Discord bot fronts many agents.

Rust · single static binary · SQLite state · Apache-2.0
