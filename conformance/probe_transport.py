#!/usr/bin/env python3
"""Conformance probe: drive the REAL pinned hermes-agent relay transport
(`gateway.relay.ws_transport.WebSocketRelayTransport`) against a running
hermes-relay-connector and assert the R1 obligations end to end.

The pinned counterparty commit lives in `conformance/HERMES_PIN`; the checkout
must be on PYTHONPATH. Run via `conformance/run.sh` (needs python 3.10+ with
websockets + pyyaml + httpx — uv handles that).

Covers: enroll response shape, HMAC bearer upgrade, hello→descriptor handshake
(9 required fields + supported_ops discovery), live inbound delivery parsed by
the real `_event_from_wire`, the §4 outbound result shapes, going_idle→ack,
post-handshake 4401 revocation latching terminal `auth_revoked`, and the
pre-handshake 4401 staying retryable.
"""

import asyncio
import json
import os
import sys
import urllib.request

BASE = os.environ.get("HRC_URL", "http://127.0.0.1:8420").rstrip("/")
ADMIN = os.environ["HRC_ADMIN_TOKEN"]

RESULTS: list[bool] = []


def http(method: str, path: str, body=None, bearer=None):
    req = urllib.request.Request(
        BASE + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Content-Type": "application/json",
            **({"Authorization": f"Bearer {bearer}"} if bearer else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def check(name: str, cond: bool, detail: str = ""):
    RESULTS.append(bool(cond))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


async def main() -> int:
    from gateway.relay.ws_transport import WebSocketRelayTransport

    # ── enroll (same wire shape hermes_cli/gateway_enroll.py posts) ──────
    minted = http("POST", "/admin/v1/enroll-tokens", {}, bearer=ADMIN)
    enrolled = http(
        "POST",
        "/relay/enroll",
        {"enrollmentToken": minted["token"], "gatewayId": "gw-conformance"},
        bearer="dummy-identity-token",
    )
    check(
        "enroll returns secret+deliveryKey+tenant+gatewayId",
        all(k in enrolled for k in ("secret", "deliveryKey", "tenant", "gatewayId")),
    )
    secret = enrolled["secret"]

    # ── handshake over the real transport ────────────────────────────────
    inbox: asyncio.Queue = asyncio.Queue()
    t = WebSocketRelayTransport(
        BASE, "echo", "bot-1", gateway_id="gw-conformance", upgrade_secret=secret
    )

    async def on_inbound(event):
        await inbox.put(event)

    t.set_inbound_handler(on_inbound)
    await t.connect()
    d = await t.handshake()
    check("handshake resolves a CapabilityDescriptor", d is not None)
    check("descriptor contract_version == 1", d.contract_version == 1)
    check("descriptor platform echoes hello identity", d.platform == "echo")
    check("descriptor len_unit is chars", d.len_unit == "chars")
    check("descriptor max_message_length > 0", d.max_message_length > 0)
    check("descriptor advertises send", d.supports_op("send"))
    check("descriptor advertises get_chat_info (non-legacy op)", d.supports_op("get_chat_info"))
    check("descriptor does not advertise send_media", not d.supports_op("send_media"))

    # ── live inbound, parsed by the real _event_from_wire ────────────────
    http(
        "POST",
        "/echo/inbound",
        {
            "gatewayId": "gw-conformance",
            "chatId": "chat-A",
            "text": "ping from conformance",
            "userId": "user-7",
            "userName": "Prober",
        },
        bearer=ADMIN,
    )
    event = await asyncio.wait_for(inbox.get(), timeout=5)
    check("inbound text round-trips", event.text == "ping from conformance")
    check("inbound source chat_id", event.source.chat_id == "chat-A")
    check("inbound source user_id", event.source.user_id == "user-7")
    check(
        "inbound stamped delivered_via_upstream_relay",
        bool(getattr(event.source, "delivered_via_upstream_relay", False)),
    )

    # ── outbound action set (§4 result shapes) ───────────────────────────
    r = await t.send_outbound({"op": "send", "chat_id": "chat-A", "content": "reply"})
    check("send → success + message_id", r.get("success") is True and bool(r.get("message_id")))
    mid = r.get("message_id", "")
    r = await t.send_outbound(
        {"op": "edit", "chat_id": "chat-A", "message_id": mid, "content": "reply, edited"}
    )
    check("edit → success", r.get("success") is True)
    r = await t.send_outbound({"op": "typing", "chat_id": "chat-A"})
    check("typing → success", r.get("success") is True)
    info = await t.get_chat_info("chat-A")
    check("get_chat_info → name+type", bool(info.get("name")) and bool(info.get("type")))
    r = await t.send_outbound(
        {"op": "send_media", "chat_id": "chat-A", "media_kind": "image", "source_url": "http://x"}
    )
    check("unadvertised op → structured failure", r.get("success") is False and bool(r.get("error")))

    # ── thread lifecycle ops (§4 Phase 4, issue #31) ─────────────────────
    check("descriptor advertises thread_create", d.supports_op("thread_create"))
    check("descriptor advertises thread_rename", d.supports_op("thread_rename"))
    r = await t.send_outbound(
        {"op": "thread_create", "chat_id": "chat-A", "thread_name": "conformance thread"}
    )
    check("thread_create → success + thread_id", r.get("success") is True and bool(r.get("thread_id")))
    tid = r.get("thread_id", "")
    r = await t.send_outbound(
        {
            "op": "thread_rename",
            "chat_id": "chat-A",
            "message_id": tid,
            "thread_name": "conformance thread II",
            "only_if_connector_created": True,
        }
    )
    check("thread_rename (connector-created guard) → success", r.get("success") is True)
    r = await t.send_outbound(
        {
            "op": "thread_rename",
            "chat_id": "chat-A",
            "message_id": tid,
            "thread_name": "clobbered",
            "only_if_current_name": "stale name",
        }
    )
    check(
        "thread_rename guard mismatch → structured decline",
        r.get("success") is False and "declined" in str(r.get("error", "")),
    )
    r = await t.send_outbound(
        {
            "op": "thread_rename",
            "chat_id": "chat-A",
            "message_id": "never-created-thread",
            "thread_name": "hijack",
            "only_if_connector_created": True,
        }
    )
    check(
        "thread_rename of foreign thread → structured decline",
        r.get("success") is False and bool(r.get("error")),
    )

    # ── going_idle → going_idle_ack (§3.2 flip primitive) ────────────────
    acked = await t.go_idle(timeout_s=5)
    check("going_idle acked", acked is True)

    # ── §3.2 buffered flip + ack-gated replay (probe B5, real client) ────
    # After the ack, events must buffer durably instead of reaching the
    # still-open socket.
    http(
        "POST",
        "/echo/inbound",
        {"gatewayId": "gw-conformance", "chatId": "chat-A", "text": "buffered-1"},
        bearer=ADMIN,
    )
    http(
        "POST",
        "/echo/inbound",
        {"gatewayId": "gw-conformance", "chatId": "chat-A", "text": "buffered-2"},
        bearer=ADMIN,
    )
    await asyncio.sleep(0.5)
    check("flipped ⇒ no live delivery on the old socket", inbox.empty())
    await t.disconnect()

    # Reconnect (the drain trigger): the REAL transport receives the backlog
    # in order and auto-acks each bufferId (`_send_inbound_ack`).
    inbox3: asyncio.Queue = asyncio.Queue()
    t3 = WebSocketRelayTransport(
        BASE, "echo", "bot-1", gateway_id="gw-conformance", upgrade_secret=secret
    )

    async def on_inbound3(event):
        await inbox3.put(event)

    t3.set_inbound_handler(on_inbound3)
    await t3.connect()
    await t3.handshake()
    replay1 = await asyncio.wait_for(inbox3.get(), timeout=5)
    replay2 = await asyncio.wait_for(inbox3.get(), timeout=5)
    check(
        "backlog replays in order on the new handshake",
        (replay1.text, replay2.text) == ("buffered-1", "buffered-2"),
    )
    await asyncio.sleep(0.5)  # let the client's inbound_acks flush
    await t3.disconnect()

    # A third connection proves the real client's acks advanced our cursor:
    # nothing redelivers (exactly-once observable).
    inbox4: asyncio.Queue = asyncio.Queue()
    t4 = WebSocketRelayTransport(
        BASE, "echo", "bot-1", gateway_id="gw-conformance", upgrade_secret=secret
    )

    async def on_inbound4(event):
        await inbox4.put(event)

    t4.set_inbound_handler(on_inbound4)
    await t4.connect()
    await t4.handshake()
    await asyncio.sleep(1.0)
    check("acked backlog never redelivers", inbox4.empty())

    # ── revocation: post-handshake 4401 is terminal (§3 / Unit 7d-B) ─────
    http("POST", "/admin/v1/instances/gw-conformance/revoke", {}, bearer=ADMIN)
    for _ in range(50):
        if t4.auth_revoked:
            break
        await asyncio.sleep(0.1)
    check("post-handshake 4401 latches auth_revoked (terminal)", t4.auth_revoked)
    await t4.disconnect()

    # ── pre-handshake 4401 stays retryable (cold-start race, not revocation) ──
    t2 = WebSocketRelayTransport(
        BASE, "echo", "bot-1", gateway_id="gw-conformance", upgrade_secret="wrong-secret"
    )
    rejected = False
    try:
        await t2.connect()
        await asyncio.wait_for(t2.handshake(), timeout=2)
    except Exception:
        rejected = True
    check("bad-secret upgrade rejected (no descriptor)", rejected)
    check("pre-handshake 4401 does NOT latch auth_revoked", not t2.auth_revoked)
    await t2.disconnect()

    print()
    ok, total = sum(RESULTS), len(RESULTS)
    print(f"{ok}/{total} conformance checks passed")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
