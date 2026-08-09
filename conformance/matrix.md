# Relay contract requirements matrix (seed)
Populated in R0 from docs/relay-connector-contract.md + gateway/relay/ source.
Verified entries so far (2026-08-09 live session): newline-delimited JSON framing;
frame set (hello/outbound/inbound_ack/interrupt ⇄ descriptor/inbound/outbound_result/
interrupt_inbound/going_idle_ack); HMAC bearer = base64(gateway_id:exp:hmac_hex),
rotation verify list, 4401 semantics; CapabilityDescriptor 9 required fields +
fail-open legacy op set. See docs/DESIGN.md §3.
