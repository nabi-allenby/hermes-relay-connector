//! Chunk D graceful shutdown (#11): the drain path closes live relay
//! sessions with 1001 Going Away — observably NOT the 4401 revocation latch.

mod common;

use common::{FakeGateway, TestServer};

#[tokio::test]
async fn graceful_close_uses_going_away_not_revocation() {
    let server = TestServer::start().await;
    let (secret, _) = server.enroll("gw-drain").await;
    let mut gw = FakeGateway::dial_and_handshake(&server.base, "gw-drain", &secret).await;

    hermes_relay_connector::close_all_sessions(
        &server.state,
        hermes_relay_connector::relay_ws::CLOSE_GOING_AWAY,
    )
    .await;

    match gw.next_frame().await {
        Err(Some(code)) => assert_eq!(code, 1001, "shutdown must not look like revocation"),
        other => panic!("expected close 1001, got {other:?}"),
    }

    // The identity is untouched: an immediate redial with the SAME secret
    // succeeds (contrast revocation, where the redial is 4401 too).
    let mut again = FakeGateway::dial_and_handshake(&server.base, "gw-drain", &secret).await;
    let resp = server.inject("gw-drain", "chat-1", "still alive").await;
    assert_eq!(resp["delivered"], true);
    let frame = again.next_frame().await.expect("live inbound after redial");
    assert_eq!(frame["type"], "inbound");
    assert_eq!(frame["event"]["text"], "still alive");
}
