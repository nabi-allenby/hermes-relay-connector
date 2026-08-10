//! Property tests over the durable buffer (the DESIGN.md mandate: randomized
//! append/ack/crash sequences with cursor-integrity assertions).
//!
//! The model is a simple in-memory queue of (seq, payload). After EVERY
//! operation — including a simulated crash/restart (drop the pool, reopen the
//! same SQLite file) — the store must agree with the model on: the replay
//! cursor (oldest pending entry), the pending count, payload order, and the
//! buffered-only flip. Seqs must be strictly increasing and never reused,
//! and an acked entry must never reappear.

use hermes_relay_connector::store::Store;
use proptest::prelude::*;
use std::collections::VecDeque;

#[derive(Debug, Clone)]
enum Op {
    /// Durably append one event.
    Append,
    /// The gateway acked the in-flight head (delivered → inbound_ack landed).
    AckHead,
    /// A delivered-but-unacked head (gateway crash mid-drain): no store
    /// mutation — the tail must simply redeliver. Modeled implicitly: this op
    /// asserts the cursor did NOT move.
    DeliverNoAck,
    /// Connector crash + restart: drop the pool, reopen the same file.
    CrashRestart,
    /// going_idle flip on / guarded clear.
    Flip,
    ClearFlip,
    /// Retention purge (#17) with a future cutoff: every pending entry drops;
    /// the seq counter must NOT reset (it lives on the gateway row).
    PurgeAll,
    /// Cascade delete + immediate re-register (#16): a fresh identity — empty
    /// buffer, flip cleared, and the ONE legitimate seq restart.
    DeleteAndReregister,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => Just(Op::Append),
        3 => Just(Op::AckHead),
        1 => Just(Op::DeliverNoAck),
        1 => Just(Op::CrashRestart),
        1 => Just(Op::Flip),
        1 => Just(Op::ClearFlip),
        1 => Just(Op::PurgeAll),
        1 => Just(Op::DeleteAndReregister),
    ]
}

async fn check_agreement(store: &Store, model: &VecDeque<(i64, i64)>, flipped: bool) {
    let len = store.buffer_len("gw").await.expect("len");
    assert_eq!(len, model.len() as i64, "pending count diverged");
    let head = store.next_unacked("gw").await.expect("next");
    match (head, model.front()) {
        (None, None) => {}
        (Some((seq, ev)), Some((mseq, mn))) => {
            assert_eq!(seq, *mseq, "replay cursor diverged");
            assert_eq!(ev["n"].as_i64().expect("n"), *mn, "payload order diverged");
        }
        (got, want) => panic!("cursor diverged: store={got:?} model={want:?}"),
    }
    let rec = store.get_gateway("gw").await.expect("get").expect("exists");
    assert_eq!(rec.buffered_only, flipped, "flip state diverged");
}

async fn run_sequence(db: &str, ops: Vec<Op>) {
    let mut store = Store::open(db).await.expect("open");
    store.register_gateway("gw", "t").await.expect("register");

    let mut model: VecDeque<(i64, i64)> = VecDeque::new();
    let mut flipped = false;
    let mut payload_counter: i64 = 0;
    let mut last_seq: i64 = 0;

    for op in ops {
        match op {
            Op::Append => {
                payload_counter += 1;
                let (seq, was_empty) = store
                    .append_buffer("gw", &serde_json::json!({"n": payload_counter}))
                    .await
                    .expect("append");
                assert!(seq > last_seq, "seq must be strictly increasing (no reuse)");
                last_seq = seq;
                assert_eq!(
                    was_empty,
                    model.is_empty(),
                    "was_empty (wake trigger) diverged"
                );
                model.push_back((seq, payload_counter));
            }
            Op::AckHead => {
                if let Some((seq, _)) = model.pop_front() {
                    assert!(
                        store.ack_buffer("gw", seq).await.expect("ack"),
                        "head must be ackable"
                    );
                    // A duplicate ack of the same seq must be a no-op.
                    assert!(!store.ack_buffer("gw", seq).await.expect("dup ack"));
                }
            }
            Op::DeliverNoAck => {
                // Delivery without ack mutates nothing; cursor must hold.
                let before = store.next_unacked("gw").await.expect("next");
                let after = store.next_unacked("gw").await.expect("next");
                assert_eq!(
                    before.as_ref().map(|(s, _)| *s),
                    after.as_ref().map(|(s, _)| *s)
                );
            }
            Op::CrashRestart => {
                store = Store::open(db).await.expect("reopen");
            }
            Op::Flip => {
                store.set_buffered_only("gw", true).await.expect("flip");
                flipped = true;
            }
            Op::ClearFlip => {
                let cleared = store.clear_flip_if_empty("gw").await.expect("clear");
                assert_eq!(
                    cleared,
                    model.is_empty(),
                    "guarded clear must track emptiness"
                );
                if cleared {
                    flipped = false;
                }
            }
            Op::PurgeAll => {
                // Every entry was created in the past; a future cutoff drops
                // them all and reports the exact count.
                let purged = store
                    .purge_buffer_older_than(hermes_relay_connector::store::now_unix() + 10)
                    .await
                    .expect("purge");
                assert_eq!(purged, model.len() as u64, "purge count diverged");
                model.clear();
                // The counter never resets on purge: the next append's seq is
                // asserted > last_seq by the Append arm.
            }
            Op::DeleteAndReregister => {
                assert!(store.delete_gateway("gw").await.expect("delete"));
                store
                    .register_gateway("gw", "t")
                    .await
                    .expect("re-register");
                model.clear();
                flipped = false;
                // Fresh identity: the one place a seq restart is legitimate
                // (the old identity's sessions are gone by construction).
                last_seq = 0;
            }
        }
        check_agreement(&store, &model, flipped).await;
    }

    // Final drain: everything still pending replays in exact append order.
    while let Some((mseq, mn)) = model.pop_front() {
        let (seq, ev) = store
            .next_unacked("gw")
            .await
            .expect("next")
            .expect("pending");
        assert_eq!((seq, ev["n"].as_i64().expect("n")), (mseq, mn));
        store.ack_buffer("gw", seq).await.expect("ack");
    }
    assert!(store.next_unacked("gw").await.expect("next").is_none());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, .. ProptestConfig::default() })]

    #[test]
    fn buffer_cursor_integrity_under_random_ops_and_crashes(
        ops in proptest::collection::vec(op_strategy(), 1..40)
    ) {
        let dir = std::env::temp_dir().join(format!(
            "hrc-prop-{}",
            hermes_relay_connector::store::random_hex_32()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db = dir.join("prop.db").to_string_lossy().to_string();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(run_sequence(&db, ops));
        std::fs::remove_dir_all(&dir).ok();
    }
}
