use super::*;
use serde_json::json;

#[test]
fn drop_counter_counts_queue_full_drops() {
    let bus = MessageBus::new();
    let rx = bus.subscribe("t", 4);
    for i in 0..10 {
        bus.publish("s", "t", json!(i));
    }
    let mut received = 0u64;
    while rx.try_recv().is_ok() {
        received += 1;
    }
    assert_eq!(received, 4);
    assert_eq!(rx.dropped(), 6);
    assert_eq!(received + rx.dropped(), 10);
}

#[test]
fn large_queue_absorbs_burst_without_drops() {
    let bus = MessageBus::new();
    let rx = bus.subscribe("*", 16_384);
    for i in 0..10_000u64 {
        bus.publish("s", "burst.topic", json!({ "i": i }));
    }
    assert_eq!(rx.dropped(), 0);
    let mut received = 0u64;
    while rx.try_recv().is_ok() {
        received += 1;
    }
    assert_eq!(received, 10_000);
}

#[test]
fn drop_counter_is_per_subscriber() {
    let bus = MessageBus::new();
    let small = bus.subscribe("*", 1);
    let big = bus.subscribe("*", 100);
    for i in 0..5 {
        bus.publish("s", "t", json!(i));
    }
    assert_eq!(small.dropped(), 4);
    assert_eq!(big.dropped(), 0);
}

#[test]
fn publish_reaches_exact_subscriber() {
    let bus = MessageBus::new();
    let rx = bus.sub("auth.login");
    bus.publish("core", "auth.login", json!({"user": "alice"}));
    let msg = rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .unwrap();
    assert_eq!(msg.source, "core");
    assert_eq!(msg.topic, "auth.login");
    assert_eq!(msg.payload["user"], "alice");
}

#[test]
fn publish_reaches_wildcard_subscriber() {
    let bus = MessageBus::new();
    let rx = bus.sub("filesync.*");
    bus.publish("fs", "filesync.sync_complete", json!(null));
    let msg = rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .unwrap();
    assert_eq!(msg.topic, "filesync.sync_complete");
}

#[test]
fn publish_reaches_global_wildcard() {
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    bus.publish("x", "any.topic", json!(1));
    let msg = rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .unwrap();
    assert_eq!(msg.topic, "any.topic");
}

#[test]
fn message_ids_are_monotonically_increasing() {
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    bus.publish("s", "t1", json!(null));
    bus.publish("s", "t2", json!(null));
    let m1 = rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .unwrap();
    let m2 = rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .unwrap();
    assert!(m2.id > m1.id);
}

#[test]
fn patterns_returns_registered_keys() {
    let bus = MessageBus::new();
    let _r1 = bus.sub("topic.a");
    let _r2 = bus.sub("topic.b");
    let pats = bus.patterns();
    assert!(pats.contains(&"topic.a".to_string()));
    assert!(pats.contains(&"topic.b".to_string()));
}

#[test]
fn full_queue_does_not_panic() {
    let bus = MessageBus::new();
    let _rx = bus.subscribe("t", 1);
    bus.publish("s", "t", json!(1));
    bus.publish("s", "t", json!(2));
}

#[test]
fn gc_removes_entries_when_all_receivers_dropped() {
    let bus = MessageBus::new();
    {
        let _rx = bus.sub("ephemeral.topic");
        // _rx is dropped here, all senders for this pattern are gone
    }
    // After gc the pattern should be removed
    bus.gc();
    let pats = bus.patterns();
    assert!(!pats.contains(&"ephemeral.topic".to_string()));
}

#[test]
fn publish_removes_disconnected_subscribers_automatically() {
    let bus = MessageBus::new();
    let dead = bus.sub("drop.topic");
    let alive = bus.sub("drop.topic");
    let other_pattern_dead = bus.sub("never.published");
    drop(dead);
    drop(other_pattern_dead);

    // Publishing to the topic notices the dead subscriber and prunes it,
    // while the live subscriber for the same pattern stays registered.
    bus.publish("src", "drop.topic", json!({"x": 1}));
    let msg = alive
        .recv_timeout(std::time::Duration::from_millis(200))
        .expect("live subscriber should receive message");
    assert_eq!(msg.payload["x"], 1);
    assert_eq!(bus.patterns(), vec!["drop.topic".to_string()]);

    drop(alive);
    bus.publish("src", "drop.topic", json!({"x": 2}));
    assert!(
        bus.patterns().is_empty(),
        "disconnected subscribers remained: {:?}",
        bus.patterns()
    );
}

#[test]
fn publish_to_disconnected_subscriber_does_not_panic() {
    let bus = MessageBus::new();
    let rx = bus.sub("dropped.topic");
    drop(rx);
    bus.publish("src", "dropped.topic", json!({"x": 1}));
}

#[test]
fn wildcard_suffix_pattern_matches_exact_prefix() {
    let bus = MessageBus::new();
    let rx = bus.sub("auth.*");
    bus.publish("core", "auth", json!(null));
    let msg = rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .unwrap();
    assert_eq!(msg.topic, "auth");
}
