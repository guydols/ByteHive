use super::*;
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn attempt_limiter_allows_max_attempts_then_blocks() {
    let limiter = AttemptLimiter::new(5, 15 * 60 * 1000);
    let t0 = 1_000_000;
    for i in 0..5 {
        assert!(
            limiter.check_and_record_at("k", t0 + i).is_ok(),
            "attempt {i} should be allowed"
        );
    }
    // 6th attempt is blocked and stays blocked (never exceeding max count).
    let retry = limiter
        .check_and_record_at("k", t0 + 5)
        .expect_err("6th attempt should be blocked");
    // 15 minutes minus 5ms remaining -> rounds up to 900 seconds.
    assert_eq!(retry, 900);
    let retry2 = limiter.check_and_record_at("k", t0 + 10).unwrap_err();
    assert_eq!(retry2, 900);

    // Other keys are independent.
    assert!(limiter.check_and_record_at("other", t0 + 10).is_ok());
}

#[test]
fn attempt_limiter_window_expiry_resets_budget() {
    let window = 1_000u64;
    let limiter = AttemptLimiter::new(2, window);
    let t0 = 5_000u64;
    assert!(limiter.check_and_record_at("k", t0).is_ok());
    assert!(limiter.check_and_record_at("k", t0 + 1).is_ok());
    let retry = limiter.check_and_record_at("k", t0 + 100).unwrap_err();
    assert_eq!(retry, 1); // 900ms remaining rounds up to 1 second.

    // At the window boundary the counter resets.
    assert!(limiter.check_and_record_at("k", t0 + window).is_ok());
    assert!(limiter.check_and_record_at("k", t0 + window + 1).is_ok());
    assert!(limiter.check_and_record_at("k", t0 + window + 2).is_err());
}

#[test]
fn attempt_limiter_clear_removes_key_and_expiry_is_lazy() {
    let limiter = AttemptLimiter::new(1, 500);
    let t0 = 10_000u64;
    assert!(limiter.check_and_record_at("a", t0).is_ok());
    assert!(limiter.check_and_record_at("a", t0 + 1).is_err());
    limiter.clear("a");
    assert!(limiter.check_and_record_at("a", t0 + 2).is_ok());

    // Expired entries are not scanned/pruned on the hot path; touching a key
    // lazily resets its window and attempt count.
    assert!(limiter.check_and_record_at("b", t0).is_ok());
    assert_eq!(limiter.entries.lock().len(), 2);
    assert!(limiter.check_and_record_at("c", t0 + 503).is_ok());
    {
        let entries = limiter.entries.lock();
        assert!(entries.contains_key("a"));
        assert!(entries.contains_key("b"));
        assert!(entries.contains_key("c"));
    }
    assert!(limiter.check_and_record_at("a", t0 + 503).is_ok());
    let entries = limiter.entries.lock();
    let a = entries.get("a").unwrap();
    assert_eq!(a.start_ms, t0 + 503);
    assert_eq!(a.attempts, 1);
}

#[test]
fn attempt_limiter_map_is_bounded_and_deterministic_at_capacity() {
    let limiter = AttemptLimiter::new(2, 1_000_000);
    let t0 = 1_000_000u64;
    for i in 0..MAX_LIMITER_KEYS {
        let key = format!("k{i:05}");
        assert!(limiter.check_and_record_at(&key, t0 + i as u64).is_ok());
    }
    assert_eq!(limiter.entries.lock().len(), MAX_LIMITER_KEYS);

    // A new key at capacity evicts the oldest window_start deterministically.
    assert!(limiter.check_and_record_at("new", t0 + 10_000).is_ok());
    {
        let entries = limiter.entries.lock();
        assert_eq!(entries.len(), MAX_LIMITER_KEYS);
        assert!(!entries.contains_key("k00000"));
        assert!(entries.contains_key("new"));
    }

    // Inserting many more unique keys never grows past the cap.
    for i in 0..2000 {
        let key = format!("extra{i:05}");
        assert!(limiter.check_and_record_at(&key, t0 + 20_000 + i).is_ok());
    }
    assert!(limiter.entries.lock().len() <= MAX_LIMITER_KEYS);

    // Fresh keys still enforce max_attempts normally.
    let limiter2 = AttemptLimiter::new(2, 1_000);
    assert!(limiter2.check_and_record_at("x", t0).is_ok());
    assert!(limiter2.check_and_record_at("x", t0 + 1).is_ok());
    assert!(limiter2.check_and_record_at("x", t0 + 2).is_err());
    // Lazy reset after the window allows attempts again.
    assert!(limiter2.check_and_record_at("x", t0 + 1_001).is_ok());

    // At capacity, expired entries are evicted before old active ones.
    let limiter3 = AttemptLimiter::new(1, 100);
    for i in 0..MAX_LIMITER_KEYS {
        let key = format!("e{i:05}");
        assert!(limiter3.check_and_record_at(&key, t0 + i as u64).is_ok());
    }
    // At t0 + 100_000 all old windows (started <= t0 + 4095) are expired.
    assert!(limiter3.check_and_record_at("fresh", t0 + 100_000).is_ok());
    {
        let entries = limiter3.entries.lock();
        assert_eq!(entries.len(), 1);
        assert!(entries.contains_key("fresh"));
    }
}

#[test]
fn attempt_limiter_zero_max_always_blocks() {
    let limiter = AttemptLimiter::new(0, 1_000);
    assert_eq!(limiter.check_and_record_at("k", 0).unwrap_err(), 1);
}

#[test]
fn password_hash_slots_cap_concurrency_at_two() {
    // Hold both slots; a third acquirer must stay blocked until one is freed.
    let slot1 = password_hash_slot();
    let slot2 = password_hash_slot();
    let (tx, rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let slot3 = password_hash_slot();
        let _ = tx.send(());
        drop(slot3);
    });

    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "a third password hash slot was granted while two were held"
    );

    drop(slot2);
    drop(slot1);
    // The waiting thread must acquire a slot once capacity is released.
    waiter.join().expect("waiter thread panicked");
    assert!(rx.try_recv().is_ok());

    // UserStore password helpers must acquire the same process-wide slots.
    let slot1 = password_hash_slot();
    let slot2 = password_hash_slot();
    let (tx, rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let hash = crate::users::UserStore::hash_password("secret-password");
        let _ = tx.send(hash);
    });
    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "UserStore::hash_password ran while both hashing slots were held"
    );
    drop(slot2);
    drop(slot1);
    let hash = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("UserStore::hash_password did not run after slot release");
    waiter.join().expect("hash waiter thread panicked");
    assert!(hash.starts_with("$argon2id$"));

    let slot1 = password_hash_slot();
    let slot2 = password_hash_slot();
    let (tx, rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let ok = crate::users::UserStore::verify_password(&hash, "secret-password");
        let _ = tx.send(ok);
    });
    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "UserStore::verify_password ran while both hashing slots were held"
    );
    drop(slot2);
    drop(slot1);
    let ok = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("UserStore::verify_password did not run after slot release")
        .expect("verify should parse the hash");
    waiter.join().expect("verify waiter thread panicked");
    assert!(ok);
}
