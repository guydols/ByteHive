//! Shared brute-force protection primitives.
//!
//! [`AttemptLimiter`] is a small fixed-window attempt counter keyed by a
//! caller-supplied string (for example `client_ip|username`). [`password_hash_slot`]
//! caps process-wide concurrent Argon2 hashing to a small number of slots so
//! parallel login/preview checks cannot exhaust CPU or memory.

use parking_lot::{Condvar, Mutex};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default login brute-force budget: 5 attempts per 15 minutes.
pub const LOGIN_MAX_ATTEMPTS: u32 = 5;
/// Default login brute-force window: 15 minutes.
pub const LOGIN_WINDOW_MS: u64 = 15 * 60 * 1000;
/// Per-IP aggregate login budget across all usernames: 50 attempts per window.
pub const LOGIN_IP_MAX_ATTEMPTS: u32 = 50;
/// Per-IP aggregate login window: 15 minutes.
pub const LOGIN_IP_WINDOW_MS: u64 = LOGIN_WINDOW_MS;
/// Hard upper bound on tracked keys in one [`AttemptLimiter`]. When a new key
/// arrives at capacity, expired entries are evicted first (bounded scan), and
/// if still full the entry with the oldest `start_ms` is removed (ties broken
/// lexicographically for deterministic behavior).
pub const MAX_LIMITER_KEYS: usize = 4096;
/// Process-wide limit on concurrent password hash/verify operations.
pub const PASSWORD_HASH_CONCURRENCY: usize = 2;

#[derive(Debug, Clone, Copy)]
struct Window {
    start_ms: u64,
    attempts: u32,
}

/// Fixed-window attempt limiter.
pub struct AttemptLimiter {
    max_attempts: u32,
    window_ms: u64,
    entries: Mutex<HashMap<String, Window>>,
}

impl AttemptLimiter {
    pub fn new(max_attempts: u32, window_ms: u64) -> Self {
        Self {
            max_attempts,
            window_ms,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Check the key's current window and record one attempt atomically.
    ///
    /// Up to `max_attempts` attempts are allowed. Once that many attempts have
    /// been recorded in the current window, further calls are rejected with the
    /// number of seconds until the window resets; blocked calls are not counted
    /// and the stored count never grows past `max_attempts`.
    pub fn check_and_record(&self, key: &str) -> Result<(), u64> {
        self.check_and_record_at(key, now_ms())
    }

    fn check_and_record_at(&self, key: &str, now: u64) -> Result<(), u64> {
        if self.max_attempts == 0 {
            return Err(retry_after_secs(now, now, self.window_ms));
        }

        let mut entries = self.entries.lock();

        // Target-key path: O(1), lazily resetting an expired window without
        // scanning unrelated keys.
        if let Some(entry) = entries.get_mut(key) {
            if now >= entry.start_ms.saturating_add(self.window_ms) {
                entry.start_ms = now;
                entry.attempts = 0;
            }
            if entry.attempts >= self.max_attempts {
                return Err(retry_after_secs(now, entry.start_ms, self.window_ms));
            }
            entry.attempts = entry.attempts.saturating_add(1).min(self.max_attempts);
            return Ok(());
        }

        // New key: only pay a bounded cleanup/eviction cost when the map is at
        // capacity, so the map can never grow without bound.
        if entries.len() >= MAX_LIMITER_KEYS {
            evict_for_new_key(&mut entries, now, self.window_ms);
        }
        entries.insert(
            key.to_string(),
            Window {
                start_ms: now,
                attempts: 1,
            },
        );
        Ok(())
    }

    /// Forget a key's attempts (call on successful authentication).
    pub fn clear(&self, key: &str) {
        self.entries.lock().remove(key);
    }

    /// Number of tracked keys (bounded by [`MAX_LIMITER_KEYS`]).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.lock().len()
    }
}

fn evict_for_new_key(entries: &mut HashMap<String, Window>, now: u64, window_ms: u64) {
    // Drop expired windows first; this scan is bounded by MAX_LIMITER_KEYS and
    // only runs when inserting a brand-new key into a full map.
    entries.retain(|_, w| now < w.start_ms.saturating_add(window_ms));
    while entries.len() >= MAX_LIMITER_KEYS {
        let victim = entries
            .iter()
            .min_by(|(ka, a), (kb, b)| {
                a.start_ms
                    .cmp(&b.start_ms)
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(k, _)| k.clone());
        match victim {
            Some(key) => {
                entries.remove(&key);
            }
            None => break,
        }
    }
}

fn retry_after_secs(now: u64, start_ms: u64, window_ms: u64) -> u64 {
    let remaining = start_ms.saturating_add(window_ms).saturating_sub(now);
    remaining.saturating_add(999) / 1000
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

static HASH_SLOTS_IN_USE: Mutex<usize> = Mutex::new(0);
static HASH_SLOTS_AVAILABLE: Condvar = Condvar::new();

/// RAII slot acquired from [`password_hash_slot`]; dropping it releases the
/// process-wide hashing capacity.
pub struct PasswordHashSlot {
    _private: (),
}

impl Drop for PasswordHashSlot {
    fn drop(&mut self) {
        {
            let mut in_use = HASH_SLOTS_IN_USE.lock();
            *in_use = in_use.saturating_sub(1);
        }
        HASH_SLOTS_AVAILABLE.notify_one();
    }
}

/// Block until one of the [`PASSWORD_HASH_CONCURRENCY`] process-wide password
/// hashing slots is free, and return an RAII guard that releases it on drop.
///
/// Safe to call from `tokio::task::spawn_blocking` and from synchronous
/// handlers alike. Do not hold the guard across another `password_hash_slot()`
/// call in the same thread.
pub fn password_hash_slot() -> PasswordHashSlot {
    let mut in_use = HASH_SLOTS_IN_USE.lock();
    while *in_use >= PASSWORD_HASH_CONCURRENCY {
        HASH_SLOTS_AVAILABLE.wait(&mut in_use);
    }
    *in_use += 1;
    PasswordHashSlot { _private: () }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_ratelimit.rs"]
mod tests;
