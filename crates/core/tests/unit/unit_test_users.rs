use super::*;

fn login_session(store: &Arc<UserStore>) -> Session {
    store.complete_setup("testpassword123").unwrap();
    store.login("admin", "testpassword123").unwrap()
}

#[test]
fn session_records_creation_time_and_absolute_lifetime_constants() {
    assert_eq!(SESSION_ABSOLUTE_TTL_MS, 7 * 24 * 3600 * 1000);
    assert_eq!(SESSION_IDLE_TTL_MS, 8 * 3600 * 1000);
    let store = UserStore::empty();
    let sess = login_session(&store);
    assert!(sess.created_ms > 0);
    assert!(sess.expires_ms >= sess.created_ms);
    assert_eq!(
        sess.expires_ms,
        sess.created_ms.saturating_add(SESSION_IDLE_TTL_MS)
    );
    assert_eq!(
        sess.absolute_expiry_ms(),
        sess.created_ms.saturating_add(SESSION_ABSOLUTE_TTL_MS)
    );
}

#[test]
fn validate_rejects_and_removes_absolute_expired_session_even_if_idle_valid() {
    let store = UserStore::empty();
    let sess = login_session(&store);
    let now = now_ms();
    {
        let mut sessions = store.sessions.write();
        let s = sessions.get_mut(&sess.token).unwrap();
        s.created_ms = now.saturating_sub(SESSION_ABSOLUTE_TTL_MS + 1);
        // Idle expiry is still in the future.
        s.expires_ms = now.saturating_add(SESSION_IDLE_TTL_MS);
    }
    assert!(store.validate(&sess.token).is_none());
    assert!(
        !store.sessions.read().contains_key(&sess.token),
        "hard-expired session must be removed from the session map"
    );
}

#[test]
fn validate_rejects_and_removes_idle_expired_session() {
    let store = UserStore::empty();
    let sess = login_session(&store);
    let now = now_ms();
    {
        let mut sessions = store.sessions.write();
        let s = sessions.get_mut(&sess.token).unwrap();
        s.expires_ms = now.saturating_sub(1);
    }
    assert!(store.validate(&sess.token).is_none());
    assert!(!store.sessions.read().contains_key(&sess.token));
}

#[test]
fn refresh_caps_idle_expiry_at_absolute_lifetime_and_removes_expired() {
    let store = UserStore::empty();
    let sess = login_session(&store);
    let now = now_ms();
    // Place the session 60 seconds before its 7-day absolute cap with a
    // near-term idle expiry that refresh will extend.
    {
        let mut sessions = store.sessions.write();
        let s = sessions.get_mut(&sess.token).unwrap();
        s.created_ms = now.saturating_sub(SESSION_ABSOLUTE_TTL_MS - 60_000);
        s.expires_ms = now.saturating_add(1_000);
    }
    store.refresh(&sess.token);
    let refreshed = store.sessions.read().get(&sess.token).cloned().unwrap();
    let cap = refreshed.created_ms.saturating_add(SESSION_ABSOLUTE_TTL_MS);
    assert_eq!(refreshed.expires_ms, cap);
    assert!(
        refreshed.expires_ms <= now.saturating_add(60_000) + 5_000,
        "refresh extended past the 7-day cap: {} vs now {}",
        refreshed.expires_ms,
        now
    );

    // Refreshing a hard-expired session removes it instead of extending.
    {
        let mut sessions = store.sessions.write();
        let s = sessions.get_mut(&sess.token).unwrap();
        s.created_ms = now.saturating_sub(SESSION_ABSOLUTE_TTL_MS + 1);
    }
    store.refresh(&sess.token);
    assert!(!store.sessions.read().contains_key(&sess.token));

    // Refreshing an idle-expired session also removes it.
    let sess2 = store.login("admin", "testpassword123").unwrap();
    {
        let mut sessions = store.sessions.write();
        let s = sessions.get_mut(&sess2.token).unwrap();
        s.expires_ms = now.saturating_sub(1);
    }
    store.refresh(&sess2.token);
    assert!(!store.sessions.read().contains_key(&sess2.token));
}

#[test]
fn session_ttl_secs_respects_absolute_cap() {
    let store = UserStore::empty();
    let sess = login_session(&store);
    let now = now_ms();
    let mut capped = sess.clone();
    capped.created_ms = now.saturating_sub(SESSION_ABSOLUTE_TTL_MS - 10_000);
    capped.expires_ms = now.saturating_add(8 * 3600 * 1000);
    assert!(capped.ttl_secs() <= 10);
}

#[test]
fn session_cookie_max_age_tracks_absolute_lifetime() {
    let store = UserStore::empty();
    let sess = login_session(&store);
    let max_age = sess.cookie_max_age_secs();
    let expected = SESSION_ABSOLUTE_TTL_MS / 1000;
    assert!(
        max_age <= expected && max_age + 5 >= expected,
        "cookie max-age {max_age} should be about {expected}s (7 days)"
    );

    let mut nearly_expired = sess.clone();
    nearly_expired.created_ms = now_ms().saturating_sub(
        SESSION_ABSOLUTE_TTL_MS - 90_000,
    );
    let max_age = nearly_expired.cookie_max_age_secs();
    assert!(max_age > 0 && max_age <= 90, "max_age={max_age}");
    assert!(max_age + 5 >= 90, "max_age={max_age}");
}

#[test]
fn snapshot_and_restore_state_include_sessions() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let existing = store.login("admin", "testpassword123").unwrap();

    let snapshot = store.snapshot_state();
    assert!(snapshot.sessions.contains_key(&existing.token));

    // A session created while a mutation is uncommitted is rolled back.
    let during_window = store.login("admin", "testpassword123").unwrap();
    assert!(store.validate(&during_window.token).is_some());
    store.restore_state(snapshot);

    assert!(store.validate(&existing.token).is_some());
    assert!(
        store.validate(&during_window.token).is_none(),
        "session created during uncommitted mutation survived rollback"
    );
}
