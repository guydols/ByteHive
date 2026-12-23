use super::*;
use serde_json::json;
use std::fs;

fn write(path: &std::path::Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, text).unwrap();
}

fn bus_line(id: u64, ts: &str, source: &str, topic: &str, payload: Value) -> String {
    serde_json::to_string(&json!({
        "timestamp": ts,
        "id": id,
        "source": source,
        "topic": topic,
        "payload": payload,
    }))
    .unwrap()
        + "\n"
}

#[test]
fn parse_utc_ms_roundtrips_logging_format() {
    assert_eq!(parse_utc_ms("1970-01-01T00:00:00.000Z"), Some(0));
    assert_eq!(
        parse_utc_ms("2023-11-14T22:13:20.123Z"),
        Some(1_700_000_000_123)
    );
    assert_eq!(parse_utc_ms("2000-02-29T00:00:00.000Z"), Some(951_782_400_000));
    // Fraction digits pad to milliseconds.
    assert_eq!(parse_utc_ms("1970-01-01T00:00:00.5Z"), Some(500));
    assert_eq!(parse_utc_ms("1970-01-01T00:00:00.05Z"), Some(50));
    // Invalid inputs.
    for bad in [
        "",
        "not-a-time",
        "2023-13-01T00:00:00.000Z",
        "2023-02-29T00:00:00.000Z",
        "2023-01-01T24:00:00.000Z",
        "2023-01-01T00:00:00",
        "2023-01-01T00:00:00.12",
        "2023-01-01T00:00:00.1234567890Z",
    ] {
        assert_eq!(parse_utc_ms(bad), None, "expected invalid: {bad}");
    }
}

#[test]
fn parse_params_decodes_values_and_duplicates_last_wins() {
    let p = parse_params(Some("since=100&q=hello+world%21&q=second&flag"));
    assert_eq!(p.get("q").map(String::as_str), Some("second"));
    assert_eq!(p.get("since").map(String::as_str), Some("100"));
    assert_eq!(p.get("flag").map(String::as_str), Some(""));
    assert!(parse_params(None).is_empty());
}

#[test]
fn events_query_filters_paginates_and_reads_rotated_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        &root.join("bus/bus.jsonl.2"),
        &bus_line(1, "2023-11-14T22:13:18.000Z", "filesync", "filesync.a", json!({"n": 1})),
    );
    write(
        &root.join("bus/bus.jsonl.1"),
        &(bus_line(2, "2023-11-14T22:13:19.000Z", "core", "core.user.created", json!({"username": "Alice"}))
            + "not json\n"
            + &bus_line(3, "2023-11-14T22:13:20.000Z", "core", "core.user.updated", json!({"username": "bob"}))
            + "{\"timestamp\":\"bad\",\"id\":99,\"source\":\"core\",\"topic\":\"x\",\"payload\":{}}\n"),
    );
    write(
        &root.join("bus/bus.jsonl"),
        &(bus_line(4, "2023-11-14T22:13:21.000Z", "core", "share.created", json!({"name": "Docs"}))
            + "{\"timestamp\":\"2023-11-14T22:13:21.000Z\",\"id\":5,\"source\":\"core\"}\n"
            + &bus_line(5, "2023-11-14T22:13:22.000Z", "core", "core.app.started", json!({"app": "notes", "password": "secret"}))
            + &bus_line(6, "2023-11-14T22:13:23.000Z", "core", "security.apikey.created", json!({"name": "ci", "as_user": "ci"}))),
    );

    let q = EventsQuery {
        since: None,
        until: None,
        before_id: None,
        limit: 200,
        topic: None,
        source: None,
        q: None,
    };
    let page = query_events(root, &q);
    let ids: Vec<u64> = page.events.iter().map(|e| e.id).collect();
    assert_eq!(ids, vec![6, 5, 4, 3, 2, 1]);
    assert!(!page.has_more);
    assert_eq!(page.next_before_id, None);
    assert_eq!(page.events[1].ts, 1_700_000_002_000);
    assert_eq!(page.events[1].payload["password"], "secret");

    // Pagination by id excluding before_id.
    let mut page_q = q.clone();
    page_q.limit = 2;
    let page = query_events(root, &page_q);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![6, 5]);
    assert!(page.has_more);
    assert_eq!(page.next_before_id, Some(5));

    let mut next_q = q.clone();
    next_q.limit = 2;
    next_q.before_id = Some(5);
    let page = query_events(root, &next_q);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![4, 3]);
    assert!(page.has_more);
    assert_eq!(page.next_before_id, Some(3));

    let mut last_q = q.clone();
    last_q.before_id = Some(3);
    let page = query_events(root, &last_q);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![2, 1]);
    assert!(!page.has_more);
    assert_eq!(page.next_before_id, None);

    // Topic substring.
    let mut f = q.clone();
    f.topic = Some("user.".into());
    let page = query_events(root, &f);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 2]);

    // Source exact.
    let mut f = q.clone();
    f.source = Some("filesync".into());
    let page = query_events(root, &f);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1]);

    // Case-insensitive q across topic/source/payload JSON.
    let mut f = q.clone();
    f.q = Some("ALICE".into());
    let page = query_events(root, &f);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![2]);

    let mut f = q.clone();
    f.q = Some("FILESYNC".into());
    let page = query_events(root, &f);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1]);

    // Time window (inclusive).
    let mut f = q.clone();
    f.since = Some(1_700_000_000_000);
    f.until = Some(1_700_000_002_000);
    let page = query_events(root, &f);
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![5, 4, 3]);

    // Missing directory is not an error.
    let empty_root = tmp.path().join("missing");
    let page = query_events(&empty_root, &q);
    assert!(page.events.is_empty());
    assert!(!page.has_more);
    assert_eq!(page.next_before_id, None);
}

#[test]
fn events_query_params_validate() {
    let params = parse_params(Some("since=abc"));
    assert!(EventsQuery::from_params(&params).is_err());
    let params = parse_params(Some("until=-1"));
    assert!(EventsQuery::from_params(&params).is_err());
    let params = parse_params(Some("before_id=x"));
    assert!(EventsQuery::from_params(&params).is_err());
    let params = parse_params(Some("limit=x"));
    assert!(EventsQuery::from_params(&params).is_err());
    // Limit is clamped to [1, 1000].
    let q = EventsQuery::from_params(&parse_params(Some("limit=0"))).unwrap();
    assert_eq!(q.limit, 1);
    let q = EventsQuery::from_params(&parse_params(Some("limit=5000"))).unwrap();
    assert_eq!(q.limit, 1000);
    let q = EventsQuery::from_params(&parse_params(None)).unwrap();
    assert_eq!(q.limit, 200);
}

fn server_line(ts: &str, level: &str, target: &str, message: &str) -> String {
    format!("{ts} {:<5} [{}] {}\n", level, target, message)
}

#[test]
fn server_query_parses_filters_paginates_and_skips_malformed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let s2 = vec![
        server_line("1970-01-01T00:00:01.000Z", "INFO", "audit", "first line"),
        server_line("1970-01-01T00:00:02.000Z", "WARN", "audit", "second line"),
    ]
    .concat();
    let s1 = vec![
        "garbage line\n".to_string(),
        server_line("1970-01-01T00:00:03.000Z", "INFO", "audit", "third line"),
        "1970-01-01T00:00:04.000Z BOGUS [x] fourth\n".to_string(),
        server_line("1970-01-01T00:00:05.000Z", "ERROR", "core::http", "fifth line"),
    ]
    .concat();
    let s0 = vec![
        server_line("1970-01-01T00:00:06.000Z", "INFO", "audit", "sixth line"),
        server_line("1970-01-01T00:00:07.000Z", "WARN", "audit", "seventh line about socket"),
    ]
    .concat();
    write(&root.join("server/server.log.2"), &s2);
    write(&root.join("server/server.log.1"), &s1);
    write(&root.join("server/server.log"), &s0);

    let q = |params: Option<&str>| ServerQuery::from_params(&parse_params(params)).unwrap();
    let page = query_server(root, &q(None)).unwrap();
    let msgs: Vec<&str> = page.lines.iter().map(|l| l.message.as_str()).collect();
    assert_eq!(
        msgs,
        vec![
            "seventh line about socket",
            "sixth line",
            "fifth line",
            "third line",
            "second line",
            "first line",
        ]
    );
    assert!(!page.has_more);
    assert_eq!(page.next_cursor, None);
    assert_eq!(page.lines[0].level, "WARN");
    assert_eq!(page.lines[0].target, "audit");
    assert_eq!(page.lines[0].ts, 7000);
    assert!(page.lines[0].raw.starts_with("1970-01-01T00:00:07.000Z WARN"));

    // Level filter is case-insensitive.
    let page = query_server(root, &q(Some("level=warn"))).unwrap();
    assert_eq!(
        page.lines.iter().map(|l| l.message.as_str()).collect::<Vec<_>>(),
        vec!["seventh line about socket", "second line"]
    );

    // q matches message or target case-insensitively.
    let page = query_server(root, &q(Some("q=CORE::HTTP"))).unwrap();
    assert_eq!(page.lines.len(), 1);
    assert_eq!(page.lines[0].message, "fifth line");
    let page = query_server(root, &q(Some("q=SOCKET"))).unwrap();
    assert_eq!(page.lines.len(), 1);
    assert_eq!(page.lines[0].message, "seventh line about socket");

    // Time window inclusive.
    let page = query_server(root, &q(Some("since=2000&until=6000"))).unwrap();
    assert_eq!(
        page.lines.iter().map(|l| l.message.as_str()).collect::<Vec<_>>(),
        vec!["sixth line", "fifth line", "third line", "second line"]
    );

    // Cursor paging across rotated files without duplicates/gaps.
    let mut collected: Vec<String> = Vec::new();
    let mut before: Option<String> = None;
    loop {
        let params = match &before {
            Some(c) => format!("limit=2&before={}", c.replace(':', "%3A")),
            None => "limit=2".to_string(),
        };
        let page = query_server(root, &q(Some(&params))).unwrap();
        assert!(page.lines.len() <= 2);
        collected.extend(page.lines.iter().map(|l| l.message.clone()));
        if page.has_more {
            let next = page.next_cursor.expect("next_cursor when has_more");
            assert!(page.lines.last().is_some());
            before = Some(next);
        } else {
            assert_eq!(page.next_cursor, None);
            break;
        }
    }
    assert_eq!(
        collected,
        vec![
            "seventh line about socket",
            "sixth line",
            "fifth line",
            "third line",
            "second line",
            "first line",
        ]
    );

    // Missing logs directory is empty, not an error.
    let page = query_server(&tmp.path().join("nope"), &q(None)).unwrap();
    assert!(page.lines.is_empty());
    assert!(!page.has_more);
    assert_eq!(page.next_cursor, None);

    // Invalid cursors are rejected (syntax at param parse, position at query).
    for bad in ["bogus", "v1:9:0", "v1:0:9999", "v1:0", "v2:0:0", "v1:x:0"] {
        let parsed = ServerQuery::from_params(&parse_params(Some(&format!("before={bad}"))));
        let rejected = match parsed {
            Err(_) => true,
            Ok(query) => query_server(root, &query).is_err(),
        };
        assert!(rejected, "cursor should be rejected: {bad}");
    }
    // Cursor parse itself.
    assert!(Cursor::parse("v1:2:10").is_ok());
    assert_eq!(Cursor::parse("v1:2:10").unwrap().encode(), "v1:2:10");
    assert!(ServerQuery::from_params(&parse_params(Some("since=zzz"))).is_err());
    assert!(ServerQuery::from_params(&parse_params(Some("before="))).is_err());
}
