use super::*;
use tempfile::TempDir;

#[test]
fn parse_cookie_values_extracts_named_cookie_from_headers() {
    let headers = vec![
        "other=1; Path=/".to_string(),
        "cc_session=abc123; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600".to_string(),
    ];
    assert_eq!(
        parse_cookie_values(headers.iter().map(String::as_str), "cc_session"),
        Some("abc123".to_string())
    );
    assert_eq!(
        parse_cookie_values(["a=1; cc_session=token=="], "cc_session"),
        Some("token==".to_string())
    );
    assert_eq!(parse_cookie_values(["cc_session=; Path=/"], "cc_session"), None);
    assert_eq!(parse_cookie_values(["CC_SESSION=tok"], "cc_session"), None);
    assert_eq!(parse_cookie_values(Vec::<&str>::new(), "cc_session"), None);
}

#[test]
fn parse_login_response_handles_success_with_cookie_and_user() {
    let cookies = vec!["cc_session=sess-token; Path=/; HttpOnly".to_string()];
    let body = r#"{"ok":true,"user":{"username":"alice","display_name":"Alice","groups":[]}}"#;
    let parsed = parse_login_response(200, &cookies, body).unwrap();
    assert_eq!(parsed.username.as_deref(), Some("alice"));
    assert_eq!(parsed.display_name.as_deref(), Some("Alice"));
    assert_eq!(parsed.token, "sess-token");
}

#[test]
fn parse_login_response_tolerates_missing_user_info() {
    let cookies = vec!["cc_session=tok".to_string()];
    let parsed = parse_login_response(200, &cookies, "{}").unwrap();
    assert_eq!(parsed.username, None);
    assert_eq!(parsed.display_name, None);
    assert_eq!(parsed.token, "tok");

    let parsed = parse_login_response(200, &cookies, "").unwrap();
    assert_eq!(parsed.token, "tok");
}

#[test]
fn parse_login_response_maps_status_and_errors() {
    let cookies = vec!["cc_session=tok".to_string()];
    assert_eq!(
        parse_login_response(401, &cookies, r#"{"ok":false,"error":"invalid username or password"}"#)
            .unwrap_err(),
        "Invalid username or password."
    );
    let setup = parse_login_response(503, &cookies, "").unwrap_err();
    assert!(setup.contains("/setup"), "{setup}");

    let forbidden = parse_login_response(
        500,
        &cookies,
        r#"{"ok":false,"error":"boom"}"#,
    )
    .unwrap_err();
    assert!(forbidden.contains("HTTP 500"), "{forbidden}");
    assert!(forbidden.contains("boom"), "{forbidden}");

    let no_cookie = parse_login_response(200, &[], r#"{"ok":true}"#).unwrap_err();
    assert!(no_cookie.contains("cookie"), "{no_cookie}");

    let bad_json = parse_login_response(200, &cookies, "not json").unwrap_err();
    assert!(bad_json.contains("Unexpected login response"), "{bad_json}");

    let ok_false = parse_login_response(
        200,
        &cookies,
        r#"{"ok":false,"error":"account disabled"}"#,
    )
    .unwrap_err();
    assert_eq!(ok_false, "account disabled");
}

#[test]
fn debug_for_login_session_redacts_token() {
    let session = LoginSession {
        username: "alice".into(),
        display_name: Some("Alice".into()),
        token: "super-secret".into(),
    };
    let debug = format!("{session:?}");
    assert!(debug.contains("alice"));
    assert!(!debug.contains("super-secret"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");
}

#[test]
fn parse_shares_response_reads_spaces_defs_shape() {
    let body = r#"{"shares":[
        {"id":"s1","share_id":"s1","name":"Docs","path":"/data/docs","owner":"alice","role":"editor","regions":[{"prefix":"","role":"editor"}]},
        {"id":"s2","share_id":"s2","name":"Media","path":"/data/media","owner":"bob","role":"viewer","regions":[]}
    ]}"#;
    let shares = parse_shares_response(200, body).unwrap();
    assert_eq!(shares.len(), 2);
    assert_eq!(shares[0].id, "s1");
    assert_eq!(shares[0].share_id, "s1");
    assert_eq!(shares[0].name, "Docs");
    assert_eq!(shares[0].path, "/data/docs");
    assert_eq!(shares[0].owner, "alice");
    assert_eq!(shares[0].role, "editor");
    assert_eq!(shares[0].regions.len(), 1);
    assert_eq!(shares[0].regions[0].role, "editor");
    assert_eq!(shares[1].name, "Media");
}

#[test]
fn parse_shares_response_handles_empty_and_errors() {
    assert_eq!(parse_shares_response(200, r#"{"shares":[]}"#).unwrap(), vec![]);
    assert!(parse_shares_response(200, r#"{}"#).unwrap_err().contains("Unexpected shares response"));
    assert!(parse_shares_response(401, "").unwrap_err().contains("session has expired"));
    assert!(parse_shares_response(404, "").unwrap_err().contains("HTTP 404"));
    assert!(parse_shares_response(500, r#"{"error":"db down"}"#)
        .unwrap_err()
        .contains("db down"));
}

#[test]
fn parse_client_request_response_handles_statuses() {
    let pending = parse_client_request_response(
        200,
        r#"{"ok":true,"status":"pending","requested_user":"alice","bound_user":null}"#,
    )
    .unwrap();
    assert_eq!(pending.status, ApprovalStatus::Pending);
    assert_eq!(pending.requested_user.as_deref(), Some("alice"));
    assert_eq!(pending.bound_user, None);
    assert!(pending.ok);

    let allowed = parse_client_request_response(
        200,
        r#"{"ok":true,"status":"allowed","requested_user":"alice","bound_user":"alice"}"#,
    )
    .unwrap();
    assert_eq!(allowed.status, ApprovalStatus::Allowed);
    assert_eq!(allowed.bound_user.as_deref(), Some("alice"));

    let rejected = parse_client_request_response(
        200,
        r#"{"ok":true,"status":"rejected","requested_user":"alice","bound_user":"alice"}"#,
    )
    .unwrap();
    assert_eq!(rejected.status, ApprovalStatus::Rejected);

    let unknown = parse_client_request_response(200, r#"{"ok":true,"status":"maybe"}"#).unwrap_err();
    assert!(unknown.contains("Unknown approval status"), "{unknown}");

    let ok_false = parse_client_request_response(
        200,
        r#"{"ok":false,"error":"client is blocked"}"#,
    )
    .unwrap_err();
    assert!(ok_false.contains("client is blocked"), "{ok_false}");
}

#[test]
fn parse_client_request_response_reports_http_errors_as_warnings() {
    for status in [400u16, 401, 404] {
        let err = parse_client_request_response(status, r#"{"error":"nope"}"#).unwrap_err();
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
        assert!(err.contains("nope"), "{err}");
    }
    let bad_json = parse_client_request_response(200, "not json").unwrap_err();
    assert!(bad_json.contains("Unexpected approval response"), "{bad_json}");
}

#[test]
fn client_fingerprint_creates_identity_and_matches_cert_file() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let first = super::client_fingerprint(root).unwrap();
    let der = std::fs::read(root.join("filesync/client.der")).unwrap();
    assert_eq!(first, crate::cert_fingerprint(&der));
    assert!(!first.is_empty());
    assert!(root.join("filesync/client.key.der").exists());

    // Subsequent calls load the existing identity and keep the fingerprint.
    let second = super::client_fingerprint(root).unwrap();
    assert_eq!(first, second);
}
