use bytehive_core::http::{
    content_disposition, parse_cookie, percent_decode, urlencoded, DispositionKind, HttpRequest,
    HttpResponse, UpdateUserBody,
};
use serde_json::json;
use std::collections::HashMap;

#[test]
fn ok_json_status_and_content_type() {
    let r = HttpResponse::ok_json(json!({"k": "v"}));
    assert_eq!(r.status, 200);
    assert!(r.content_type.contains("application/json"));
    assert!(!r.body.is_empty());
}

#[test]
fn ok_html_status_and_content_type() {
    let r = HttpResponse::ok_html("<html/>");
    assert_eq!(r.status, 200);
    assert!(r.content_type.contains("text/html"));
    assert_eq!(r.body, b"<html/>");
}

#[test]
fn ok_text_status_and_content_type() {
    let r = HttpResponse::ok_text("hello");
    assert_eq!(r.status, 200);
    assert!(r.content_type.contains("text/plain"));
    assert_eq!(r.body, b"hello");
}

#[test]
fn not_found_status() {
    let r = HttpResponse::not_found("gone");
    assert_eq!(r.status, 404);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["error"], "gone");
}

#[test]
fn unauthorized_status() {
    let r = HttpResponse::unauthorized();
    assert_eq!(r.status, 401);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(body["error"].as_str().unwrap().contains("unauthorized"));
}

#[test]
fn forbidden_status() {
    let r = HttpResponse::forbidden();
    assert_eq!(r.status, 403);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(
        body["error"].as_str().unwrap().contains("forbidden")
            || body["error"].as_str().unwrap().contains("admin")
    );
}

#[test]
fn bad_request_status() {
    let r = HttpResponse::bad_request("missing field");
    assert_eq!(r.status, 400);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["error"], "missing field");
}

#[test]
fn internal_error_status() {
    let r = HttpResponse::internal_error("oops");
    assert_eq!(r.status, 500);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["error"], "oops");
}

#[test]
fn with_header_adds_header() {
    let r = HttpResponse::ok_text("x").with_header("x-custom", "value");
    assert_eq!(r.headers.get("x-custom").unwrap(), "value");
}

#[test]
fn with_header_chaining_multiple() {
    let r = HttpResponse::ok_text("x")
        .with_header("x-custom", "value1")
        .with_header("x-other", "value2");
    assert_eq!(r.headers.get("x-custom").unwrap(), "value1");
    assert_eq!(r.headers.get("x-other").unwrap(), "value2");
}

#[test]
fn ok_json_serializes_complex_objects() {
    let obj = json!({
        "name": "test",
        "nested": {
            "value": 42
        },
        "array": [1, 2, 3]
    });
    let r = HttpResponse::ok_json(&obj);
    assert_eq!(r.status, 200);
    let parsed: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(parsed["name"], "test");
    assert_eq!(parsed["nested"]["value"], 42);
}

#[test]
fn http_request_json_parses_valid_body() {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/test".into(),
        query: "".into(),
        headers: HashMap::new(),
        body: b"{\"key\":\"val\"}".to_vec(),
        auth: None,
    };
    let v = req.json().unwrap();
    assert_eq!(v["key"], "val");
}

#[test]
fn http_request_json_fails_on_invalid_body() {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/".into(),
        query: "".into(),
        headers: HashMap::new(),
        body: b"not json".to_vec(),
        auth: None,
    };
    assert!(req.json().is_err());
}

#[test]
fn http_request_can_have_auth_context() {
    let mut headers = HashMap::new();
    headers.insert("x-token".to_string(), "abc123".to_string());

    let req = HttpRequest {
        method: "GET".into(),
        path: "/api/status".into(),
        query: "".into(),
        headers,
        body: vec![],
        auth: None,
    };

    assert_eq!(req.path, "/api/status");
    assert!(req.headers.contains_key("x-token"));
}

#[test]
fn http_request_empty_body_parses_empty_json_array() {
    let req = HttpRequest {
        method: "GET".into(),
        path: "/".into(),
        query: "".into(),
        headers: HashMap::new(),
        body: b"[]".to_vec(),
        auth: None,
    };
    let v = req.json().unwrap();
    assert!(v.is_array());
}

#[test]
fn parse_cookie_finds_value() {
    assert_eq!(
        parse_cookie("cc_session=abc123; Path=/", "cc_session"),
        Some("abc123")
    );
    assert_eq!(
        parse_cookie("other=x; cc_session=tok", "cc_session"),
        Some("tok")
    );
    assert_eq!(parse_cookie("a=1; b=2", "missing"), None);
}

#[test]
fn parse_cookie_empty_value_returns_none() {
    assert_eq!(parse_cookie("cc_session=; Path=/", "cc_session"), None);
}

#[test]
fn parse_cookie_with_multiple_semicolons() {
    let cookie_str = "a=1; b=2; c=3; cc_session=mytoken";
    assert_eq!(parse_cookie(cookie_str, "cc_session"), Some("mytoken"));
}

#[test]
fn parse_cookie_with_spaces_around_value() {
    assert_eq!(
        parse_cookie("cc_session=token123; HttpOnly; Secure", "cc_session"),
        Some("token123")
    );
}

#[test]
fn parse_cookie_case_sensitive() {
    assert_eq!(parse_cookie("CC_SESSION=token", "cc_session"), None);
    assert_eq!(parse_cookie("cc_session=token", "CC_SESSION"), None);
}

#[test]
fn parse_cookie_first_in_list() {
    assert_eq!(
        parse_cookie("cc_session=first; other=second", "cc_session"),
        Some("first")
    );
}

#[test]
fn urlencoded_preserves_safe_chars() {
    assert_eq!(urlencoded("/apps/test"), "/apps/test");
    assert_eq!(urlencoded("abc-123_"), "abc-123_");
}

#[test]
fn urlencoded_encodes_space_and_special() {
    let enc = urlencoded("/path with spaces");
    assert!(enc.contains("%20"));
    assert!(!enc.contains(' '));
}

#[test]
fn urlencoded_encodes_special_characters() {
    let enc = urlencoded("name=value&other=test");
    assert!(enc.contains("%3D") || enc.contains("="));
    assert!(enc.contains("%26"));
}

#[test]
fn urlencoded_handles_empty_string() {
    assert_eq!(urlencoded(""), "");
}

#[test]
fn urlencoded_preserves_slashes() {
    let enc = urlencoded("/path/to/resource");
    assert!(enc.contains('/'));
}

#[test]
fn not_found_creates_valid_json() {
    let r = HttpResponse::not_found("Resource not found");
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(body.is_object());
    assert!(body.get("error").is_some());
}

#[test]
fn forbidden_contains_admin_reference() {
    let r = HttpResponse::forbidden();
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let error_msg = body["error"].as_str().unwrap();
    assert!(
        error_msg.to_lowercase().contains("admin")
            || error_msg.to_lowercase().contains("forbidden")
    );
}

#[test]
fn bad_request_preserves_message() {
    let msg = "Username already exists";
    let r = HttpResponse::bad_request(msg);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["error"], msg);
}

#[test]
fn internal_error_preserves_message() {
    let msg = "Database connection failed";
    let r = HttpResponse::internal_error(msg);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["error"], msg);
}

#[test]
fn parse_cookie_with_domain_and_path_attributes() {
    let cookie_header = "id=a3fWa; Domain=example.com; Path=/";
    assert_eq!(parse_cookie(cookie_header, "id"), Some("a3fWa"));
}

#[test]
fn urlencoded_preserves_hyphen_and_underscore() {
    let encoded = urlencoded("file-name_v2");
    assert!(encoded.contains("file") && encoded.contains("name"));
}

#[test]
fn http_response_unauthorized_consistent() {
    let r1 = HttpResponse::unauthorized();
    let r2 = HttpResponse::unauthorized();
    assert_eq!(r1.status, r2.status);
    assert_eq!(r1.body, r2.body);
}

#[test]
fn http_response_forbidden_consistent() {
    let r1 = HttpResponse::forbidden();
    let r2 = HttpResponse::forbidden();
    assert_eq!(r1.status, r2.status);
    assert_eq!(r1.body, r2.body);
}

#[test]
fn http_request_with_binary_data() {
    let mut body = vec![0u8; 100];
    body[0] = 255;
    body[99] = 128;

    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/binary".into(),
        query: "".into(),
        headers: HashMap::new(),
        body,
        auth: None,
    };

    assert_eq!(req.body[0], 255);
    assert_eq!(req.body[99], 128);
}

#[test]
fn update_user_body_with_only_display_name() {
    let json_str = r#"{"display_name":"New Name"}"#;
    let update: UpdateUserBody = serde_json::from_str(json_str).unwrap();
    assert_eq!(update.display_name, Some("New Name".to_string()));
    assert_eq!(update.password, None);
}

#[test]
fn update_user_body_with_only_password() {
    let json_str = r#"{"password":"newpass123"}"#;
    let update: UpdateUserBody = serde_json::from_str(json_str).unwrap();
    assert_eq!(update.display_name, None);
    assert_eq!(update.password, Some("newpass123".to_string()));
}

#[test]
fn http_response_chain_multiple_headers_and_verify() {
    let r = HttpResponse::ok_json(json!({"test": "data"}))
        .with_header("cache-control", "no-cache")
        .with_header("x-request-id", "12345")
        .with_header("vary", "Accept-Encoding");

    assert_eq!(r.headers.len(), 3);
    assert_eq!(r.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["test"], "data");
}


#[test]
fn parse_cookie_requires_exact_name_followed_by_equals() {
    // Prefix collision must not match the shorter cookie name.
    assert_eq!(
        parse_cookie("cc_sessionX=attacker; cc_session=real", "cc_session"),
        Some("real")
    );
    assert_eq!(parse_cookie("cc_sessionX=attacker", "cc_session"), None);
    assert_eq!(parse_cookie("cc_session_extra=attacker", "cc_session"), None);
    // A missing '=' after the exact name is not a cookie match.
    assert_eq!(parse_cookie("cc_session; other=1", "cc_session"), None);
    // Values containing '=' are preserved verbatim.
    assert_eq!(
        parse_cookie("cc_session=abc==; Path=/", "cc_session"),
        Some("abc==")
    );
    // Leading/trailing whitespace around each pair is ignored.
    assert_eq!(
        parse_cookie(" other=1 ;  cc_session=token  ", "cc_session"),
        Some("token")
    );
    // Empty cookie name never matches.
    assert_eq!(parse_cookie("=value", ""), None);
}

#[test]
fn urlencoded_encodes_utf8_bytes() {
    assert_eq!(urlencoded("é"), "%C3%A9");
    assert_eq!(urlencoded("café.txt"), "caf%C3%A9.txt");
    assert_eq!(urlencoded("日本"), "%E6%97%A5%E6%9C%AC");
    assert_eq!(urlencoded("😀"), "%F0%9F%98%80");
    // Safe ASCII set is still preserved.
    assert_eq!(urlencoded("AZaz09-_.~/"), "AZaz09-_.~/");
    assert_eq!(urlencoded("a b"), "a%20b");
}

#[test]
fn percent_decode_decodes_utf8_bytes_and_preserves_malformed() {
    assert_eq!(percent_decode("%C3%A9"), "é");
    assert_eq!(percent_decode("caf%C3%A9.txt"), "café.txt");
    assert_eq!(percent_decode("a%20b"), "a b");
    assert_eq!(percent_decode("a+b"), "a+b");
    assert_eq!(percent_decode("100%"), "100%");
    assert_eq!(percent_decode("%ZZ"), "%ZZ");
    assert_eq!(percent_decode("%2"), "%2");
    assert_eq!(percent_decode("%25"), "%");
    assert_eq!(percent_decode("%252F"), "%2F");
    assert_eq!(percent_decode("%FF"), "\u{FFFD}");
    assert_eq!(percent_decode("%C3"), "\u{FFFD}");
    assert_eq!(percent_decode("plain"), "plain");
}

#[test]
fn raw_response_constructor_preserves_parts_and_debug() {
    let headers = HashMap::from([("x-test".to_string(), "ok".to_string())]);
    let resp = HttpResponse::raw(201, "text/plain", headers.clone(), b"hello".to_vec());
    assert_eq!(resp.status, 201);
    assert_eq!(resp.content_type, "text/plain");
    assert_eq!(resp.headers, headers);
    assert_eq!(resp.body, b"hello");
    assert!(resp.stream.is_none());
    let debug = format!("{resp:?}");
    assert!(debug.contains("HttpResponse"), "{debug}");
    assert!(debug.contains("body"), "{debug}");
}

#[tokio::test]
async fn streaming_file_honors_length_cap_and_collect_limit() {
    use std::io::{Seek, SeekFrom};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stream.bin");
    let content: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &content).unwrap();

    // Positioned file with exact remaining length; auto content-length and
    // replacement of a stale caller-provided content-length.
    let mut file = std::fs::File::open(&path).unwrap();
    file.seek(SeekFrom::Start(10)).unwrap();
    let headers = HashMap::from([
        ("content-length".to_string(), "999999".to_string()),
        ("x-stream".to_string(), "1".to_string()),
    ]);
    let resp = HttpResponse::streaming_file(
        206,
        "application/octet-stream",
        headers,
        file,
        Some((content.len() - 10) as u64),
    );
    assert!(resp.stream.is_some());
    let expected_length = (content.len() - 10).to_string();
    assert_eq!(
        resp.headers.get("content-length").map(String::as_str),
        Some(expected_length.as_str())
    );
    let debug = format!("{resp:?}");
    assert!(debug.contains("<stream>"), "{debug}");
    let body = resp.collect_body(1_000_000).await.unwrap();
    assert_eq!(body, content[10..]);

    // Cap shorter than the file streams only the requested prefix.
    let file = std::fs::File::open(&path).unwrap();
    let resp = HttpResponse::streaming_file(
        200,
        "application/octet-stream",
        HashMap::new(),
        file,
        Some(5),
    );
    assert_eq!(resp.collect_body(64).await.unwrap(), &content[..5]);

    // collect_body cap returns an error without buffering the whole stream.
    let file = std::fs::File::open(&path).unwrap();
    let resp = HttpResponse::streaming_file(
        200,
        "application/octet-stream",
        HashMap::new(),
        file,
        Some(content.len() as u64),
    );
    let err = resp
        .collect_body((content.len() - 1) as u64)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // Buffered raw body also respects the cap.
    let resp = HttpResponse::raw(
        200,
        "text/plain",
        HashMap::new(),
        b"abcdef".to_vec(),
    );
    assert!(resp.collect_body(3).await.is_err());

    // Declared length longer than the actual file errors at EOF.
    let file = std::fs::File::open(&path).unwrap();
    let resp = HttpResponse::streaming_file(
        200,
        "application/octet-stream",
        HashMap::new(),
        file,
        Some((content.len() + 1) as u64),
    );
    let err = resp.collect_body(1_000_000).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn content_disposition_sanitizes_and_encodes() {
    assert_eq!(
        content_disposition(DispositionKind::Attachment, "report.pdf"),
        "attachment; filename=\"report.pdf\"; filename*=UTF-8''report.pdf"
    );
    assert_eq!(
        content_disposition(DispositionKind::Inline, "café.txt"),
        "inline; filename=\"caf_.txt\"; filename*=UTF-8''caf%C3%A9.txt"
    );
    assert_eq!(
        content_disposition(DispositionKind::Attachment, ""),
        "attachment; filename=\"download\"; filename*=UTF-8''download"
    );

    // Quotes, backslashes, slashes, controls and non-ASCII are sanitized in
    // the fallback; filename* percent-encodes UTF-8 bytes.
    let tricky = "a\"b\\c/d\r\n\t\x7f\u{00e9}";
    let value = content_disposition(DispositionKind::Attachment, tricky);
    assert!(!value.contains('\r'));
    assert!(!value.contains('\n'));
    assert!(value.is_ascii(), "{value}");
    assert!(value.contains("filename=\"a_b_c_d_____\";"), "{value}");
    assert!(value.contains("filename*=UTF-8''a%22b%5Cc%2Fd%0D%0A%09%7F%C3%A9"), "{value}");
    // Valid HeaderValue (no injection).
    let _: axum::http::HeaderValue = value.parse().unwrap();

    // Attr-char set is preserved; other bytes are uppercase %XX.
    let attr = "a!b#c$d&e+f-g.h^i_j`k|l~m n*o%p'q";
    let value = content_disposition(DispositionKind::Attachment, attr);
    assert!(
        value.contains("filename*=UTF-8''a!b#c$d&e+f-g.h^i_j`k|l~m%20n%2Ao%25p%27q"),
        "{value}"
    );

    // Long fallback filename is capped around 200 bytes and remains ASCII.
    let long = "x".repeat(500);
    let value = content_disposition(DispositionKind::Inline, &long);
    let fallback_start = value.find("filename=\"").unwrap() + "filename=\"".len();
    let fallback_end = value[fallback_start..].find('"').unwrap() + fallback_start;
    assert_eq!(fallback_end - fallback_start, 200);
    assert!(value.is_ascii());
}
