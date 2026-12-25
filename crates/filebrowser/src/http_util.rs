use bytehive_core::{
    html::{PASSWORD_SHARE, PASSWORD_SHARE_ERROR, SHARE_ERROR},
    HttpResponse,
};

pub use bytehive_core::http::percent_decode;

/// Decode a query-string component with form-style `+` -> space semantics
/// while percent-decoding UTF-8 bytes through the shared core helper.
fn decode_query_component(raw: &str) -> String {
    raw.split('+')
        .map(percent_decode)
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|p| {
        let mut parts = p.splitn(2, '=');
        let k = parts.next()?;
        if k == key {
            Some(decode_query_component(parts.next().unwrap_or("")))
        } else {
            None
        }
    })
}

/// Extract a field from an `application/x-www-form-urlencoded` body using
/// form-style `+` -> space and percent decoding.
pub fn form_param(body: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    query_param(text, key)
}

/// Case-insensitive header lookup over the framework's header map.
pub fn header_value<'a>(
    headers: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    if let Some(v) = headers.get(name) {
        return Some(v.as_str());
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn share_error_page(msg: &str) -> HttpResponse {
    share_error_page_status(200, msg)
}

pub fn share_error_page_status(status: u16, msg: &str) -> HttpResponse {
    let html = SHARE_ERROR.replace("{msg}", msg);
    HttpResponse {
        status,
        content_type: "text/html; charset=utf-8".into(),
        headers: std::collections::HashMap::new(),
        body: html.into_bytes(),
        stream: None,
    }
}

pub fn share_password_page(token: &str, wrong: bool) -> HttpResponse {
    let err = if wrong { PASSWORD_SHARE_ERROR } else { "" };
    let html = PASSWORD_SHARE
        .replace("{token}", token)
        .replace("{err}", err);
    HttpResponse::ok_html(html)
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_http_util.rs"]
mod unit_http_util_tests;
