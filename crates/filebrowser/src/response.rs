use bytehive_core::http::{content_disposition, DispositionKind};
use bytehive_core::safefs::{RelPath, SafeRoot};
use bytehive_core::HttpResponse;
use std::collections::HashMap;
use std::io::{Seek, SeekFrom};

/// Result of parsing a single HTTP `Range` header against a known total size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeResult {
    /// No usable single byte range; serve the complete representation (200).
    Full,
    /// A satisfiable single byte range: `start` offset and `length` bytes.
    Partial { start: u64, length: u64 },
    /// Syntactically valid range that cannot be satisfied (416).
    Unsatisfiable,
}

/// Parse a single `bytes=start-end`, `bytes=start-` or `bytes=-suffix` range.
///
/// Malformed values and multi-range requests are ignored (`Full`, serve 200).
/// Ranges that start beyond the file, zero-length suffixes and any range on an
/// empty file are `Unsatisfiable` (416).
pub fn parse_range_header(value: &str, total: u64) -> RangeResult {
    let value = value.trim();
    let Some(spec) = value.strip_prefix("bytes=") else {
        return RangeResult::Full;
    };
    if spec.contains(',') {
        return RangeResult::Full;
    }
    let spec = spec.trim();
    if spec.is_empty() {
        return RangeResult::Full;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return RangeResult::Full;
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        let Ok(suffix) = end_str.parse::<u64>() else {
            return RangeResult::Full;
        };
        if suffix == 0 || total == 0 {
            return RangeResult::Unsatisfiable;
        }
        let length = suffix.min(total);
        let start = total - length;
        return RangeResult::Partial { start, length };
    }

    let Ok(start) = start_str.parse::<u64>() else {
        return RangeResult::Full;
    };
    if end_str.is_empty() {
        if start >= total {
            return RangeResult::Unsatisfiable;
        }
        return RangeResult::Partial {
            start,
            length: total - start,
        };
    }
    let Ok(end) = end_str.parse::<u64>() else {
        return RangeResult::Full;
    };
    if start > end {
        return RangeResult::Full;
    }
    if start >= total {
        return RangeResult::Unsatisfiable;
    }
    let end = end.min(total - 1);
    RangeResult::Partial {
        start,
        length: end - start + 1,
    }
}

/// Security headers attached to every user-supplied content response.
pub fn user_content_headers() -> HashMap<String, String> {
    let mut headers = HashMap::with_capacity(2);
    headers.insert(
        "x-content-type-options".into(),
        "nosniff".into(),
    );
    headers.insert("content-security-policy".into(), "sandbox".into());
    headers
}

/// True for MIME types that browsers may execute/script in an inline context.
/// These must be served as attachments instead of inline previews.
pub fn mime_is_active(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "application/xml"
            | "text/xml"
    )
}

/// Build a streaming file response backed by [`SafeRoot::open_read`], with
/// single-range support and the user-content security headers.
pub fn file_response(
    safe: &SafeRoot,
    rp: &RelPath,
    mime: &str,
    disposition: DispositionKind,
    filename: &str,
    range_header: Option<&str>,
    extra_headers: &HashMap<String, String>,
) -> HttpResponse {
    let mut file = match safe.open_read(rp) {
        Ok(file) => file,
        Err(e) => return HttpResponse::internal_error(e.to_string()),
    };
    let total = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(e) => return HttpResponse::internal_error(e.to_string()),
    };

    let mut headers = user_content_headers();
    for (k, v) in extra_headers {
        headers.insert(k.clone(), v.clone());
    }
    headers.insert(
        "content-disposition".into(),
        content_disposition(disposition, filename),
    );
    headers.insert("accept-ranges".into(), "bytes".into());

    match range_header.map(|value| parse_range_header(value, total)) {
        Some(RangeResult::Partial { start, length }) => {
            if let Err(e) = file.seek(SeekFrom::Start(start)) {
                return HttpResponse::internal_error(e.to_string());
            }
            let end = start.saturating_add(length).saturating_sub(1);
            headers.insert(
                "content-range".into(),
                format!("bytes {start}-{end}/{total}"),
            );
            HttpResponse::streaming_file(206, mime, headers, file, Some(length))
        }
        Some(RangeResult::Unsatisfiable) => {
            headers.insert("content-range".into(), format!("bytes */{total}"));
            headers.insert("content-length".into(), "0".into());
            HttpResponse::raw(416, mime, headers, Vec::new())
        }
        _ => HttpResponse::streaming_file(200, mime, headers, file, Some(total)),
    }
}

/// Best-effort content length for log lines, covering buffered and streamed
/// responses without reading the body.
pub fn response_content_length(resp: &HttpResponse) -> Option<u64> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<u64>().ok())
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_response.rs"]
mod unit_response_tests;
