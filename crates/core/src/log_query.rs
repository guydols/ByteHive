//! Read-only queries over persisted bus / server log files.
//!
//! Logs live under the configured logs root (see
//! [`crate::logging::resolve_log_dir`]):
//!
//! ```text
//! logs/server/server.log        active server log
//! logs/server/server.log.1..N   rotated copies (newest = .1)
//! logs/bus/bus.jsonl            active bus JSONL record
//! logs/bus/bus.jsonl.1..N       rotated copies
//! ```
//!
//! Missing files/directories yield empty results rather than errors. Malformed
//! lines are skipped.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Query params
// ---------------------------------------------------------------------------

/// Parse a raw URL query string into a parameter map. Invalid percent escapes
/// are kept verbatim rather than failing the request.
pub fn parse_params(raw: Option<&str>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(raw) = raw else {
        return out;
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.insert(percent_decode(key), percent_decode(val));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push(hi * 16 + lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_u64_param(params: &HashMap<String, String>, name: &str) -> Result<Option<u64>, String> {
    match params.get(name) {
        None => Ok(None),
        Some(v) => v
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid {name}")),
    }
}

fn parse_limit(params: &HashMap<String, String>) -> Result<usize, String> {
    match params.get("limit") {
        None => Ok(200),
        Some(v) => {
            let n = v
                .parse::<usize>()
                .map_err(|_| "invalid limit".to_string())?;
            Ok(n.clamp(1, 1000))
        }
    }
}

#[derive(Debug, Clone)]
pub struct EventsQuery {
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub before_id: Option<u64>,
    pub limit: usize,
    pub topic: Option<String>,
    pub source: Option<String>,
    pub q: Option<String>,
}

impl EventsQuery {
    pub fn from_params(params: &HashMap<String, String>) -> Result<Self, String> {
        Ok(Self {
            since: parse_u64_param(params, "since")?,
            until: parse_u64_param(params, "until")?,
            before_id: parse_u64_param(params, "before_id")?,
            limit: parse_limit(params)?,
            topic: params.get("topic").cloned(),
            source: params.get("source").cloned(),
            q: params.get("q").cloned(),
        })
    }
}

/// Position in the combined newest-first server log stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    /// Rotation number: 0 = active `server.log`, 1 = `.1`, etc.
    pub rot: u32,
    /// 0-based line index within that file (from the top).
    pub line_idx: usize,
}

impl Cursor {
    pub fn encode(&self) -> String {
        format!("v1:{}:{}", self.rot, self.line_idx)
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let invalid = || "invalid cursor".to_string();
        let mut parts = s.trim().split(':');
        let version = parts.next().ok_or_else(invalid)?;
        let rot = parts.next().ok_or_else(invalid)?;
        let line_idx = parts.next().ok_or_else(invalid)?;
        if version != "v1" || parts.next().is_some() {
            return Err(invalid());
        }
        let rot: u32 = rot.parse().map_err(|_| invalid())?;
        let line_idx: usize = line_idx.parse().map_err(|_| invalid())?;
        Ok(Self { rot, line_idx })
    }
}

#[derive(Debug, Clone)]
pub struct ServerQuery {
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub before: Option<Cursor>,
    pub limit: usize,
    pub level: Option<String>,
    pub q: Option<String>,
}

impl ServerQuery {
    pub fn from_params(params: &HashMap<String, String>) -> Result<Self, String> {
        let before = match params.get("before") {
            None => None,
            Some(raw) => Some(Cursor::parse(raw)?),
        };
        Ok(Self {
            since: parse_u64_param(params, "since")?,
            until: parse_u64_param(params, "until")?,
            before,
            limit: parse_limit(params)?,
            level: params.get("level").cloned(),
            q: params.get("q").cloned(),
        })
    }
}

// ---------------------------------------------------------------------------
// Response shapes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
    pub id: u64,
    pub ts: u64,
    pub source: String,
    pub topic: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventsPage {
    pub events: Vec<LogEvent>,
    pub has_more: bool,
    pub next_before_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogLine {
    pub ts: u64,
    pub level: String,
    pub target: String,
    pub message: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerPage {
    pub lines: Vec<LogLine>,
    pub has_more: bool,
    pub next_cursor: Option<String>,
}

// ---------------------------------------------------------------------------
// Time parsing (UTC ISO-8601 ms -> epoch ms)
// ---------------------------------------------------------------------------

/// Parse `YYYY-MM-DDTHH:MM:SS(.fff)?Z` into Unix epoch milliseconds.
pub fn parse_utc_ms(s: &str) -> Option<u64> {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !(bytes[10] == b'T' || bytes[10] == b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = s.get(range)?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let year = digits(0..4)? as i64;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    if month == 0 || month > 12 || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let rest = s.get(19..)?;
    let millis = if rest.is_empty() {
        0
    } else if let Some(frac) = rest.strip_prefix('.') {
        let frac = frac
            .strip_suffix('Z')
            .or_else(|| frac.strip_suffix('z'))?;
        if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut ms = 0u64;
        let fb = frac.as_bytes();
        for i in 0..3 {
            let d = if i < fb.len() { fb[i] - b'0' } else { 0 } as u64;
            ms = ms * 10 + d;
        }
        ms
    } else if rest == "Z" || rest == "z" {
        0
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let secs = (days as u64) * 86_400 + (hour as u64) * 3600 + (minute as u64) * 60 + second as u64;
    secs.checked_mul(1000)?.checked_add(millis)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days since 1970-01-01 for a civil date. Howard Hinnant's algorithm.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

// ---------------------------------------------------------------------------
// File discovery
// ---------------------------------------------------------------------------

/// Discover `<base>` (rotation 0) and `<base>.<n>` files in `root/subdir`,
/// sorted by rotation ascending (active first, then .1, .2, ...).
fn log_files(root: &Path, subdir: &str, base: &str) -> Vec<(u32, PathBuf)> {
    let dir = root.join(subdir);
    let mut out = Vec::new();
    let Ok(read) = fs::read_dir(&dir) else {
        return out;
    };
    for entry in read.flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let rot = if name == base {
            Some(0)
        } else if let Some(rest) = name.strip_prefix(base).and_then(|r| r.strip_prefix('.')) {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                rest.parse::<u32>().ok().filter(|n| *n > 0)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(rot) = rot {
            out.push((rot, entry.path()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    out
}

// ---------------------------------------------------------------------------
// Bus JSONL query
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RawBusRecord {
    timestamp: String,
    id: u64,
    source: String,
    topic: String,
    payload: Value,
}

/// Query persisted bus events newest-first by id.
pub fn query_events(root: &Path, query: &EventsQuery) -> EventsPage {
    let q_lower = query.q.as_ref().map(|s| s.to_lowercase());
    let mut events: Vec<LogEvent> = Vec::new();

    for (_, path) in log_files(root, "bus", "bus.jsonl") {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(raw) = serde_json::from_str::<RawBusRecord>(line) else {
                continue;
            };
            let Some(ts) = parse_utc_ms(&raw.timestamp) else {
                continue;
            };
            if query.since.map_or(false, |s| ts < s) {
                continue;
            }
            if query.until.map_or(false, |u| ts > u) {
                continue;
            }
            if query.before_id.map_or(false, |b| raw.id >= b) {
                continue;
            }
            if let Some(topic) = &query.topic {
                if !raw.topic.contains(topic.as_str()) {
                    continue;
                }
            }
            if let Some(source) = &query.source {
                if raw.source != *source {
                    continue;
                }
            }
            if let Some(ql) = &q_lower {
                let payload_json = serde_json::to_string(&raw.payload).unwrap_or_default();
                if !raw.topic.to_lowercase().contains(ql)
                    && !raw.source.to_lowercase().contains(ql)
                    && !payload_json.to_lowercase().contains(ql)
                {
                    continue;
                }
            }
            events.push(LogEvent {
                id: raw.id,
                ts,
                source: raw.source,
                topic: raw.topic,
                payload: raw.payload,
            });
        }
    }

    events.sort_by(|a, b| b.id.cmp(&a.id).then_with(|| b.ts.cmp(&a.ts)));
    let has_more = events.len() > query.limit;
    if has_more {
        events.truncate(query.limit);
    }
    let next_before_id = if has_more {
        events.last().map(|e| e.id)
    } else {
        None
    };
    EventsPage {
        events,
        has_more,
        next_before_id,
    }
}

// ---------------------------------------------------------------------------
// Server log query
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ServerLine {
    ts: u64,
    level: String,
    target: String,
    message: String,
    raw: String,
}

fn parse_server_line(raw: &str) -> Option<ServerLine> {
    let raw = raw.strip_suffix('\r').unwrap_or(raw);
    let (ts_str, rest) = raw.split_once(' ')?;
    let ts = parse_utc_ms(ts_str)?;

    let bracket = rest.find('[')?;
    let level_field = &rest[..bracket];
    if !level_field.ends_with(' ') {
        return None;
    }
    let level = level_field.trim();
    if level.is_empty() {
        return None;
    }
    let level_upper = level.to_ascii_uppercase();
    if !matches!(
        level_upper.as_str(),
        "ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE"
    ) {
        return None;
    }

    let after_bracket = &rest[bracket + 1..];
    let (target, after_target) = after_bracket.split_once(']')?;
    let message = if after_target.is_empty() {
        String::new()
    } else if let Some(m) = after_target.strip_prefix(' ') {
        m.to_string()
    } else {
        return None;
    };

    Some(ServerLine {
        ts,
        level: level_upper,
        target: target.to_string(),
        message,
        raw: raw.to_string(),
    })
}

/// Query persisted server log lines newest-first. Returns `Err` only for an
/// invalid cursor (e.g. pointing at a missing file/line).
pub fn query_server(root: &Path, query: &ServerQuery) -> Result<ServerPage, String> {
    let mut loaded: Vec<(u32, Vec<Option<ServerLine>>)> = Vec::new();
    for (rot, path) in log_files(root, "server", "server.log") {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let lines: Vec<Option<ServerLine>> = text.lines().map(parse_server_line).collect();
        loaded.push((rot, lines));
    }

    if let Some(cursor) = &query.before {
        match loaded.iter().find(|(rot, _)| *rot == cursor.rot) {
            Some((_, lines)) if cursor.line_idx < lines.len() => {}
            _ => return Err("invalid cursor".to_string()),
        }
    }

    let q_lower = query.q.as_ref().map(|s| s.to_lowercase());
    let level_lower = query.level.as_ref().map(|s| s.to_lowercase());
    let mut matches: Vec<(Cursor, LogLine)> = Vec::new();

    'outer: for (rot, lines) in loaded.iter() {
        for idx in (0..lines.len()).rev() {
            if let Some(cursor) = &query.before {
                if *rot < cursor.rot {
                    continue;
                }
                if *rot == cursor.rot && idx >= cursor.line_idx {
                    continue;
                }
            }
            let Some(entry) = lines.get(idx) else {
                continue;
            };
            let Some(line) = entry else {
                continue;
            };
            if query.since.map_or(false, |s| line.ts < s) {
                continue;
            }
            if query.until.map_or(false, |u| line.ts > u) {
                continue;
            }
            if let Some(level) = &level_lower {
                if line.level.to_lowercase() != *level {
                    continue;
                }
            }
            if let Some(ql) = &q_lower {
                if !line.message.to_lowercase().contains(ql)
                    && !line.target.to_lowercase().contains(ql)
                {
                    continue;
                }
            }
            matches.push((
                Cursor {
                    rot: *rot,
                    line_idx: idx,
                },
                LogLine {
                    ts: line.ts,
                    level: line.level.clone(),
                    target: line.target.clone(),
                    message: line.message.clone(),
                    raw: line.raw.clone(),
                },
            ));
            if matches.len() > query.limit {
                break 'outer;
            }
        }
    }

    let has_more = matches.len() > query.limit;
    if has_more {
        matches.truncate(query.limit);
    }
    let next_cursor = if has_more {
        matches.last().map(|(cursor, _)| cursor.encode())
    } else {
        None
    };
    let lines = matches.into_iter().map(|(_, line)| line).collect();
    Ok(ServerPage {
        lines,
        has_more,
        next_cursor,
    })
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_log_query.rs"]
mod tests;
