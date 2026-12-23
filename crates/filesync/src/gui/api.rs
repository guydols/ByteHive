//! HTTP helpers for the standalone GUI wizard (login, share discovery, and
//! device approval). Parsing is split into pure functions so it can be unit
//! tested without a live server.

use serde::Deserialize;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SESSION_COOKIE: &str = "cc_session";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ShareRegion {
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub role: String,
}

/// One visible share returned by `GET /api/filebrowser/spaces-defs`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ShareInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub share_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub regions: Vec<ShareRegion>,
}

/// In-memory login session. The token is never persisted or logged.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginSession {
    pub username: String,
    pub display_name: Option<String>,
    pub token: String,
}

impl fmt::Debug for LoginSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginSession")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Parsed login payload before the caller fills in its fallback username.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLogin {
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Allowed,
    Rejected,
}

impl ApprovalStatus {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pending" => Some(Self::Pending),
            "allowed" => Some(Self::Allowed),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalInfo {
    pub ok: bool,
    pub status: ApprovalStatus,
    pub requested_user: Option<String>,
    pub bound_user: Option<String>,
}

/// Result of ensuring the client identity and asking the server for approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceApprovalOutcome {
    pub fingerprint: Option<String>,
    pub result: Result<ApprovalInfo, String>,
}

#[derive(Debug, Deserialize)]
struct LoginBody {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    user: Option<LoginUserBody>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoginUserBody {
    #[serde(default)]
    username: String,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SharesBody {
    shares: Vec<ShareInfo>,
}

#[derive(Debug, Deserialize)]
struct ApprovalBody {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    requested_user: Option<String>,
    #[serde(default)]
    bound_user: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn parse_error_message(body: &str) -> Option<String> {
    let parsed: ErrorBody = serde_json::from_str(body).ok()?;
    non_empty(parsed.error).or_else(|| non_empty(parsed.message))
}

fn status_error(prefix: &str, status: u16, body: &str) -> String {
    match parse_error_message(body) {
        Some(detail) => format!("{prefix} (HTTP {status}): {detail}"),
        None => format!("{prefix} (HTTP {status})."),
    }
}

/// Extract a named cookie value from raw `Set-Cookie`/`Cookie` header strings.
pub fn parse_cookie_values<'a, I>(headers: I, name: &str) -> Option<String>
where
    I: IntoIterator<Item = &'a str>,
{
    for header in headers {
        for part in header.split(';') {
            let part = part.trim();
            if let Some((key, value)) = part.split_once('=') {
                if key.trim() == name {
                    let value = value.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Parse a login HTTP response into a session.
pub fn parse_login_response(
    status: u16,
    set_cookie_headers: &[String],
    body: &str,
) -> Result<ParsedLogin, String> {
    match status {
        200 => {
            let parsed: LoginBody = if body.trim().is_empty() {
                LoginBody {
                    ok: None,
                    user: None,
                    username: None,
                    error: None,
                }
            } else {
                serde_json::from_str(body)
                    .map_err(|e| format!("Unexpected login response from server: {e}"))?
            };
            if parsed.ok == Some(false) {
                return Err(non_empty(parsed.error)
                    .unwrap_or_else(|| "Sign in failed.".to_string()));
            }
            if parsed.ok.is_none() && parsed.user.is_none() && parsed.username.is_none() {
                if let Some(error) = non_empty(parsed.error) {
                    return Err(error);
                }
            }
            let token = parse_cookie_values(set_cookie_headers.iter().map(String::as_str), SESSION_COOKIE)
                .ok_or_else(|| {
                    "Server did not return a session cookie. Is this a ByteHive server?".to_string()
                })?;
            let username = parsed
                .user
                .as_ref()
                .map(|u| u.username.clone())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| parsed.username.filter(|s| !s.trim().is_empty()));
            let display_name = parsed
                .user
                .and_then(|u| non_empty(u.display_name));
            Ok(ParsedLogin {
                username,
                display_name,
                token,
            })
        }
        401 => Err("Invalid username or password.".to_string()),
        503 => Err(
            "This server has not completed setup yet. Complete setup at /setup.".to_string(),
        ),
        _ => Err(status_error("Sign in failed", status, body)),
    }
}

/// Parse a `GET /api/filebrowser/spaces-defs` response.
pub fn parse_shares_response(status: u16, body: &str) -> Result<Vec<ShareInfo>, String> {
    match status {
        200 => {
            let parsed: SharesBody = serde_json::from_str(body)
                .map_err(|e| format!("Unexpected shares response from server: {e}"))?;
            Ok(parsed.shares)
        }
        401 => Err("Your session has expired. Sign in again.".to_string()),
        403 => Err("This account cannot view shares on this server.".to_string()),
        404 => Err("Share discovery is not available on this server (HTTP 404).".to_string()),
        _ => Err(status_error("Could not load shares", status, body)),
    }
}

/// Parse a `POST /api/filesync/client-requests` response. Non-2xx responses
/// (400/401/404 etc.) are returned as errors so the UI can show a non-blocking
/// warning and still allow connecting.
pub fn parse_client_request_response(status: u16, body: &str) -> Result<ApprovalInfo, String> {
    if status != 200 {
        return Err(match status {
            401 => status_error("Approval request was not authorized", status, body),
            _ => status_error("Approval request failed", status, body),
        });
    }
    let parsed: ApprovalBody = serde_json::from_str(body)
        .map_err(|e| format!("Unexpected approval response from server: {e}"))?;
    if parsed.ok == Some(false) {
        return Err(non_empty(parsed.error)
            .unwrap_or_else(|| "Server declined the approval request.".to_string()));
    }
    let status_raw = parsed
        .status
        .as_deref()
        .ok_or_else(|| "Approval response is missing a status.".to_string())?;
    let approval_status = ApprovalStatus::parse(status_raw)
        .ok_or_else(|| format!("Unknown approval status \"{}\".", status_raw.trim()))?;
    Ok(ApprovalInfo {
        ok: parsed.ok.unwrap_or(true),
        status: approval_status,
        requested_user: non_empty(parsed.requested_user),
        bound_user: non_empty(parsed.bound_user),
    })
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .build()
        .map_err(|e| format!("Could not initialize HTTP client: {e}"))
}

fn server_base(server_url: &str) -> String {
    server_url.trim().trim_end_matches('/').to_string()
}

/// `POST {server_url}/api/auth/login` with JSON credentials. Returns the
/// session token captured from the `cc_session` `Set-Cookie` header.
pub async fn login(
    server_url: &str,
    username: &str,
    password: &str,
) -> Result<LoginSession, String> {
    let url = format!("{}/api/auth/login", server_base(server_url));
    let client = http_client()?;
    let response = client
        .post(&url)
        .json(&serde_json::json!({
            "username": username,
            "password": password,
        }))
        .send()
        .await
        .map_err(|e| format!("Could not reach server: {e}"))?;
    let status = response.status().as_u16();
    let set_cookies: Vec<String> = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_string))
        .collect();
    let body = response
        .text()
        .await
        .map_err(|e| format!("Could not read server response: {e}"))?;
    let parsed = parse_login_response(status, &set_cookies, &body)?;
    Ok(LoginSession {
        username: parsed
            .username
            .unwrap_or_else(|| username.trim().to_string()),
        display_name: parsed.display_name,
        token: parsed.token,
    })
}

/// `GET {server_url}/api/filebrowser/spaces-defs` with the session cookie.
pub async fn fetch_shares(server_url: &str, token: &str) -> Result<Vec<ShareInfo>, String> {
    if token.trim().is_empty() {
        return Err("Not signed in.".to_string());
    }
    let url = format!("{}/api/filebrowser/spaces-defs", server_base(server_url));
    let client = http_client()?;
    let response = client
        .get(&url)
        .header(reqwest::header::COOKIE, format!("{SESSION_COOKIE}={token}"))
        .send()
        .await
        .map_err(|e| format!("Could not reach server: {e}"))?;
    let status = response.status().as_u16();
    let body = response
        .text()
        .await
        .map_err(|e| format!("Could not read server response: {e}"))?;
    parse_shares_response(status, &body)
}

/// `POST {server_url}/api/filesync/client-requests` with the client's
/// fingerprint and stable node id.
pub async fn request_device_approval(
    server_url: &str,
    token: &str,
    fingerprint: &str,
    node_id: &str,
) -> Result<ApprovalInfo, String> {
    let url = format!("{}/api/filesync/client-requests", server_base(server_url));
    let client = http_client()?;
    let response = client
        .post(&url)
        .header(reqwest::header::COOKIE, format!("{SESSION_COOKIE}={token}"))
        .json(&serde_json::json!({
            "fingerprint": fingerprint,
            "node_id": node_id,
        }))
        .send()
        .await
        .map_err(|e| format!("Could not reach server: {e}"))?;
    let status = response.status().as_u16();
    let body = response
        .text()
        .await
        .map_err(|e| format!("Could not read server response: {e}"))?;
    parse_client_request_response(status, &body)
}

/// Ensure the client identity exists under `config_root/filesync` and return
/// its certificate fingerprint.
pub fn client_fingerprint(config_root: &Path) -> Result<String, String> {
    let filesync_dir = config_root.join("filesync");
    crate::app::build_client_tls_config(&filesync_dir)?;
    let der = std::fs::read(filesync_dir.join("client.der"))
        .map_err(|e| format!("Could not read client identity: {e}"))?;
    Ok(crate::cert_fingerprint(&der))
}

/// Ensure the client identity exists, then request administrator approval for
/// this device. Identity failures and request failures both come back in
/// `result` so the wizard can show a non-blocking warning.
pub async fn prepare_device_approval(
    config_root: PathBuf,
    server_url: String,
    token: String,
    node_id: String,
) -> DeviceApprovalOutcome {
    let fingerprint = match client_fingerprint(&config_root) {
        Ok(fingerprint) => fingerprint,
        Err(error) => {
            return DeviceApprovalOutcome {
                fingerprint: None,
                result: Err(error),
            };
        }
    };
    let result = request_device_approval(&server_url, &token, &fingerprint, &node_id).await;
    DeviceApprovalOutcome {
        fingerprint: Some(fingerprint),
        result,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/unit_test_gui_api.rs"]
mod tests;
