// OAuth compatibility adapted from Cockpit Tools; see THIRD_PARTY_NOTICES.md.
use serde::{Deserialize, Serialize};
use std::time::Duration;

fn decrypt(bytes: &[u8]) -> String {
    let decrypted: Vec<u8> = bytes.iter().map(|&b| b ^ 0x55).collect();
    String::from_utf8(decrypted).unwrap()
}

fn get_client_id() -> String {
    std::env::var("GOOGLE_CLIENT_ID").unwrap_or_else(|_| {
        let bytes = [
            100, 101, 98, 100, 101, 101, 99, 101, 99, 101, 96, 108, 100, 120, 33, 56, 61, 38, 38,
            60, 59, 103, 61, 103, 100, 57, 54, 39, 48, 103, 102, 96, 35, 33, 58, 57, 58, 63, 61,
            97, 50, 97, 101, 102, 48, 37, 123, 52, 37, 37, 38, 123, 50, 58, 58, 50, 57, 48, 32, 38,
            48, 39, 54, 58, 59, 33, 48, 59, 33, 123, 54, 58, 56,
        ];
        decrypt(&bytes)
    })
}

fn get_client_secret() -> String {
    std::env::var("GOOGLE_CLIENT_SECRET").unwrap_or_else(|_| {
        let bytes = [
            18, 26, 22, 6, 5, 13, 120, 30, 96, 109, 19, 2, 7, 97, 109, 99, 25, 49, 25, 31, 100, 56,
            25, 23, 109, 38, 13, 22, 97, 47, 99, 36, 17, 20, 51,
        ];
        decrypt(&bytes)
    })
}

const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const DEFAULT_OAUTH_CLIENT_KEY: &str = "antigravity_enterprise";
const TOKEN_REFRESH_SKEW_SECONDS: i64 = 900;
pub const AICODE_SCOPE: &str = "https://www.googleapis.com/auth/aicode";
const NATIVE_OAUTH_USER_AGENT: &str = "vscode/1.X.X (Antigravity/4.3.0)";

fn create_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(NATIVE_OAUTH_USER_AGENT)
        .build()
        .map_err(|e| format!("Failed to create OAuth client: {}", e))
}

fn resolve_oauth_client_key(preferred: Option<&str>) -> Result<String, String> {
    match preferred.map(|key| key.trim().to_ascii_lowercase()) {
        None => Ok(DEFAULT_OAUTH_CLIENT_KEY.to_string()),
        Some(key) if key.is_empty() => Ok(DEFAULT_OAUTH_CLIENT_KEY.to_string()),
        Some(key) if key == DEFAULT_OAUTH_CLIENT_KEY => Ok(key),
        Some(key) => Err(format!(
            "Unsupported OAuth client '{}'; expected {}",
            key, DEFAULT_OAUTH_CLIENT_KEY
        )),
    }
}

// Never echo arbitrary upstream response bodies, which may contain credentials.
fn oauth_error(status: reqwest::StatusCode, body: &str) -> String {
    let code = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("error")?.as_str().map(str::to_owned));
    match code.as_deref() {
        Some(
            code @ ("invalid_grant"
            | "invalid_client"
            | "invalid_request"
            | "unauthorized_client"
            | "access_denied"
            | "temporarily_unavailable"),
        ) => format!("OAuth request failed ({}): {}", status, code),
        _ => format!("OAuth request failed ({})", status),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: i64,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
    /// Scopes actually granted; users can deselect scopes on Google's consent screen.
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(skip)]
    pub oauth_client_key: Option<String>,
}

/// `Some(true)`/`Some(false)` when the grant's scopes are known, `None` otherwise.
pub fn scope_has_aicode(scope: Option<&str>) -> Option<bool> {
    let scope = scope.map(str::trim).filter(|value| !value.is_empty())?;
    Some(
        scope
            .split_whitespace()
            .any(|item| item.eq_ignore_ascii_case(AICODE_SCOPE)),
    )
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserInfo {
    #[serde(default)]
    pub id: Option<String>,
    pub email: String,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
}

impl UserInfo {
    pub fn get_display_name(&self) -> Option<String> {
        if let Some(name) = &self.name {
            if !name.trim().is_empty() {
                return Some(name.clone());
            }
        }
        match (&self.given_name, &self.family_name) {
            (Some(given), Some(family)) => Some(format!("{} {}", given, family)),
            (Some(given), None) => Some(given.clone()),
            (None, Some(family)) => Some(family.clone()),
            (None, None) => None,
        }
    }
}

pub fn get_auth_url(redirect_uri: &str, state: Option<&str>) -> String {
    let scopes = [
        "openid",
        "https://www.googleapis.com/auth/cloud-platform",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
        "https://www.googleapis.com/auth/cclog",
        "https://www.googleapis.com/auth/experimentsandconfigs",
        "https://www.googleapis.com/auth/aicode",
    ]
    .join(" ");

    let client_id = get_client_id();
    let mut params = vec![
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", &scopes),
        ("access_type", "offline"),
        ("prompt", "consent"),
        ("include_granted_scopes", "true"),
    ];

    if let Some(state) = state.filter(|value| !value.trim().is_empty()) {
        params.push(("state", state));
    }

    let url = url::Url::parse_with_params(AUTH_URL, &params).expect("Invalid Auth URL");
    url.to_string()
}

pub async fn exchange_code(code: &str, redirect_uri: &str) -> Result<TokenResponse, String> {
    let client = create_client()?;
    let client_id = get_client_id();
    let client_secret = get_client_secret();
    let params = [
        ("client_id", client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("grant_type", "authorization_code"),
    ];

    let response = client
        .post(TOKEN_URL)
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("Token exchange request failed: {}", e))?;

    let status = response.status();
    if status.is_success() {
        let mut token_res = response
            .json::<TokenResponse>()
            .await
            .map_err(|e| format!("Failed to parse token response: {}", e))?;
        token_res.oauth_client_key = Some(DEFAULT_OAUTH_CLIENT_KEY.to_string());
        Ok(token_res)
    } else {
        let error_text = response.text().await.unwrap_or_default();
        Err(oauth_error(status, &error_text))
    }
}

pub async fn refresh_access_token(refresh_token: &str) -> Result<TokenResponse, String> {
    refresh_access_token_with_client(refresh_token, None).await
}

pub async fn refresh_access_token_with_client(
    refresh_token: &str,
    oauth_client_key: Option<&str>,
) -> Result<TokenResponse, String> {
    refresh_access_token_at(
        &create_client()?,
        TOKEN_URL,
        refresh_token,
        oauth_client_key,
    )
    .await
}

async fn refresh_access_token_at(
    client: &reqwest::Client,
    token_url: &str,
    refresh_token: &str,
    oauth_client_key: Option<&str>,
) -> Result<TokenResponse, String> {
    let client_key = resolve_oauth_client_key(oauth_client_key)?;
    let client_id = get_client_id();
    let client_secret = get_client_secret();
    let params = [
        ("client_id", client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("refresh_token", refresh_token),
        ("grant_type", "refresh_token"),
    ];
    for attempt in 0..2 {
        let response = client
            .post(token_url)
            .header(reqwest::header::USER_AGENT, NATIVE_OAUTH_USER_AGENT)
            .form(&params)
            .send()
            .await
            .map_err(|e| format!("Refresh token request failed: {}", e))?;
        let status = response.status();
        if status.is_success() {
            let mut token = response
                .json::<TokenResponse>()
                .await
                .map_err(|e| format!("Failed to parse refresh response: {}", e))?;
            token.oauth_client_key = Some(client_key);
            return Ok(token);
        }
        let body = response.text().await.unwrap_or_default();
        let invalid_grant = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| value.get("error")?.as_str().map(str::to_owned))
            .as_deref()
            == Some("invalid_grant");
        if attempt == 0 && invalid_grant {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        return Err(oauth_error(status, &body));
    }
    unreachable!("OAuth refresh attempts are bounded")
}

pub async fn get_user_info(access_token: &str) -> Result<UserInfo, String> {
    let client = create_client()?;
    let response = client
        .get(USERINFO_URL)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| format!("UserInfo request failed: {}", e))?;

    if response.status().is_success() {
        response
            .json::<UserInfo>()
            .await
            .map_err(|e| format!("Failed to parse user info: {}", e))
    } else {
        Err(format!(
            "Failed to retrieve user info ({})",
            response.status()
        ))
    }
}

/// Refresh when the access token is missing or expires soon, or unconditionally
/// with `force` (used to learn the granted scopes of legacy accounts).
pub async fn ensure_fresh_token(
    current_token: &super::models::TokenData,
    force: bool,
) -> Result<super::models::TokenData, String> {
    let now = chrono::Utc::now().timestamp();
    if !force && !token_needs_refresh(current_token, now) {
        return Ok(current_token.clone());
    }
    let response = refresh_access_token_with_client(
        &current_token.refresh_token,
        current_token.oauth_client_key.as_deref(),
    )
    .await?;
    Ok(build_refreshed_token(current_token, response))
}

pub(crate) fn build_refreshed_token(
    current_token: &super::models::TokenData,
    response: TokenResponse,
) -> super::models::TokenData {
    let mut token = current_token.clone();
    token.access_token = response.access_token;
    token.expires_in = response.expires_in;
    token.expiry_timestamp = chrono::Utc::now().timestamp() + response.expires_in;
    if let Some(refresh) = response
        .refresh_token
        .filter(|value| !value.trim().is_empty())
    {
        token.refresh_token = refresh;
    }
    if !response.token_type.trim().is_empty() {
        token.token_type = response.token_type;
    }
    token.oauth_client_key = response.oauth_client_key.or(token.oauth_client_key);
    token.id_token = response
        .id_token
        .filter(|value| !value.trim().is_empty())
        .or(token.id_token);
    token.granted_scopes = response
        .scope
        .filter(|value| !value.trim().is_empty())
        .or(token.granted_scopes);
    token
}

fn token_needs_refresh(token: &super::models::TokenData, now: i64) -> bool {
    // `agy-auth clean` blanks expired access tokens; never hand out an empty one.
    token.access_token.trim().is_empty() || access_token_expires_soon(token.expiry_timestamp, now)
}

fn access_token_expires_soon(expiry_timestamp: i64, now: i64) -> bool {
    expiry_timestamp <= now.saturating_add(TOKEN_REFRESH_SKEW_SECONDS)
}

#[cfg(test)]
#[path = "oauth_tests.rs"]
mod tests;
