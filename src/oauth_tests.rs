// Adapted from Cockpit Tools regression tests; see THIRD_PARTY_NOTICES.md.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn authorization_url_includes_voice_scope_and_incremental_consent() {
    let url = url::Url::parse(&get_auth_url(
        "http://localhost:1234/oauth-callback",
        Some("state & value"),
    ))
    .unwrap();
    let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(url.host_str(), Some("accounts.google.com"));
    assert_eq!(params["client_id"], get_client_id());
    assert_eq!(params["state"], "state & value");
    assert_eq!(params["include_granted_scopes"], "true");
    assert_eq!(params["prompt"], "consent");
    assert_eq!(params["access_type"], "offline");
    assert!(params["scope"]
        .split_whitespace()
        .any(|s| s == "https://www.googleapis.com/auth/aicode"));
}

#[test]
fn refresh_window_is_fifteen_minutes() {
    let now = 1_800_000_000;
    for offset in [-1, 300, 900] {
        assert!(access_token_expires_soon(now + offset, now));
    }
    assert!(!access_token_expires_soon(now + 901, now));
}

#[test]
fn blank_access_token_always_needs_refresh() {
    let now = 1_800_000_000;
    let mut token = crate::models::TokenData::new("access".into(), "refresh".into(), 0, None);
    token.expiry_timestamp = now + 3600;
    assert!(!token_needs_refresh(&token, now));
    token.access_token = " ".into();
    assert!(token_needs_refresh(&token, now));
}

#[test]
fn aicode_scope_detection_distinguishes_unknown_from_missing() {
    assert_eq!(scope_has_aicode(None), None);
    assert_eq!(scope_has_aicode(Some("  ")), None);
    assert_eq!(scope_has_aicode(Some("openid email")), Some(false));
    assert_eq!(
        scope_has_aicode(Some("openid HTTPS://www.googleapis.com/auth/AICODE")),
        Some(true)
    );
}

#[test]
fn oauth_client_key_is_normalized_and_unknown_clients_rejected() {
    for key in [None, Some(" "), Some(" ANTIGRAVITY_ENTERPRISE ")] {
        assert_eq!(
            resolve_oauth_client_key(key).unwrap(),
            DEFAULT_OAUTH_CLIENT_KEY
        );
    }
    assert!(resolve_oauth_client_key(Some("other-client")).is_err());
}

#[test]
fn refresh_keeps_metadata_and_handles_rotation_even_with_same_access_token() {
    let mut current = crate::models::TokenData::new(
        "same-access".into(),
        "old-refresh".into(),
        60,
        Some("user@example.com".into()),
    )
    .with_oauth_metadata(Some(DEFAULT_OAUTH_CLIENT_KEY.into()), Some("old-id".into()));
    current.project_id = Some("project".into());
    current.session_id = Some("session".into());
    current.is_gcp_tos = Some(true);
    for refresh in [None, Some(""), Some(" "), Some("rotated")] {
        let response = TokenResponse {
            access_token: "same-access".into(),
            expires_in: 3600,
            token_type: "Bearer".into(),
            refresh_token: refresh.map(str::to_owned),
            id_token: None,
            scope: None,
            oauth_client_key: Some(DEFAULT_OAUTH_CLIENT_KEY.into()),
        };
        let updated = build_refreshed_token(&current, response);
        assert_eq!(
            updated.refresh_token,
            if refresh == Some("rotated") {
                "rotated"
            } else {
                "old-refresh"
            }
        );
        assert_eq!(updated.id_token, current.id_token);
        assert_eq!(updated.project_id, current.project_id);
        assert_eq!(updated.session_id, current.session_id);
        assert_eq!(updated.is_gcp_tos, Some(true));
        assert!(updated.expiry_timestamp > current.expiry_timestamp);
    }
}

async fn mock_refresh(
    responses: Vec<(u16, &'static str)>,
) -> (Result<TokenResponse, String>, Vec<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut bytes = [0; 1024];
                let count = stream.read(&mut bytes).await.unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&bytes[..count]);
                if let Some(end) = request.windows(4).position(|s| s == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..end]);
                    let length: usize = headers
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap();
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            requests.push(String::from_utf8(request).unwrap());
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        }
        requests
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let result = refresh_access_token_at(&client, &endpoint, "fixture-refresh", None).await;
    let requests = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    (result, requests)
}

#[tokio::test]
async fn invalid_grant_is_retried_once_using_native_user_agent() {
    let (result, requests) = mock_refresh(vec![
        (400, r#"{"error":"invalid_grant"}"#),
        (
            200,
            r#"{"access_token":"new","expires_in":3600,"refresh_token":"rotated","id_token":"id"}"#,
        ),
    ])
    .await;
    let token = result.unwrap();
    assert_eq!(token.refresh_token.as_deref(), Some("rotated"));
    assert_eq!(token.id_token.as_deref(), Some("id"));
    assert_eq!(
        token.oauth_client_key.as_deref(),
        Some(DEFAULT_OAUTH_CLIENT_KEY)
    );
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert!(request
            .to_ascii_lowercase()
            .contains("user-agent: vscode/1.x.x (antigravity/4.3.0)"));
        let body = request.split_once("\r\n\r\n").unwrap().1;
        let params: std::collections::HashMap<_, _> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(params["grant_type"], "refresh_token");
        assert_eq!(params["refresh_token"], "fixture-refresh");
        assert_eq!(params["client_id"], get_client_id());
    }
}

#[tokio::test]
async fn persistent_invalid_grant_stops_after_two_attempts_and_redacts_body() {
    let (result, requests) = mock_refresh(vec![
        (400, r#"{"error":"invalid_grant"}"#),
        (
            400,
            r#"{"error":"invalid_grant","error_description":"fixture-secret"}"#,
        ),
    ])
    .await;
    let error = result.unwrap_err();
    assert!(error.contains("invalid_grant"));
    assert!(!error.contains("fixture-secret"));
    assert_eq!(requests.len(), 2);
}

#[tokio::test]
async fn unrelated_oauth_failures_are_not_retried() {
    let (result, requests) = mock_refresh(vec![(400, r#"{"error":"invalid_client"}"#)]).await;
    assert!(result.unwrap_err().contains("invalid_client"));
    assert_eq!(requests.len(), 1);
}

#[test]
fn arbitrary_error_body_is_not_exposed() {
    let error = oauth_error(
        reqwest::StatusCode::BAD_REQUEST,
        r#"{"error":"fixture-secret"}"#,
    );
    assert!(!error.contains("fixture-secret"));
}

#[test]
fn refresh_records_granted_scopes_and_keeps_known_scopes_when_omitted() {
    let current = crate::models::TokenData::new("a".into(), "r".into(), 0, None)
        .with_granted_scopes(Some("openid".into()));
    for (scope, expected) in [
        (None, "openid"),
        (Some(""), "openid"),
        (
            Some("openid https://www.googleapis.com/auth/aicode"),
            "openid https://www.googleapis.com/auth/aicode",
        ),
    ] {
        let response = TokenResponse {
            access_token: "new".into(),
            expires_in: 3600,
            token_type: String::new(),
            refresh_token: None,
            id_token: None,
            scope: scope.map(str::to_owned),
            oauth_client_key: None,
        };
        let updated = build_refreshed_token(&current, response);
        assert_eq!(updated.granted_scopes.as_deref(), Some(expected));
    }
}

#[tokio::test]
async fn refresh_response_scope_is_parsed() {
    let (result, _) = mock_refresh(vec![(
        200,
        r#"{"access_token":"new","expires_in":3600,"scope":"openid https://www.googleapis.com/auth/aicode"}"#,
    )])
    .await;
    assert_eq!(
        scope_has_aicode(result.unwrap().scope.as_deref()),
        Some(true)
    );
}
