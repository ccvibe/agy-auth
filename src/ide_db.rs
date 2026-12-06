use super::models::Account;
use super::protobuf;
use base64::{engine::general_purpose, Engine as _};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use std::path::{Path, PathBuf};
use std::time::Duration;

const OAUTH_TOKEN_KEY: &str = "antigravityUnifiedStateSync.oauthToken";
const USER_STATUS_KEY: &str = "antigravityUnifiedStateSync.userStatus";
const ONBOARDING_KEY: &str = "antigravityOnboarding";
/// VS Code SecretStorage entry the Antigravity extension publishes from its live
/// auth status. A stale entry makes the IDE keep showing the previous account.
const AUTH_SYNC_KEY: &str =
    r#"secret://{"extensionId":"google.google-antigravity","key":"antigravity.authSync"}"#;

/// User-data directories in priority order. Both `Antigravity IDE` and the older
/// `Antigravity` layout can exist side by side on every platform.
fn candidate_user_data_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    let base = dirs::home_dir().map(|home| home.join("Library/Application Support"));
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(target_os = "linux")]
    let base = dirs::home_dir().map(|home| home.join(".config"));
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    let base: Option<PathBuf> = None;

    base.map(|base| vec![base.join("Antigravity IDE"), base.join("Antigravity")])
        .unwrap_or_default()
}

/// Every existing IDE state database.
pub fn existing_ide_db_paths() -> Vec<PathBuf> {
    candidate_user_data_dirs()
        .into_iter()
        .map(|dir| dir.join("User").join("globalStorage").join("state.vscdb"))
        .filter(|path| path.is_file())
        .collect()
}

/// The preferred IDE state database, used when importing a local account.
pub fn get_default_ide_db_path() -> Option<PathBuf> {
    existing_ide_db_paths().into_iter().next()
}

/// Write the account into an IDE state database in a single transaction.
pub fn inject_account_to_ide_db(db_path: &Path, account: &Account) -> Result<(), String> {
    let mut conn =
        Connection::open(db_path).map_err(|e| format!("Failed to open state database: {}", e))?;
    // A running IDE may hold the database briefly; wait instead of failing at once.
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("Failed to configure state database: {}", e))?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("Failed to lock state database: {}", e))?;
    write_account(&transaction, account)?;
    transaction
        .commit()
        .map_err(|e| format!("Failed to commit state database: {}", e))
}

fn write_account(conn: &Connection, account: &Account) -> Result<(), String> {
    // 1. Unified OAuth token
    let current_topic: Vec<u8> = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            [OAUTH_TOKEN_KEY],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("Failed to query Unified OAuth token: {}", e))?
        .map(|value| {
            general_purpose::STANDARD
                .decode(value)
                .map_err(|e| format!("Failed to decode Unified OAuth Base64: {}", e))
        })
        .transpose()?
        .unwrap_or_default();

    let mut topic =
        protobuf::remove_unified_topic_entry(&current_topic, "oauthTokenInfoSentinelKey")?;
    let oauth_info = protobuf::create_oauth_info_with_metadata(
        &account.token.access_token,
        &account.token.refresh_token,
        account.token.expiry_timestamp,
        account.token.is_gcp_tos,
        account.token.id_token.as_deref(),
        Some(&account.email),
    );
    topic.extend(protobuf::create_unified_topic_entry(
        "oauthTokenInfoSentinelKey",
        &oauth_info,
    ));
    let topic_b64 = general_purpose::STANDARD.encode(&topic);
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        [OAUTH_TOKEN_KEY, &topic_b64],
    )
    .map_err(|e| format!("Failed to write Unified OAuth token to db: {}", e))?;

    // 2. User status
    let user_status_payload = protobuf::create_minimal_user_status_payload(&account.email);
    let user_status_topic =
        protobuf::create_unified_topic_entry("userStatusSentinelKey", &user_status_payload);
    let user_status_b64 = general_purpose::STANDARD.encode(user_status_topic);
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        [USER_STATUS_KEY, &user_status_b64],
    )
    .map_err(|e| format!("Failed to write User Status to db: {}", e))?;

    // 3. Onboarding flag
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        [ONBOARDING_KEY, "true"],
    )
    .map_err(|e| format!("Failed to write onboarding flag to db: {}", e))?;

    // 4. Drop the cached auth status. It is encrypted with the IDE's safe-storage key,
    //    so it cannot be checked against the target account; the extension republishes
    //    it from the injected token on its next start.
    conn.execute("DELETE FROM ItemTable WHERE key = ?", [AUTH_SYNC_KEY])
        .map_err(|e| format!("Failed to clear IDE authSync: {}", e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TokenData;

    const FIXTURE_REFRESH: &str = "1//fixture-refresh-token";

    fn database(dir: &Path) -> PathBuf {
        let path = dir.join("state.vscdb");
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
            [],
        )
        .unwrap();
        for (key, value) in [
            (AUTH_SYNC_KEY, "encrypted-previous-account"),
            ("unrelated", "kept"),
        ] {
            conn.execute(
                "INSERT INTO ItemTable (key, value) VALUES (?, ?)",
                [key, value],
            )
            .unwrap();
        }
        path
    }

    fn account() -> Account {
        // Shaped like a Google refresh token, which the extractor requires.
        let token = TokenData::new("access".into(), FIXTURE_REFRESH.into(), 3600, None);
        Account::new("id".into(), "user@example.com".into(), token)
    }

    fn value(path: &Path, key: &str) -> Option<String> {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT value FROM ItemTable WHERE key = ?", [key], |row| {
                row.get(0)
            })
            .optional()
            .unwrap()
    }

    #[test]
    fn injection_writes_token_and_clears_stale_auth_sync() {
        let dir = tempfile::tempdir().unwrap();
        let path = database(dir.path());
        inject_account_to_ide_db(&path, &account()).unwrap();
        assert!(value(&path, AUTH_SYNC_KEY).is_none());
        assert_eq!(value(&path, "unrelated").as_deref(), Some("kept"));
        assert_eq!(value(&path, ONBOARDING_KEY).as_deref(), Some("true"));
        let topic = general_purpose::STANDARD
            .decode(value(&path, OAUTH_TOKEN_KEY).unwrap())
            .unwrap();
        assert_eq!(
            protobuf::extract_refresh_token_from_unified_oauth_token(&topic).as_deref(),
            Some(FIXTURE_REFRESH)
        );
    }

    #[test]
    fn failed_injection_leaves_database_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = database(dir.path());
        // A corrupt token topic is rejected; no partial update may be committed.
        Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO ItemTable (key, value) VALUES (?, ?)",
                [OAUTH_TOKEN_KEY, "not base64!"],
            )
            .unwrap();
        assert!(inject_account_to_ide_db(&path, &account()).is_err());
        assert_eq!(
            value(&path, AUTH_SYNC_KEY).as_deref(),
            Some("encrypted-previous-account")
        );
        assert!(value(&path, ONBOARDING_KEY).is_none());
    }
}
