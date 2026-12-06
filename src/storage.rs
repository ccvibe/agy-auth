use super::models::{Account, AccountIndex, AccountSummary};
use std::fs;
use std::path::{Path, PathBuf};

const DATA_DIR: &str = ".agy_auth";
const ACCOUNTS_INDEX: &str = "accounts.json";
const ACCOUNTS_DIR: &str = "accounts";

pub fn get_data_dir() -> Result<PathBuf, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    let path = home.join(DATA_DIR);
    ensure_private_dir(&path)?;
    Ok(path)
}

pub fn get_accounts_dir() -> Result<PathBuf, String> {
    let path = get_data_dir()?.join(ACCOUNTS_DIR);
    ensure_private_dir(&path)?;
    Ok(path)
}

/// Account files hold refresh tokens: keep their directories owner-only (0700).
fn ensure_private_dir(path: &Path) -> Result<(), String> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .map_err(|e| format!("Failed to create {}: {}", path.display(), e))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path)
            .map_err(|e| format!("Failed to inspect {}: {}", path.display(), e))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
                format!(
                    "Failed to restrict permissions of {}: {}",
                    path.display(),
                    e
                )
            })?;
        }
    }
    Ok(())
}

pub fn load_account_index() -> Result<AccountIndex, String> {
    let data_dir = get_data_dir()?;
    let path = data_dir.join(ACCOUNTS_INDEX);
    if !path.exists() {
        return Ok(AccountIndex::new());
    }

    let content = fs::read_to_string(&path).map_err(|e| format!("Failed to read index: {}", e))?;
    serde_json::from_str(&content).map_err(|e| format!("Failed to parse index: {}", e))
}

pub fn save_account_index(index: &AccountIndex) -> Result<(), String> {
    let data_dir = get_data_dir()?;
    let path = data_dir.join(ACCOUNTS_INDEX);
    let content = serde_json::to_string_pretty(index)
        .map_err(|e| format!("Failed to serialize index: {}", e))?;
    super::atomic_write::write_private(&path, content.as_bytes())
}

pub fn load_account(account_id: &str) -> Result<Account, String> {
    let accounts_dir = get_accounts_dir()?;
    let path = accounts_dir.join(format!("{}.json", account_id));
    if !path.exists() {
        return Err(format!("Account not found: {}", account_id));
    }

    let content =
        fs::read_to_string(&path).map_err(|e| format!("Failed to read account file: {}", e))?;
    serde_json::from_str(&content).map_err(|e| format!("Failed to parse account: {}", e))
}

pub fn save_account(account: &Account) -> Result<(), String> {
    let accounts_dir = get_accounts_dir()?;
    let path = accounts_dir.join(format!("{}.json", account.id));
    let content = serde_json::to_string_pretty(account)
        .map_err(|e| format!("Failed to serialize account: {}", e))?;
    super::atomic_write::write_private(&path, content.as_bytes())
}

pub fn delete_account(account_id: &str) -> Result<(), String> {
    let accounts_dir = get_accounts_dir()?;
    let path = accounts_dir.join(format!("{}.json", account_id));
    if path.exists() {
        let _ = fs::remove_file(path);
    }

    let mut index = load_account_index()?;
    index.accounts.retain(|acc| acc.id != account_id);
    if index.current_account_id.as_deref() == Some(account_id) {
        index.current_account_id = None;
    }
    save_account_index(&index)?;

    Ok(())
}

pub fn list_accounts() -> Result<Vec<Account>, String> {
    let index = load_account_index()?;
    let mut list = Vec::new();
    for summary in index.accounts {
        match load_account(&summary.id) {
            Ok(acc) => list.push(acc),
            // Report instead of silently hiding an account the index still references.
            Err(e) => eprintln!(
                "Warning: skipping account {} ({}): {}",
                summary.email, summary.id, e
            ),
        }
    }
    Ok(list)
}

/// Blank access tokens that have already expired. Refresh tokens, ID tokens and
/// other metadata are kept; the next switch refreshes the access token.
/// Returns the accounts that were changed.
pub fn clear_expired_access_tokens(now: i64) -> Result<Vec<Account>, String> {
    let mut cleared = Vec::new();
    for mut account in list_accounts()? {
        if account.token.access_token.is_empty() || account.token.expiry_timestamp > now {
            continue;
        }
        account.token.access_token.clear();
        save_account(&account)?;
        cleared.push(account);
    }
    Ok(cleared)
}

pub fn get_current_account_id() -> Option<String> {
    load_account_index()
        .ok()
        .and_then(|idx| idx.current_account_id)
}

pub fn set_current_account_id(account_id: &str) -> Result<(), String> {
    let mut index = load_account_index()?;
    index.current_account_id = Some(account_id.to_string());
    save_account_index(&index)
}

pub fn upsert_account(
    email: String,
    name: Option<String>,
    token: super::models::TokenData,
) -> Result<Account, String> {
    let mut index = load_account_index()?;

    // Find matching ID by email
    let matching_id = index
        .accounts
        .iter()
        .find(|acc| acc.email.eq_ignore_ascii_case(&email))
        .map(|acc| acc.id.clone());

    let account_id = matching_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let account = if let Ok(mut existing) = load_account(&account_id) {
        existing.token = token;
        existing.name = name.clone();
        existing.update_last_used();
        existing
    } else {
        let mut new_acc = Account::new(account_id.clone(), email.clone(), token);
        new_acc.name = name.clone();
        new_acc
    };

    save_account(&account)?;

    // Update index
    index.accounts.retain(|acc| acc.id != account_id);
    index.accounts.push(AccountSummary {
        id: account_id,
        email,
        name,
        created_at: account.created_at,
        last_used: account.last_used,
    });
    save_account_index(&index)?;

    Ok(account)
}
