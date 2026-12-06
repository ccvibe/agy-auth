//! Report which account each client credential store actually holds.
//! Only emails are reported; tokens are compared in memory and never printed.

use super::credential::{self, AntigravitySystemCredential};
use super::models::Account;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub enum Holder {
    /// The store does not exist (for example an uninitialized agy session).
    Missing,
    Unreadable(String),
    /// `managed` is true when the refresh token matches an agy-auth account.
    Account {
        email: Option<String>,
        managed: bool,
    },
}

impl Holder {
    pub fn email(&self) -> Option<&str> {
        match self {
            Holder::Account { email, .. } => email.as_deref(),
            _ => None,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Holder::Missing => "not present".into(),
            Holder::Unreadable(error) => format!("unreadable ({})", error),
            Holder::Account {
                email: Some(email),
                managed: true,
            } => email.clone(),
            Holder::Account {
                email: Some(email),
                managed: false,
            } => format!("{} (token not managed by agy-auth)", email),
            Holder::Account { email: None, .. } => {
                "unknown account (token not managed by agy-auth)".into()
            }
        }
    }
}

pub struct StoreReport {
    pub label: &'static str,
    pub holder: Holder,
}

pub fn inspect(accounts: &[Account]) -> Vec<StoreReport> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let gemini = home.join(".gemini");
    let system = match credential::read_antigravity_system_credential() {
        Ok(Some(credential)) => holder_for(&credential, accounts),
        Ok(None) => Holder::Missing,
        Err(error) => Holder::Unreadable(error),
    };
    let google = match super::google_accounts::read_active(&gemini.join("google_accounts.json")) {
        Ok(Some(email)) => Holder::Account {
            managed: accounts
                .iter()
                .any(|a| a.email.eq_ignore_ascii_case(&email)),
            email: Some(email),
        },
        Ok(None) => Holder::Missing,
        Err(error) => Holder::Unreadable(error),
    };
    vec![
        StoreReport {
            label: "System credential",
            holder: system,
        },
        StoreReport {
            label: "Desktop fallback file",
            holder: file_holder(&credential::desktop_fallback_path(&gemini), accounts),
        },
        StoreReport {
            label: "agy CLI session",
            holder: file_holder(&credential::cli_session_file(&gemini), accounts),
        },
        StoreReport {
            label: "google_accounts.json",
            holder: google,
        },
    ]
}

fn file_holder(path: &Path, accounts: &[Account]) -> Holder {
    match std::fs::read_to_string(path) {
        Ok(content) => match credential::parse_antigravity_system_credential(&content) {
            Ok(credential) => holder_for(&credential, accounts),
            Err(error) => Holder::Unreadable(error),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Holder::Missing,
        Err(error) => Holder::Unreadable(error.to_string()),
    }
}

fn holder_for(credential: &AntigravitySystemCredential, accounts: &[Account]) -> Holder {
    if let Some(account) = accounts
        .iter()
        .find(|account| account.token.refresh_token.trim() == credential.refresh_token)
    {
        return Holder::Account {
            email: Some(account.email.clone()),
            managed: true,
        };
    }
    Holder::Account {
        email: credential
            .id_token_email
            .clone()
            .or_else(|| credential.id_token.as_deref().and_then(id_token_email)),
        managed: false,
    }
}

/// Read the unverified `email` claim of a JWT; used for display only.
fn id_token_email(id_token: &str) -> Option<String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let payload = id_token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("email")?.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TokenData;
    use serde_json::json;

    fn account(email: &str, refresh: &str) -> Account {
        let token = TokenData::new("a".into(), refresh.into(), 0, None);
        Account::new(email.into(), email.into(), token)
    }

    fn credential(value: serde_json::Value) -> AntigravitySystemCredential {
        credential::parse_antigravity_system_credential(&value.to_string()).unwrap()
    }

    #[test]
    fn stores_are_attributed_by_refresh_token_then_email_claim() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let accounts = [account("a@example.com", "refresh-a")];
        assert_eq!(
            holder_for(
                &credential(json!({"token": {"refresh_token": "refresh-a"}})),
                &accounts
            ),
            Holder::Account {
                email: Some("a@example.com".into()),
                managed: true
            }
        );
        let jwt = format!(
            "header.{}.signature",
            URL_SAFE_NO_PAD.encode(json!({"email": "b@example.com"}).to_string())
        );
        for value in [
            json!({"token": {"refresh_token": "other"}, "id_token_email": "b@example.com"}),
            json!({"token": {"refresh_token": "other"}, "id_token": jwt}),
        ] {
            assert_eq!(
                holder_for(&credential(value), &accounts),
                Holder::Account {
                    email: Some("b@example.com".into()),
                    managed: false
                }
            );
        }
        let unknown = holder_for(
            &credential(json!({"token": {"refresh_token": "other"}})),
            &accounts,
        );
        assert_eq!(unknown.email(), None);
        assert!(!unknown.describe().contains("other"));
    }
}
