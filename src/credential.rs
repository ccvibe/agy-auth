// Credential synchronization adapted from Cockpit Tools; see THIRD_PARTY_NOTICES.md.
use super::atomic_write::{write_private, FileSnapshot};
use super::models::Account;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::Duration;

#[cfg(any(target_os = "macos", target_os = "linux"))]
const CREDENTIAL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(serde::Serialize)]
struct AntigravityCredentialToken {
    access_token: String,
    token_type: String,
    refresh_token: String,
    expiry: String,
}

#[derive(serde::Serialize)]
struct AntigravityCredentialPayload {
    token: AntigravityCredentialToken,
    auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
    /// agy 1.5.x writes this field in its own session file.
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token_email: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct StoredAntigravityCredentialToken {
    access_token: Option<String>,
    refresh_token: Option<String>,
    token_type: Option<String>,
    expiry: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct StoredAntigravityCredentialPayload {
    token: StoredAntigravityCredentialToken,
    auth_method: Option<String>,
    id_token: Option<String>,
    #[serde(default)]
    id_token_email: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AntigravitySystemCredential {
    pub access_token: Option<String>,
    pub refresh_token: String,
    pub token_type: Option<String>,
    pub expiry: Option<String>,
    pub auth_method: Option<String>,
    pub id_token: Option<String>,
    pub id_token_email: Option<String>,
}

fn normalize_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn normalize_antigravity_credential_secret(secret: &str) -> Result<String, String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err("Antigravity system credential is empty".to_string());
    }

    // Go keyring on macOS stores: go-keyring-base64:<base64(json)>
    if let Some(encoded) = trimmed.strip_prefix("go-keyring-base64:") {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let decoded = STANDARD
            .decode(encoded.trim())
            .map_err(|e| format!("Failed to decode go-keyring payload: {}", e))?;
        return String::from_utf8(decoded)
            .map_err(|e| format!("Invalid UTF-8 in go-keyring payload: {}", e));
    }

    Ok(trimmed.to_string())
}

pub(crate) fn parse_antigravity_system_credential(
    secret: &str,
) -> Result<AntigravitySystemCredential, String> {
    let payload_json = normalize_antigravity_credential_secret(secret)?;
    let payload: StoredAntigravityCredentialPayload = serde_json::from_str(&payload_json)
        .map_err(|e| format!("Failed to parse Antigravity system credential: {}", e))?;
    let refresh_token = normalize_non_empty(payload.token.refresh_token.as_deref())
        .ok_or_else(|| "Antigravity system credential missing refresh_token".to_string())?;

    Ok(AntigravitySystemCredential {
        access_token: normalize_non_empty(payload.token.access_token.as_deref()),
        refresh_token,
        token_type: normalize_non_empty(payload.token.token_type.as_deref()),
        expiry: normalize_non_empty(payload.token.expiry.as_deref()),
        auth_method: normalize_non_empty(payload.auth_method.as_deref()),
        id_token: normalize_non_empty(payload.id_token.as_deref()),
        id_token_email: normalize_non_empty(payload.id_token_email.as_deref()),
    })
}

/// Read the currently active Antigravity credential from OS secret storage.
pub fn read_antigravity_system_credential() -> Result<Option<AntigravitySystemCredential>, String> {
    let secret = read_antigravity_system_credential_secret()?;
    match secret {
        Some(secret) => parse_antigravity_system_credential(&secret).map(Some),
        None => Ok(None),
    }
}

pub(crate) fn read_antigravity_system_credential_secret() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let output = super::process_timeout::output_with_timeout(
            Command::new("security").args([
                "find-generic-password",
                "-s",
                "gemini",
                "-a",
                "antigravity",
                "-w",
            ]),
            CREDENTIAL_TIMEOUT,
        )
        .map_err(|e| format!("Failed to run security command: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Item not found
            if stderr.contains("could not be found") || stderr.contains("SecKeychainSearchCopyNext")
            {
                return Ok(None);
            }
            return Err(format!("Keychain read failed: {}", stderr.trim()));
        }

        let secret = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if secret.is_empty() {
            Ok(None)
        } else {
            Ok(Some(secret))
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;

        #[repr(C)]
        struct FileTime {
            dw_low_date_time: u32,
            dw_high_date_time: u32,
        }

        #[repr(C)]
        struct CredentialW {
            flags: u32,
            cred_type: u32,
            target_name: *const u16,
            comment: *const u16,
            last_written: FileTime,
            credential_blob_size: u32,
            credential_blob: *const u8,
            persist: u32,
            attribute_count: u32,
            attributes: *const std::ffi::c_void,
            target_alias: *const u16,
            user_name: *const u16,
        }

        #[link(name = "advapi32")]
        extern "system" {
            fn CredReadW(
                target_name: *const u16,
                type_: u32,
                flags: u32,
                credential: *mut *mut CredentialW,
            ) -> i32;
            fn CredFree(buffer: *mut std::ffi::c_void);
        }

        const CRED_TYPE_GENERIC: u32 = 1;
        const ERROR_NOT_FOUND: i32 = 1168;

        let target_wide: Vec<u16> = OsStr::new("gemini:antigravity")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut credential_ptr: *mut CredentialW = ptr::null_mut();

        unsafe {
            if CredReadW(
                target_wide.as_ptr(),
                CRED_TYPE_GENERIC,
                0,
                &mut credential_ptr,
            ) == 0
            {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NOT_FOUND) {
                    return Ok(None);
                }
                return Err(format!(
                    "Failed to read Windows Credential Manager: {}",
                    error
                ));
            }

            if credential_ptr.is_null() {
                return Ok(None);
            }

            let credential = &*credential_ptr;
            let secret =
                if credential.credential_blob.is_null() || credential.credential_blob_size == 0 {
                    String::new()
                } else {
                    let bytes = std::slice::from_raw_parts(
                        credential.credential_blob,
                        credential.credential_blob_size as usize,
                    );
                    String::from_utf8_lossy(bytes).trim().to_string()
                };
            CredFree(credential_ptr.cast());

            if secret.is_empty() {
                Ok(None)
            } else {
                Ok(Some(secret))
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        let output = super::process_timeout::output_with_timeout(
            Command::new("secret-tool").args([
                "lookup",
                "service",
                "gemini",
                "username",
                "antigravity",
            ]),
            CREDENTIAL_TIMEOUT,
        )
        .map_err(|e| format!("Failed to run secret-tool: {}", e))?;

        if !output.status.success() {
            // Not found is common when nothing is stored
            return Ok(None);
        }

        let secret = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if secret.is_empty() {
            Ok(None)
        } else {
            Ok(Some(secret))
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(None)
    }
}

#[cfg(test)]
#[path = "credential_tests.rs"]
mod tests;

fn build_antigravity_credential_payload(account: &Account) -> Result<String, String> {
    let expiry = chrono::DateTime::from_timestamp(account.token.expiry_timestamp, 0)
        .unwrap_or_else(chrono::Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    serde_json::to_string(&AntigravityCredentialPayload {
        token: AntigravityCredentialToken {
            access_token: account.token.access_token.clone(),
            token_type: "Bearer".to_string(),
            refresh_token: account.token.refresh_token.clone(),
            expiry,
        },
        auth_method: "consumer".to_string(),
        id_token: account.token.id_token.clone(),
        id_token_email: normalize_non_empty(Some(&account.email)),
    })
    .map_err(|e| format!("Failed to serialize credential payload: {}", e))
}

/// Encode a payload the way the platform store expects (go-keyring on macOS).
fn encode_system_secret(payload: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        format!("go-keyring-base64:{}", STANDARD.encode(payload))
    }
    #[cfg(not(target_os = "macos"))]
    {
        payload.to_string()
    }
}

/// The OS secret store (Keychain / Credential Manager / Secret Service), as raw secrets.
pub(crate) trait SystemStore {
    fn read(&self) -> Result<Option<String>, String>;
    fn write(&self, secret: &str) -> Result<(), String>;
}

struct OsSystemStore;

impl SystemStore for OsSystemStore {
    fn read(&self) -> Result<Option<String>, String> {
        read_antigravity_system_credential_secret()
    }
    fn write(&self, secret: &str) -> Result<(), String> {
        write_system_secret(secret)
    }
}

/// An extra file written in the same transaction (for example google_accounts.json).
pub struct FileUpdate {
    pub path: PathBuf,
    pub content: Vec<u8>,
}

pub fn desktop_fallback_path(gemini: &Path) -> PathBuf {
    gemini.join("jetski-standalone-oauth-token")
}

pub fn cli_session_file(gemini: &Path) -> PathBuf {
    gemini
        .join("antigravity-cli")
        .join("antigravity-oauth-token")
}

/// Switch every client store to `account`, then run `finalize` (marking the account
/// active). If any step after the first write fails, every store is restored.
pub fn switch_client_stores(
    account: &Account,
    extra_files: Vec<FileUpdate>,
    finalize: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let payload = build_antigravity_credential_payload(account)?;
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    switch_client_stores_at(
        &home.join(".gemini"),
        &payload,
        extra_files,
        &OsSystemStore,
        finalize,
    )
}

fn initialized_cli_session_path(gemini: &Path) -> Result<Option<PathBuf>, String> {
    let directory = gemini.join("antigravity-cli");
    match std::fs::metadata(&directory) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(cli_session_file(gemini))),
        Ok(_) => Err(format!(
            "CLI session directory is not a directory: {}",
            directory.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "Failed to inspect {}: {}",
            directory.display(),
            error
        )),
    }
}

pub(crate) fn switch_client_stores_at(
    gemini: &Path,
    payload: &str,
    extra_files: Vec<FileUpdate>,
    system: &impl SystemStore,
    finalize: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    // Do not initialize agy on the user's behalf; sync only an existing CLI directory.
    let mut updates = vec![FileUpdate {
        path: desktop_fallback_path(gemini),
        content: payload.as_bytes().to_vec(),
    }];
    if let Some(path) = initialized_cli_session_path(gemini)? {
        updates.push(FileUpdate {
            path,
            content: payload.as_bytes().to_vec(),
        });
    }
    updates.extend(extra_files);

    // Preflight: capture everything that will change before changing anything.
    let snapshots = updates
        .iter()
        .map(|update| FileSnapshot::capture(&update.path))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}. Nothing was changed.", e))?;
    let previous_system = system.read().map_err(|e| {
        format!(
            "Could not read the current system credential: {}. Nothing was changed.",
            e
        )
    })?;

    system
        .write(&encode_system_secret(payload))
        .map_err(|e| format!("Failed to update the system credential: {}", e))?;

    let mut written = 0;
    let mut failure = None;
    for update in &updates {
        if let Err(error) = write_private(&update.path, &update.content) {
            failure = Some(error);
            break;
        }
        written += 1;
    }
    let failure = match failure {
        Some(error) => error,
        None => match finalize() {
            Ok(()) => return Ok(()),
            Err(error) => error,
        },
    };

    let rollback = rollback(&snapshots[..written], previous_system.as_deref(), system);
    Err(match rollback {
        Ok(()) => format!(
            "{}. All credential changes were rolled back; the previous account is still active.",
            failure
        ),
        Err(problem) => format!(
            "{}. Rollback was incomplete ({}). Retry switching the account.",
            failure, problem
        ),
    })
}

fn rollback(
    snapshots: &[FileSnapshot],
    previous_system: Option<&str>,
    system: &impl SystemStore,
) -> Result<(), String> {
    let mut problems: Vec<String> = snapshots
        .iter()
        .rev()
        .filter_map(|snapshot| snapshot.restore().err())
        .collect();
    match previous_system {
        // Only restore a value we could parse; never write back something unrecognized.
        Some(secret) if parse_antigravity_system_credential(secret).is_ok() => {
            if let Err(error) = system.write(secret) {
                problems.push(format!("system credential: {}", error));
            }
        }
        Some(_) => problems.push("the previous system credential was unrecognized".into()),
        None => problems.push("there was no previous system credential to restore".into()),
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

#[cfg(target_os = "macos")]
fn write_keychain_value(
    value: &str,
    program: &std::ffi::OsStr,
    timeout: Duration,
) -> Result<(), String> {
    use std::process::Command;
    // Upsert in place. Never delete first or reset the existing access policy with -A/-T.
    let output = super::process_timeout::output_with_timeout(
        Command::new(program).args([
            "add-generic-password",
            "-U",
            "-s",
            "gemini",
            "-a",
            "antigravity",
            "-w",
            value,
        ]),
        timeout,
    )
    .map_err(|e| format!("Failed to run security command: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "Keychain write failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Write a raw secret, already encoded for the platform store.
fn write_system_secret(secret: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    write_keychain_value(secret, std::ffi::OsStr::new("security"), CREDENTIAL_TIMEOUT)?;

    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;

        #[repr(C)]
        struct FileTime {
            dw_low_date_time: u32,
            dw_high_date_time: u32,
        }

        #[repr(C)]
        struct CredentialW {
            flags: u32,
            cred_type: u32,
            target_name: *const u16,
            comment: *const u16,
            last_written: FileTime,
            credential_blob_size: u32,
            credential_blob: *const u8,
            persist: u32,
            attribute_count: u32,
            attributes: *const std::ffi::c_void,
            target_alias: *const u16,
            user_name: *const u16,
        }

        #[link(name = "advapi32")]
        extern "system" {
            fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        }

        const CRED_TYPE_GENERIC: u32 = 1;
        const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;

        let target_wide: Vec<u16> = OsStr::new("gemini:antigravity")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let user_wide: Vec<u16> = OsStr::new("antigravity")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let secret = secret.as_bytes();

        let credential = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target_wide.as_ptr(),
            comment: ptr::null(),
            last_written: FileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            credential_blob_size: secret.len() as u32,
            credential_blob: secret.as_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: ptr::null(),
            target_alias: ptr::null(),
            user_name: user_wide.as_ptr(),
        };

        unsafe {
            // CredWriteW replaces the existing target without deleting it first.
            if CredWriteW(&credential, 0) == 0 {
                return Err(format!(
                    "Failed to write to Windows Credential Manager: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        let output = super::process_timeout::output_with_input_timeout(
            Command::new("secret-tool").args([
                "store",
                "--label=gemini",
                "service",
                "gemini",
                "username",
                "antigravity",
            ]),
            Some(secret.as_bytes()),
            CREDENTIAL_TIMEOUT,
        )
        .map_err(|e| format!("Failed to run secret-tool: {}", e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("secret-tool write failed: {}", stderr.trim()));
        }
    }

    Ok(())
}
