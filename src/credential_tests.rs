// Adapted from Cockpit Tools regression tests; see THIRD_PARTY_NOTICES.md.
use super::*;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};

fn fixture_account(id_token: Option<&str>) -> Account {
    let mut token = crate::models::TokenData::new(
        "fixture-access".into(),
        "fixture-refresh".into(),
        3600,
        Some("fixture@example.com".into()),
    );
    token.expiry_timestamp = 1_800_000_000;
    token.id_token = id_token.map(str::to_owned);
    Account::new("fixture".into(), "fixture@example.com".into(), token)
}

fn previous_payload() -> String {
    json!({"token": {"refresh_token": "previous-refresh"}, "auth_method": "consumer"}).to_string()
}

/// In-memory system store. `secret` holds the raw (platform-encoded) value.
struct MockSystem {
    secret: RefCell<Option<String>>,
    fail_read: bool,
    fail_write: bool,
    writes: Cell<usize>,
}

impl MockSystem {
    fn holding(secret: Option<String>) -> Self {
        Self {
            secret: RefCell::new(secret),
            fail_read: false,
            fail_write: false,
            writes: Cell::new(0),
        }
    }
    fn current(&self) -> Option<String> {
        self.secret.borrow().clone()
    }
}

impl SystemStore for MockSystem {
    fn read(&self) -> Result<Option<String>, String> {
        if self.fail_read {
            return Err("injected read failure".into());
        }
        Ok(self.current())
    }
    fn write(&self, secret: &str) -> Result<(), String> {
        if self.fail_write {
            return Err("injected write failure".into());
        }
        self.writes.set(self.writes.get() + 1);
        *self.secret.borrow_mut() = Some(secret.to_string());
        Ok(())
    }
}

struct Stores {
    _dir: tempfile::TempDir,
    gemini: std::path::PathBuf,
}

impl Stores {
    /// A `.gemini` directory with an initialized agy session and existing files.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let gemini = dir.path().join(".gemini");
        std::fs::create_dir_all(gemini.join("antigravity-cli")).unwrap();
        std::fs::write(desktop_fallback_path(&gemini), "old-fallback").unwrap();
        std::fs::write(cli_session_file(&gemini), "old-session").unwrap();
        std::fs::write(gemini.join("google_accounts.json"), "old-cache").unwrap();
        Self { _dir: dir, gemini }
    }
    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.gemini.join(name)).unwrap()
    }
    fn cache_update(&self) -> Vec<FileUpdate> {
        vec![FileUpdate {
            path: self.gemini.join("google_accounts.json"),
            content: b"new-cache".to_vec(),
        }]
    }
    fn assert_untouched(&self) {
        assert_eq!(self.read("jetski-standalone-oauth-token"), "old-fallback");
        assert_eq!(
            self.read("antigravity-cli/antigravity-oauth-token"),
            "old-session"
        );
        assert_eq!(self.read("google_accounts.json"), "old-cache");
    }
}

#[test]
fn native_payload_preserves_top_level_id_token_and_records_email() {
    for id in [Some("fixture-id"), None] {
        let payload = build_antigravity_credential_payload(&fixture_account(id)).unwrap();
        let value: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(value["auth_method"], "consumer");
        assert_eq!(value["token"]["access_token"], "fixture-access");
        assert_eq!(value["token"]["refresh_token"], "fixture-refresh");
        assert_eq!(value["token"]["token_type"], "Bearer");
        assert_eq!(value.get("id_token").and_then(Value::as_str), id);
        assert_eq!(value["id_token_email"], "fixture@example.com");
        assert!(value["token"].get("id_token").is_none());
        assert_eq!(
            chrono::DateTime::parse_from_rfc3339(value["token"]["expiry"].as_str().unwrap())
                .unwrap()
                .timestamp(),
            1_800_000_000
        );
        let parsed = parse_antigravity_system_credential(&payload).unwrap();
        assert_eq!(parsed.id_token.as_deref(), id);
        assert_eq!(
            parsed.id_token_email.as_deref(),
            Some("fixture@example.com")
        );
    }
}

#[test]
fn parses_native_and_go_keyring_credentials() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let payload = json!({"token":{"refresh_token":" refresh "}, "id_token":" id "}).to_string();
    let encoded = format!("go-keyring-base64:{}", STANDARD.encode(&payload));
    for input in [&payload, &encoded] {
        let parsed = parse_antigravity_system_credential(input).unwrap();
        assert_eq!(parsed.refresh_token, "refresh");
        assert_eq!(parsed.id_token.as_deref(), Some("id"));
    }
    // agy 1.5.x session files carry id_token_email and expires_in instead of id_token.
    let agy = json!({
        "token": {"refresh_token": "r", "expires_in": 3599},
        "auth_method": "consumer",
        "id_token_email": "agy@example.com"
    })
    .to_string();
    let parsed = parse_antigravity_system_credential(&agy).unwrap();
    assert_eq!(parsed.id_token_email.as_deref(), Some("agy@example.com"));
    for invalid in [
        "",
        "{}",
        "go-keyring-base64:invalid!",
        r#"{"token":{"refresh_token":" "}}"#,
    ] {
        assert!(parse_antigravity_system_credential(invalid).is_err());
    }
}

#[test]
fn switch_writes_every_store_then_finalizes() {
    let stores = Stores::new();
    let unrelated = stores.gemini.join("oauth_creds.json");
    std::fs::write(&unrelated, "unrelated").unwrap();
    let payload = build_antigravity_credential_payload(&fixture_account(Some("id"))).unwrap();
    let system = MockSystem::holding(Some(previous_payload()));
    let finalized = Cell::new(false);
    switch_client_stores_at(
        &stores.gemini,
        &payload,
        stores.cache_update(),
        &system,
        || {
            finalized.set(true);
            Ok(())
        },
    )
    .unwrap();
    assert!(finalized.get());
    assert_eq!(system.current(), Some(encode_system_secret(&payload)));
    assert_eq!(stores.read("jetski-standalone-oauth-token"), payload);
    assert_eq!(
        stores.read("antigravity-cli/antigravity-oauth-token"),
        payload
    );
    assert_eq!(stores.read("google_accounts.json"), "new-cache");
    assert_eq!(std::fs::read_to_string(&unrelated).unwrap(), "unrelated");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in [
            "jetski-standalone-oauth-token",
            "antigravity-cli/antigravity-oauth-token",
        ] {
            let mode = std::fs::metadata(stores.gemini.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}

#[test]
fn uninitialized_cli_session_is_not_created() {
    let dir = tempfile::tempdir().unwrap();
    let gemini = dir.path().join(".gemini");
    let system = MockSystem::holding(None);
    switch_client_stores_at(&gemini, "payload", Vec::new(), &system, || Ok(())).unwrap();
    assert!(desktop_fallback_path(&gemini).is_file());
    assert!(!gemini.join("antigravity-cli").exists());
}

#[test]
fn preflight_failures_change_nothing() {
    for blocked in [
        "jetski-standalone-oauth-token",
        "antigravity-cli/antigravity-oauth-token",
        "google_accounts.json",
    ] {
        let stores = Stores::new();
        let target = stores.gemini.join(blocked);
        std::fs::remove_file(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        let system = MockSystem::holding(Some(previous_payload()));
        let error = switch_client_stores_at(
            &stores.gemini,
            "fixture-secret",
            stores.cache_update(),
            &system,
            || panic!("must not finalize"),
        )
        .unwrap_err();
        assert!(error.contains("Nothing was changed"), "{error}");
        assert!(!error.contains("fixture-secret"));
        assert_eq!(system.writes.get(), 0);
        assert!(target.is_dir());
    }

    let stores = Stores::new();
    let mut system = MockSystem::holding(Some(previous_payload()));
    system.fail_read = true;
    let error = switch_client_stores_at(
        &stores.gemini,
        "fixture-secret",
        stores.cache_update(),
        &system,
        || panic!("must not finalize"),
    )
    .unwrap_err();
    assert!(error.contains("Nothing was changed"));
    assert_eq!(system.writes.get(), 0);
    stores.assert_untouched();
}

#[test]
fn system_write_failure_leaves_files_untouched() {
    let stores = Stores::new();
    let mut system = MockSystem::holding(Some(previous_payload()));
    system.fail_write = true;
    let error = switch_client_stores_at(
        &stores.gemini,
        "fixture-secret",
        stores.cache_update(),
        &system,
        || panic!("must not finalize"),
    )
    .unwrap_err();
    assert!(error.contains("injected write failure"));
    assert!(!error.contains("fixture-secret"));
    stores.assert_untouched();
    assert_eq!(system.current(), Some(previous_payload()));
}

#[test]
fn finalize_failure_rolls_back_every_store() {
    let stores = Stores::new();
    std::fs::remove_file(stores.gemini.join("google_accounts.json")).unwrap();
    let system = MockSystem::holding(Some(previous_payload()));
    let error = switch_client_stores_at(
        &stores.gemini,
        "fixture-secret",
        stores.cache_update(),
        &system,
        || Err("index save failed".into()),
    )
    .unwrap_err();
    assert!(error.contains("index save failed"));
    assert!(error.contains("rolled back"), "{error}");
    assert!(!error.contains("fixture-secret"));
    assert_eq!(system.current(), Some(previous_payload()));
    assert_eq!(stores.read("jetski-standalone-oauth-token"), "old-fallback");
    assert_eq!(
        stores.read("antigravity-cli/antigravity-oauth-token"),
        "old-session"
    );
    // A file that did not exist before the switch is removed again.
    assert!(!stores.gemini.join("google_accounts.json").exists());
}

#[cfg(unix)]
#[test]
fn late_write_failure_rolls_back_earlier_writes() {
    use std::os::unix::fs::PermissionsExt;
    let stores = Stores::new();
    let cli_dir = stores.gemini.join("antigravity-cli");
    std::fs::set_permissions(&cli_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let system = MockSystem::holding(Some(previous_payload()));
    let result = switch_client_stores_at(
        &stores.gemini,
        "fixture-secret",
        stores.cache_update(),
        &system,
        || panic!("must not finalize"),
    );
    std::fs::set_permissions(&cli_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = result.unwrap_err();
    assert!(error.contains("rolled back"), "{error}");
    assert!(!error.contains("fixture-secret"));
    assert_eq!(system.current(), Some(previous_payload()));
    stores.assert_untouched();
}

#[test]
fn rollback_reports_when_system_credential_cannot_be_restored() {
    for previous in [None, Some("unrecognized".to_string())] {
        let stores = Stores::new();
        let system = MockSystem::holding(previous);
        let error = switch_client_stores_at(
            &stores.gemini,
            "fixture-secret",
            stores.cache_update(),
            &system,
            || Err("index save failed".into()),
        )
        .unwrap_err();
        assert!(error.contains("Rollback was incomplete"), "{error}");
        assert!(error.contains("Retry switching"));
        assert!(!error.contains("fixture-secret"));
        // Files are still restored even though the system store could not be.
        stores.assert_untouched();
    }
}

#[cfg(target_os = "macos")]
fn mock_security(script: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let executable = dir.path().join("security");
    std::fs::write(&executable, format!("#!/bin/sh\n{}", script)).unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir.path().join("credential"), "old").unwrap();
    (dir, executable)
}

#[cfg(target_os = "macos")]
#[test]
fn failed_keychain_update_never_deletes_previous_credential() {
    let (dir, executable) = mock_security(
        r#"
case "$1" in
    delete-generic-password) /bin/rm "${0%/*}/credential"; exit 0 ;;
    *) echo 'injected failure' >&2; exit 1 ;;
esac
"#,
    );
    let error =
        write_keychain_value("new", executable.as_os_str(), Duration::from_secs(2)).unwrap_err();
    assert!(error.contains("injected failure"));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("credential")).unwrap(),
        "old"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_upsert_preserves_access_policy() {
    let (dir, executable) = mock_security(
        r#"
[ "$1" = 'add-generic-password' ] || exit 2
shift
seen_update=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        -A|-T) exit 3 ;;
        -U) seen_update=yes; shift ;;
        -s|-a) shift; shift ;;
        -w) shift; printf '%s' "$1" > "${0%/*}/credential"; shift ;;
        *) exit 4 ;;
    esac
done
[ "$seen_update" = yes ]
"#,
    );
    for payload in ["first", "second"] {
        let value = encode_system_secret(payload);
        write_keychain_value(&value, executable.as_os_str(), Duration::from_secs(2)).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("credential")).unwrap(),
            value
        );
        assert!(value.starts_with("go-keyring-base64:"));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_timeout_prevents_late_overwrite() {
    let (dir, executable) = mock_security("/bin/sleep 0.5\nprintf late > \"${0%/*}/credential\"\n");
    let error = write_keychain_value("new", executable.as_os_str(), Duration::from_millis(100))
        .unwrap_err();
    assert!(error.contains("timed out"));
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("credential")).unwrap(),
        "old"
    );
}
