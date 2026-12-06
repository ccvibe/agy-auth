// HOME isolates dirs::home_dir on Unix. Windows uses Known Folders, so do not
// run subprocess storage tests there against a real user profile.
#![cfg(unix)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const AICODE: &str = "openid https://www.googleapis.com/auth/aicode";

fn command(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agy-auth"));
    command.env("HOME", home).env("USERPROFILE", home);
    command
}

#[test]
fn missing_account_exits_unsuccessfully_without_touching_credentials() {
    let home = tempfile::tempdir().unwrap();
    let output = command(home.path())
        .args(["switch", "missing@example.com"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("No registered accounts"));
    assert!(!home.path().join(".gemini").exists());
}

fn write_script(path: &Path, script: &str) {
    std::fs::write(path, script).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

struct Fixture {
    home: tempfile::TempDir,
    bin: PathBuf,
}

impl Fixture {
    /// Two registered accounts, `previous` active, an initialized agy session, and
    /// mock `security` / `secret-tool` / `ps` that never reach the real system.
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join("mock-bin");
        std::fs::create_dir(&bin).unwrap();
        // PATH contains only fixtures: neither security nor secret-tool can
        // resolve to the real credential utility, even if a mock is missing.
        write_script(
            &bin.join("security"),
            r#"#!/bin/sh
dir="${0%/*}"
case "$1" in
    find-generic-password)
        [ -f "$dir/keychain" ] || { echo 'The specified item could not be found in the keychain.' >&2; exit 44; }
        /bin/cat "$dir/keychain" ;;
    add-generic-password)
        while [ "$#" -gt 0 ]; do
            if [ "$1" = "-w" ]; then shift; printf '%s' "$1" > "$dir/keychain"; fi
            shift
        done ;;
    *) exit 2 ;;
esac
"#,
        );
        write_script(
            &bin.join("secret-tool"),
            r#"#!/bin/sh
dir="${0%/*}"
case "$1" in
    lookup) [ -f "$dir/keychain" ] || exit 1; /bin/cat "$dir/keychain" ;;
    store) /bin/cat > "$dir/keychain" ;;
    *) exit 2 ;;
esac
"#,
        );
        write_script(
            &bin.join("ps"),
            "#!/bin/sh\n[ -f \"${0%/*}/ps-output\" ] && /bin/cat \"${0%/*}/ps-output\"\nexit 0\n",
        );
        let fixture = Self { home, bin };
        fixture.add_account(
            "previous",
            "previous@example.com",
            "previous-refresh",
            Some(AICODE),
        );
        fixture.add_account(
            "target",
            "target@example.com",
            "fixture-refresh",
            Some(AICODE),
        );
        fixture.set_active("previous");
        std::fs::create_dir_all(fixture.path(".gemini/antigravity-cli")).unwrap();
        fixture
    }

    fn add_account(&self, id: &str, email: &str, refresh: &str, scopes: Option<&str>) {
        let store = self.path(".agy_auth");
        std::fs::create_dir_all(store.join("accounts")).unwrap();
        let mut token = json!({
            "access_token": format!("{id}-access"), "refresh_token": refresh,
            "expires_in": 3600, "expiry_timestamp": now() + 3600, "token_type": "Bearer",
            "email": email, "id_token": format!("{id}-id"), "session_id": format!("{id}-session")
        });
        if let Some(scopes) = scopes {
            token["granted_scopes"] = json!(scopes);
        }
        let account = json!({
            "id": id, "email": email, "name": null, "token": token,
            "quota": null, "created_at": now(), "last_used": now()
        });
        std::fs::write(
            store.join(format!("accounts/{id}.json")),
            account.to_string(),
        )
        .unwrap();
        let index_path = store.join("accounts.json");
        let mut index = if index_path.exists() {
            self.json(".agy_auth/accounts.json")
        } else {
            json!({"version": "2.0", "current_account_id": null, "accounts": []})
        };
        index["accounts"].as_array_mut().unwrap().push(json!({
            "id": id, "email": email, "name": null, "created_at": now(), "last_used": now()
        }));
        std::fs::write(index_path, index.to_string()).unwrap();
    }

    fn set_active(&self, id: &str) {
        let mut index = self.json(".agy_auth/accounts.json");
        index["current_account_id"] = json!(id);
        std::fs::write(self.path(".agy_auth/accounts.json"), index.to_string()).unwrap();
    }

    fn path(&self, path: &str) -> PathBuf {
        self.home.path().join(path)
    }
    fn json(&self, path: &str) -> Value {
        serde_json::from_slice(&std::fs::read(self.path(path)).unwrap()).unwrap()
    }
    fn run(&self, args: &[&str]) -> Output {
        command(self.home.path())
            .env("PATH", &self.bin)
            .args(args)
            .output()
            .unwrap()
    }
    fn switch(&self) -> Output {
        self.run(&["switch", "target@example.com"])
    }
    fn assert_active(&self, expected: &str) {
        assert_eq!(
            self.json(".agy_auth/accounts.json")["current_account_id"],
            expected
        );
    }

    /// Store a credential in the mock system store, encoded like the real platform.
    fn set_keychain(&self, payload: &Value) {
        let raw = payload.to_string();
        let value = if cfg!(target_os = "macos") {
            format!("go-keyring-base64:{}", STANDARD.encode(raw))
        } else {
            raw
        };
        std::fs::write(self.bin.join("keychain"), value).unwrap();
    }
    fn keychain(&self) -> Option<Value> {
        let raw = std::fs::read_to_string(self.bin.join("keychain")).ok()?;
        let json = match raw.strip_prefix("go-keyring-base64:") {
            Some(encoded) => String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap(),
            None => raw,
        };
        Some(serde_json::from_str(&json).unwrap())
    }
    fn running_agy(&self) {
        let uid = Command::new("id").arg("-u").output().unwrap().stdout;
        let uid = String::from_utf8(uid).unwrap();
        std::fs::write(
            self.bin.join("ps-output"),
            format!("{} 4242 agy\n0 1 launchd\n", uid.trim()),
        )
        .unwrap();
    }
    fn stderr(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }
    fn assert_no_secrets(output: &Output) {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for secret in [
            "fixture-refresh",
            "previous-refresh",
            "target-access",
            "target-id",
        ] {
            assert!(!text.contains(secret), "output leaked {secret}: {text}");
        }
    }
}

fn previous_credential() -> Value {
    json!({"token": {"refresh_token": "previous-refresh"}, "auth_method": "consumer"})
}

#[test]
fn successful_switch_synchronizes_every_store_before_marking_active() {
    let fixture = Fixture::new();
    fixture.set_keychain(&previous_credential());
    std::fs::write(
        fixture.path(".gemini/google_accounts.json"),
        json!({"active":"previous@example.com", "old":["TARGET@example.com"], "extra":true})
            .to_string(),
    )
    .unwrap();
    std::fs::write(fixture.path(".gemini/oauth_creds.json"), "unrelated").unwrap();
    let output = fixture.switch();
    assert!(output.status.success(), "{}", Fixture::stderr(&output));
    Fixture::assert_no_secrets(&output);
    fixture.assert_active("target");
    let fallback = fixture.json(".gemini/jetski-standalone-oauth-token");
    assert_eq!(fallback["id_token"], "target-id");
    assert_eq!(fallback["id_token_email"], "target@example.com");
    assert_eq!(fallback["token"]["refresh_token"], "fixture-refresh");
    assert_eq!(fixture.keychain().unwrap(), fallback);
    assert_eq!(
        fallback,
        fixture.json(".gemini/antigravity-cli/antigravity-oauth-token")
    );
    assert_eq!(
        fixture.json(".gemini/google_accounts.json"),
        json!({"active":"target@example.com", "old":["previous@example.com"], "extra":true})
    );
    assert_eq!(
        fixture.json(".agy_auth/accounts/target.json")["token"]["session_id"],
        "target-session"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path(".gemini/oauth_creds.json")).unwrap(),
        "unrelated"
    );
    for (path, mode) in [
        (".agy_auth", 0o700),
        (".agy_auth/accounts", 0o700),
        (".agy_auth/accounts.json", 0o600),
        (".agy_auth/accounts/target.json", 0o600),
        (".gemini/jetski-standalone-oauth-token", 0o600),
        (".gemini/antigravity-cli/antigravity-oauth-token", 0o600),
    ] {
        let actual = std::fs::metadata(fixture.path(path))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(actual & 0o777, mode, "{path}");
    }
}

#[test]
fn running_agy_blocks_switch_unless_forced() {
    let fixture = Fixture::new();
    fixture.set_keychain(&previous_credential());
    fixture.running_agy();
    let output = fixture.switch();
    assert!(!output.status.success());
    let error = Fixture::stderr(&output);
    assert!(error.contains("1 agy (pid 4242)"), "{error}");
    assert!(error.contains("Nothing was changed"));
    fixture.assert_active("previous");
    assert_eq!(fixture.keychain().unwrap(), previous_credential());
    assert!(!fixture
        .path(".gemini/jetski-standalone-oauth-token")
        .exists());

    let output = fixture.run(&["switch", "target@example.com", "--force"]);
    assert!(output.status.success(), "{}", Fixture::stderr(&output));
    assert!(Fixture::stderr(&output).contains("Switching while clients are running"));
    fixture.assert_active("target");
}

#[test]
fn account_without_aicode_scope_is_not_switched_unless_forced() {
    let fixture = Fixture::new();
    fixture.add_account(
        "legacy",
        "legacy@example.com",
        "legacy-refresh",
        Some("openid email"),
    );
    fixture.set_keychain(&previous_credential());
    let output = fixture.run(&["switch", "legacy@example.com"]);
    assert!(!output.status.success());
    let error = Fixture::stderr(&output);
    assert!(error.contains("without the aicode scope"), "{error}");
    assert!(error.contains("agy-auth add"));
    fixture.assert_active("previous");
    assert_eq!(fixture.keychain().unwrap(), previous_credential());

    let list = fixture.run(&["list"]);
    assert!(String::from_utf8_lossy(&list.stdout).contains("MISSING"));

    let output = fixture.run(&["switch", "legacy@example.com", "--force"]);
    assert!(output.status.success(), "{}", Fixture::stderr(&output));
    fixture.assert_active("legacy");
}

#[test]
fn late_failure_rolls_back_every_store_and_keeps_previous_account_active() {
    let fixture = Fixture::new();
    fixture.set_keychain(&previous_credential());
    let fallback = fixture.path(".gemini/jetski-standalone-oauth-token");
    let session = fixture.path(".gemini/antigravity-cli/antigravity-oauth-token");
    std::fs::write(&fallback, "old-fallback").unwrap();
    std::fs::write(&session, "old-session").unwrap();
    // The session file stays readable (preflight passes) but cannot be replaced.
    let cli_dir = fixture.path(".gemini/antigravity-cli");
    std::fs::set_permissions(&cli_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let output = fixture.switch();
    std::fs::set_permissions(&cli_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(!output.status.success());
    Fixture::assert_no_secrets(&output);
    assert!(Fixture::stderr(&output).contains("rolled back"));
    fixture.assert_active("previous");
    assert_eq!(fixture.keychain().unwrap(), previous_credential());
    assert_eq!(std::fs::read_to_string(&fallback).unwrap(), "old-fallback");
    assert_eq!(std::fs::read_to_string(&session).unwrap(), "old-session");
    assert!(!fixture.path(".gemini/google_accounts.json").exists());
}

#[test]
fn damaged_google_cache_aborts_before_any_credential_changes() {
    let fixture = Fixture::new();
    fixture.set_keychain(&previous_credential());
    std::fs::write(fixture.path(".gemini/google_accounts.json"), "broken").unwrap();
    let output = fixture.switch();
    assert!(!output.status.success());
    assert!(Fixture::stderr(&output).contains("Nothing was changed"));
    fixture.assert_active("previous");
    assert_eq!(
        std::fs::read_to_string(fixture.path(".gemini/google_accounts.json")).unwrap(),
        "broken"
    );
    assert_eq!(fixture.keychain().unwrap(), previous_credential());
    assert!(!fixture
        .path(".gemini/jetski-standalone-oauth-token")
        .exists());
}

#[test]
fn clean_clears_only_expired_access_tokens() {
    let fixture = Fixture::new();
    let path = fixture.path(".agy_auth/accounts/previous.json");
    let mut account = fixture.json(".agy_auth/accounts/previous.json");
    account["token"]["expiry_timestamp"] = json!(now() - 60);
    std::fs::write(&path, account.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let output = fixture.run(&["clean"]);
    assert!(output.status.success(), "{}", Fixture::stderr(&output));
    Fixture::assert_no_secrets(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("previous@example.com"));
    let cleaned = fixture.json(".agy_auth/accounts/previous.json");
    assert_eq!(cleaned["token"]["access_token"], "");
    assert_eq!(cleaned["token"]["refresh_token"], "previous-refresh");
    assert_eq!(cleaned["token"]["id_token"], "previous-id");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let untouched = fixture.json(".agy_auth/accounts/target.json");
    assert_eq!(untouched["token"]["access_token"], "target-access");

    let again = fixture.run(&["clean"]);
    assert!(String::from_utf8_lossy(&again.stdout).contains("No expired access tokens"));
}

#[test]
fn current_reports_stores_that_drifted_from_the_active_account() {
    let fixture = Fixture::new();
    let output = fixture.switch();
    assert!(output.status.success(), "{}", Fixture::stderr(&output));
    // A running agy session writes its own account back (agy 1.5 session format).
    let foreign = json!({
        "token": {"refresh_token": "previous-refresh", "expires_in": 3599},
        "auth_method": "consumer",
        "id_token_email": "previous@example.com"
    });
    fixture.set_keychain(&foreign);
    std::fs::write(
        fixture.path(".gemini/antigravity-cli/antigravity-oauth-token"),
        foreign.to_string(),
    )
    .unwrap();

    let output = fixture.run(&["current"]);
    assert!(output.status.success());
    Fixture::assert_no_secrets(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("✓ Desktop fallback file"), "{stdout}");
    assert!(stdout.contains("✗ System credential"), "{stdout}");
    assert!(stdout.contains("✗ agy CLI session"), "{stdout}");
    assert!(stdout.contains("previous@example.com"));
    assert!(Fixture::stderr(&output).contains("do not hold the active account"));
}
