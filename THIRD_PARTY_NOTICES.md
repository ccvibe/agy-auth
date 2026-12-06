# Upstream reference and attribution

This project's Antigravity compatibility update adapts behavior and selected
implementation/test patterns from **Cockpit Tools**, by **jlcodes99 and
contributors**:

- Repository: https://github.com/jlcodes99/cockpit-tools
- Reviewed revision: `02498ace91832248f0c6d43f6ea3894a2514aed7` (v1.3.80)
- Upstream license: **CC BY-NC-SA 4.0**
  - License: https://creativecommons.org/licenses/by-nc-sa/4.0/
  - Legal text: https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode
  - Upstream notice: https://github.com/jlcodes99/cockpit-tools/blob/02498ace91832248f0c6d43f6ea3894a2514aed7/README.md#许可证

## Referenced source files

At the revision above:

- `src-tauri/src/modules/antigravity_credential.rs`
- `src-tauri/src/modules/antigravity_credential_tests.rs`
- `src-tauri/src/modules/process_timeout.rs`
- `src-tauri/src/modules/atomic_write.rs`
- `src-tauri/src/modules/oauth_tests.rs`
- `crates/cockpit-core/src/modules/oauth.rs`
- `crates/cockpit-core/src/models/token.rs`

## Local adaptations

Adapted portions of `src/credential.rs`, `src/credential_tests.rs`,
`src/process_timeout.rs`, `src/oauth.rs`, and `src/oauth_tests.rs` are shared under
**CC BY-NC-SA 4.0**. Attribution and the upstream license conditions must be
retained when distributing those portions or their adaptations. This notice does
not relicense unrelated pre-existing code and does not grant commercial rights.

Local changes remove desktop/Tauri dependencies, retain Linux Secret Service and
OAuth environment-variable overrides, use `tempfile` for private atomic writes,
synchronize initialized agy sessions, preserve imported OAuth metadata and session
IDs, redact OAuth error bodies, and add CLI-specific regression tests. No upstream
UI, account data, or runtime services are bundled.

For data compatibility only, the `granted_scopes` token field and the
`antigravity.authSync` SecretStorage key name match Cockpit Tools v1.5.9. No
v1.5.9 source code was copied, and this project is not rebased onto v1.5.9.
Running-client detection, switch rollback, scope checks and `current` store
verification are independent implementations.

CC BY-NC-SA requires attribution, non-commercial use, and ShareAlike for adapted
material. Commercial use requires appropriate separate permission from the rights
holder. This project is not endorsed by Cockpit Tools or its contributors.
