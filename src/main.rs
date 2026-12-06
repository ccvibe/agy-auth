mod atomic_write;
mod client_process;
mod client_state;
mod credential;
mod google_accounts;
mod ide_db;
mod import;
mod models;
mod oauth;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod process_timeout;
mod protobuf;
mod storage;

use clap::{Parser, Subcommand};
use colored::*;
use models::{Account, TokenData};
use std::path::PathBuf;
use std::process::Command;
use tabled::{Table, Tabled};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser)]
#[command(name = "agy-auth")]
#[command(author, version, about = "AGY CLI Multi-Account Management Tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List all Antigravity/AGY accounts
    #[command(alias = "ls")]
    List,

    /// Add a new account (using interactive browser login or refresh token)
    #[command(alias = "login")]
    Add {
        /// Optional: Google OAuth refresh token, or `-` to read it from standard input.
        /// If not provided, starts interactive browser login.
        refresh_token: Option<String>,
    },

    /// Import accounts from local Antigravity credentials or a JSON file
    Import {
        /// Path to a JSON file to import (cockpit/agy-auth export formats supported)
        path: Option<PathBuf>,

        /// Import the currently logged-in Antigravity / AGY account from this machine
        #[arg(long, short = 'l', conflicts_with = "path")]
        local: bool,
    },

    /// Switch active account
    #[command(alias = "use")]
    Switch {
        /// The account ID or Email to switch to
        account: Option<String>,

        /// Switch even if agy / Antigravity is running or the account lacks the aicode scope
        #[arg(long)]
        force: bool,
    },

    /// Show the currently active account details
    #[command(alias = "whoami")]
    Current,

    /// Delete an account from the local registry
    #[command(alias = "remove")]
    Delete {
        /// The account ID or Email to delete
        account: String,
    },

    /// Clear expired access tokens from the local registry (refresh tokens are kept)
    #[command(alias = "prune")]
    Clean,
}

#[derive(Tabled)]
struct AccountDisplay {
    #[tabled(rename = "Active")]
    active: String,
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "Email")]
    email: String,
    #[tabled(rename = "Name")]
    name: String,
    #[tabled(rename = "Tags")]
    tags: String,
    #[tabled(rename = "aicode")]
    aicode: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Propagate failures so scripts do not mistake a partial switch for success.
    match cli.command {
        Commands::List => list_accounts().await,
        Commands::Add { refresh_token } => add_account(refresh_token).await,
        Commands::Import { path, local } => import_accounts(path, local).await,
        Commands::Switch { account, force } => switch_account(account.as_deref(), force).await,
        Commands::Current => show_current_account().await,
        Commands::Delete { account } => delete_account(&account).await,
        Commands::Clean => clean_accounts(),
    }
}

async fn import_accounts(path: Option<PathBuf>, local: bool) -> anyhow::Result<()> {
    enum ImportMode {
        Local,
        Json(PathBuf),
    }

    let mode = if local {
        ImportMode::Local
    } else if let Some(path) = path {
        ImportMode::Json(path)
    } else {
        use dialoguer::{theme::ColorfulTheme, Select};

        let items = [
            "Local Antigravity / AGY account (system keychain, CLI token, or IDE DB)",
            "JSON file",
        ];
        let selection = Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Select import source")
            .default(0)
            .items(&items)
            .interact_opt()
            .map_err(|e| anyhow::anyhow!("Failed to read selection: {}", e))?;

        match selection {
            Some(0) => ImportMode::Local,
            Some(1) => {
                let path: String = dialoguer::Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Path to JSON file")
                    .interact_text()
                    .map_err(|e| anyhow::anyhow!("Failed to read path: {}", e))?;
                ImportMode::Json(PathBuf::from(path.trim()))
            }
            _ => {
                println!("Import cancelled.");
                return Ok(());
            }
        }
    };

    match mode {
        ImportMode::Local => {
            println!("Importing local Antigravity account...");
            let account = import::import_from_local()
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            println!(
                "{} Imported account: {}",
                "Success:".green().bold(),
                account.email.bright_green()
            );
            warn_if_missing_aicode(&account);
            println!(
                "Use `agy-auth switch {}` to make it active.",
                account.email.cyan()
            );
        }
        ImportMode::Json(path) => {
            if !path.exists() {
                return Err(anyhow::anyhow!("JSON file not found: {}", path.display()));
            }
            println!("Importing from JSON: {}", path.display());
            let summary = import::import_from_json_file(&path)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;

            if summary.imported.is_empty() && summary.failed.is_empty() {
                println!("No accounts imported.");
            } else {
                println!(
                    "{} Imported {} account(s).",
                    "Success:".green().bold(),
                    summary.imported.len()
                );
                for acc in &summary.imported {
                    println!("  + {}", acc.email.bright_green());
                }
                for acc in &summary.imported {
                    warn_if_missing_aicode(acc);
                }
            }

            if !summary.failed.is_empty() {
                println!(
                    "{} {} account(s) failed:",
                    "Warning:".yellow().bold(),
                    summary.failed.len()
                );
                for (label, err) in &summary.failed {
                    println!("  - {}: {}", label, err);
                }
            }

            if let Some(first) = summary.imported.first() {
                println!(
                    "Use `agy-auth switch {}` to make an account active.",
                    first.email.cyan()
                );
            }
            // Let scripts notice partial imports; imported accounts are kept.
            anyhow::ensure!(
                summary.failed.is_empty(),
                "{} account(s) failed to import",
                summary.failed.len()
            );
        }
    }

    Ok(())
}

fn aicode_label(account: &Account) -> &'static str {
    match oauth::scope_has_aicode(account.token.granted_scopes.as_deref()) {
        Some(true) => "yes",
        Some(false) => "MISSING",
        None => "?",
    }
}

fn warn_if_missing_aicode(account: &Account) {
    if oauth::scope_has_aicode(account.token.granted_scopes.as_deref()) == Some(false) {
        eprintln!(
            "{} {} was authorized without the aicode scope; agy signs such accounts out. \
             Re-authorize it with `agy-auth add` (browser login) and grant every requested permission.",
            "Warning:".yellow().bold(),
            account.email
        );
    }
}

async fn list_accounts() -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    let current_id = storage::get_current_account_id();

    let display_list: Vec<AccountDisplay> = accounts
        .into_iter()
        .map(|acc| {
            let active = if Some(acc.id.clone()) == current_id {
                "  *  ".green().bold().to_string()
            } else {
                "".to_string()
            };
            let aicode = aicode_label(&acc).to_string();
            AccountDisplay {
                active,
                id: acc.id,
                aicode,
                email: acc.email,
                name: acc.name.unwrap_or_default(),
                tags: acc.tags.join(", "),
            }
        })
        .collect();

    if display_list.is_empty() {
        println!("No AGY accounts registered. Use `agy-auth add` to log in.");
    } else {
        println!("{}", Table::new(display_list));
    }

    Ok(())
}

async fn add_account(refresh_token: Option<String>) -> anyhow::Result<()> {
    let refresh_token = match refresh_token.as_deref() {
        Some("-") => Some(read_refresh_token_from_stdin()?),
        Some(_) => {
            eprintln!(
                "Tip: use `agy-auth add -` and pipe the token in, so it stays out of shell history."
            );
            refresh_token
        }
        None => None,
    };
    println!("Authenticating with Google OAuth...");
    let (token_res, original_refresh) = match refresh_token {
        Some(token) => {
            let response = oauth::refresh_access_token(&token)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to exchange token: {}", e))?;
            (response, token)
        }
        None => {
            // Keep the code-exchange response, including its ID token. Do not
            // immediately refresh again and risk discarding OAuth metadata.
            let response = run_interactive_login().await?;
            let refresh = response
                .refresh_token
                .clone()
                .ok_or_else(|| anyhow::anyhow!("Missing refresh token"))?;
            (response, refresh)
        }
    };
    let user_info = oauth::get_user_info(&token_res.access_token)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to retrieve user info: {}", e))?;

    let token_data = TokenData::new(
        token_res.access_token,
        token_res
            .refresh_token
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(original_refresh),
        token_res.expires_in,
        Some(user_info.email.clone()),
    )
    .with_oauth_metadata(token_res.oauth_client_key, token_res.id_token)
    .with_granted_scopes(token_res.scope);

    let email = user_info.email.clone();
    let display_name = user_info.get_display_name();

    let account = storage::upsert_account(email.clone(), display_name, token_data)
        .map_err(|e| anyhow::anyhow!("Failed to register account: {}", e))?;

    println!("Successfully registered account: {}", email.bright_green());
    warn_if_missing_aicode(&account);
    println!(
        "Use `agy-auth switch {}` to switch to this account.",
        email.cyan()
    );

    Ok(())
}

fn read_refresh_token_from_stdin() -> anyhow::Result<String> {
    use std::io::Read;
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| anyhow::anyhow!("Failed to read refresh token from standard input: {}", e))?;
    let token = input.trim();
    anyhow::ensure!(!token.is_empty(), "No refresh token on standard input");
    Ok(token.to_string())
}

async fn run_interactive_login() -> anyhow::Result<oauth::TokenResponse> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| anyhow::anyhow!("Failed to bind to local port: {}", e))?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://localhost:{}/oauth-callback", port);
    let expected_state = uuid::Uuid::new_v4().to_string();

    let auth_url = oauth::get_auth_url(&redirect_uri, Some(&expected_state));

    println!(
        "{}\n",
        "Please open the following link in your browser to authorize AGY CLI:"
            .bright_blue()
            .bold()
    );
    println!("  {}", auth_url.underline().cyan());
    println!("\nWaiting for browser callback on port {}...", port);

    open_browser(&auth_url);

    let timeout_dur = tokio::time::Duration::from_secs(300);

    tokio::select! {
        res = accept_and_extract_code(listener, &expected_state, port) => {
            let auth_code = res?;
            println!("Authorization code received! Exchanging code...");
            let token_res = oauth::exchange_code(&auth_code, &redirect_uri)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to exchange authorization code: {}", e))?;
            anyhow::ensure!(
                token_res.refresh_token.as_deref().is_some_and(|value| !value.trim().is_empty()),
                "Google did not return a refresh token. Revoke access first or pass a refresh token manually."
            );
            Ok(token_res)
        }
        _ = tokio::time::sleep(timeout_dur) => {
            Err(anyhow::anyhow!("Interactive login timed out after 5 minutes"))
        }
    }
}

async fn accept_and_extract_code(
    listener: tokio::net::TcpListener,
    expected_state: &str,
    port: u16,
) -> anyhow::Result<String> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut buffer = [0u8; 4096];
        let bytes_read = stream.read(&mut buffer).await?;
        let request = String::from_utf8_lossy(&buffer[..bytes_read]);

        let first_line = match request.lines().next() {
            Some(line) => line,
            None => continue,
        };
        let mut parts = first_line.split_whitespace();
        let method = parts.next();
        let target = parts.next();

        if let (Some("GET"), Some(path)) = (method, target) {
            let full_url = format!("http://localhost:{}{}", port, path);
            if let Ok(url) = url::Url::parse(&full_url) {
                if url.path() == "/oauth-callback" {
                    let mut code = None;
                    let mut state = None;
                    let mut error = None;
                    for (key, val) in url.query_pairs() {
                        if key == "code" {
                            code = Some(val.into_owned());
                        } else if key == "state" {
                            state = Some(val.into_owned());
                        } else if key == "error" {
                            error = Some(val.into_owned());
                        }
                    }

                    // The user declined (or Google refused) the consent screen. Only
                    // honour errors that carry our state, so a stray request cannot abort.
                    if let (Some(error), Some(s)) = (&error, &state) {
                        if s == expected_state {
                            let code =
                                if error.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                                    error.as_str()
                                } else {
                                    "unknown_error"
                                };
                            let response = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAuthorization was not granted. You can close this window.";
                            let _ = stream.write_all(response.as_bytes()).await;
                            return Err(anyhow::anyhow!(
                                "Authorization was not granted ({})",
                                code
                            ));
                        }
                    }

                    if let (Some(c), Some(s)) = (code, state) {
                        if s != expected_state {
                            let response = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nState mismatch error.";
                            let _ = stream.write_all(response.as_bytes()).await;
                            return Err(anyhow::anyhow!("OAuth state mismatch"));
                        }

                        let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n\
                        <html>\
                        <body style='font-family: sans-serif; text-align: center; padding: 50px; background: #0d1117; color: #fff;'>\
                            <h1 style='color: #4ade80;'>\u{2705} 授权成功!</h1>\
                            <p>您已成功登录，可以关闭此窗口返回终端。</p>\
                            <script>setTimeout(function() { window.close(); }, 2000);</script>\
                        </body>\
                        </html>";
                        let _ = stream.write_all(html.as_bytes()).await;
                        let _ = stream.flush().await;
                        return Ok(c);
                    }
                }
            }
        }

        let response = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nNot Found";
        let _ = stream.write_all(response.as_bytes()).await;
    }
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/c", "start", url]).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

async fn switch_account(account_ref: Option<&str>, force: bool) -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    if accounts.is_empty() {
        return Err(anyhow::anyhow!(
            "No registered accounts found. Please add an account using `agy-auth add` first."
        ));
    }

    let target = match account_ref {
        Some(r) => accounts
            .into_iter()
            .find(|acc| acc.id == r || acc.email.eq_ignore_ascii_case(r))
            .ok_or_else(|| anyhow::anyhow!("Account not found matching: '{}'", r))?,
        None => {
            use dialoguer::{theme::ColorfulTheme, Select};

            let current_id = storage::get_current_account_id();
            let mut items = Vec::new();
            let mut default_idx = 0;

            for (idx, acc) in accounts.iter().enumerate() {
                let mut label = acc.email.clone();
                if let Some(ref name) = acc.name {
                    if !name.is_empty() {
                        label = format!("{} ({})", label, name);
                    }
                }
                if Some(acc.id.clone()) == current_id {
                    label = format!("{} [Active]", label);
                    default_idx = idx;
                }
                items.push(label);
            }

            let selection = Select::with_theme(&ColorfulTheme::default())
                .with_prompt("Select the account to switch to")
                .default(default_idx)
                .items(&items)
                .interact_opt()
                .map_err(|e| anyhow::anyhow!("Failed to read selection: {}", e))?;

            match selection {
                Some(idx) => accounts.into_iter().nth(idx).unwrap(),
                None => {
                    println!("Switch cancelled.");
                    return Ok(());
                }
            }
        }
    };

    switch_to_account_object(&target, force).await
}

/// Refuse to switch while clients that would write their old account back are running.
fn ensure_no_running_clients(force: bool) -> anyhow::Result<()> {
    let clients = match client_process::running_clients() {
        Ok(clients) => clients,
        Err(e) => {
            eprintln!(
                "{} Could not check for running Antigravity clients: {}",
                "Warning:".yellow().bold(),
                e
            );
            return Ok(());
        }
    };
    if clients.is_empty() {
        return Ok(());
    }
    let mut groups: Vec<(&str, Vec<String>)> = Vec::new();
    for client in &clients {
        match groups.iter_mut().find(|(name, _)| *name == client.name) {
            Some((_, pids)) => pids.push(client.pid.to_string()),
            None => groups.push((client.name, vec![client.pid.to_string()])),
        }
    }
    let summary = groups
        .iter()
        .map(|(name, pids)| format!("{} {} (pid {})", pids.len(), name, pids.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    if force {
        eprintln!(
            "{} Switching while clients are running: {}. They may write their previous \
             account back when their token refreshes; restart them now.",
            "Warning:".yellow().bold(),
            summary
        );
        return Ok(());
    }
    Err(anyhow::anyhow!(
        "Antigravity clients are running: {}.\n\
         A running session writes its previous account back to the system credential when \
         its token refreshes, which silently undoes a switch. Quit them and retry, or pass \
         --force. Nothing was changed.",
        summary
    ))
}

async fn switch_to_account_object(target: &Account, force: bool) -> anyhow::Result<()> {
    ensure_no_running_clients(force)?;

    let mut account = target.clone();
    // Accounts without recorded scopes are refreshed once so aicode can be verified.
    let learn_scopes = account.token.granted_scopes.is_none();
    let fresh_token = oauth::ensure_fresh_token(&account.token, learn_scopes)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to refresh access token: {}", e))?;
    // Metadata and refresh tokens may rotate even when the access token is unchanged.
    account.token = fresh_token;
    storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;

    match oauth::scope_has_aicode(account.token.granted_scopes.as_deref()) {
        Some(true) => {}
        Some(false) if !force => {
            return Err(anyhow::anyhow!(
                "{} was authorized without the aicode scope; agy signs such accounts out. \
                 Re-authorize it with `agy-auth add` (browser login), or pass --force. \
                 Client credentials were not changed.",
                account.email
            ))
        }
        Some(false) => warn_if_missing_aicode(&account),
        None => eprintln!(
            "{} Google did not report the granted scopes for {}; aicode could not be verified.",
            "Warning:".yellow().bold(),
            account.email
        ),
    }

    account.update_last_used();
    storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;

    // Validate google_accounts.json before any credential store is touched.
    let cache_path = google_accounts::cache_path()?;
    let cache_content = google_accounts::render_active_account(&cache_path, &account.email)
        .map_err(|e| anyhow::anyhow!("{:#}. Nothing was changed.", e))?;

    // System credential, desktop fallback, initialized agy session and account cache are
    // switched together; the account is marked active last, and any failure rolls back.
    credential::switch_client_stores(
        &account,
        vec![credential::FileUpdate {
            path: cache_path,
            content: cache_content,
        }],
        || {
            storage::set_current_account_id(&account.id)
                .map_err(|e| format!("Failed to save the active account: {}", e))
        },
    )
    .map_err(|e| anyhow::anyhow!("Failed to switch Antigravity credentials: {}", e))?;

    // The IDE profile is optional for agy; report failures instead of hiding them.
    for db_path in ide_db::existing_ide_db_paths() {
        if let Err(e) = ide_db::inject_account_to_ide_db(&db_path, &account) {
            eprintln!(
                "{} Antigravity IDE state was not updated ({}): {}",
                "Warning:".yellow().bold(),
                db_path.display(),
                e
            );
        }
    }

    println!(
        "{} Switched to AGY account: {}",
        "Success:".green().bold(),
        account.email.bright_green()
    );

    Ok(())
}

async fn show_current_account() -> anyhow::Result<()> {
    let active = match storage::get_current_account_id() {
        Some(id) => Some(storage::load_account(&id).map_err(|e| anyhow::anyhow!(e))?),
        None => None,
    };
    if let Some(account) = &active {
        println!("Currently active AGY account:");
        println!("  {:<10} {}", "Email:".bright_blue(), account.email);
        println!("  {:<10} {}", "ID:".bright_blue(), account.id);
        println!(
            "  {:<10} {}",
            "Name:".bright_blue(),
            account.name.clone().unwrap_or_default()
        );
        println!(
            "  {:<10} {}",
            "Tags:".bright_blue(),
            account.tags.join(", ")
        );
        println!(
            "  {:<10} {}",
            "aicode:".bright_blue(),
            aicode_label(account)
        );
        println!(
            "  {:<10} {}",
            "Created:".bright_blue(),
            chrono::DateTime::from_timestamp(account.created_at, 0)
                .unwrap_or_default()
                .to_rfc3339()
        );
        println!(
            "  {:<10} {}",
            "Last Used:".bright_blue(),
            chrono::DateTime::from_timestamp(account.last_used, 0)
                .unwrap_or_default()
                .to_rfc3339()
        );
    } else {
        println!("No active AGY account selected. Use `agy-auth switch <account_id_or_email>` or `agy-auth add`.");
    }

    // The registry only records the last switch; show what clients will actually use.
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    let expected = active.as_ref().map(|account| account.email.as_str());
    let mut mismatched = Vec::new();
    println!("\nClient credential stores:");
    for report in client_state::inspect(&accounts) {
        let marker = match (report.holder.email(), expected) {
            (_, None) | (None, _) if report.holder == client_state::Holder::Missing => "-",
            (_, None) => " ",
            (Some(email), Some(expected)) if email.eq_ignore_ascii_case(expected) => "✓",
            _ => {
                mismatched.push(report.label);
                "✗"
            }
        };
        println!(
            "  {} {:<22} {}",
            marker,
            report.label,
            report.holder.describe()
        );
    }
    if !mismatched.is_empty() {
        eprintln!(
            "\n{} {} do not hold the active account. A running agy session may have written \
             its own account back. Quit all agy sessions and run `agy-auth switch` again.",
            "Warning:".yellow().bold(),
            mismatched.join(", ")
        );
    }
    Ok(())
}

async fn delete_account(account_ref: &str) -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    let target = accounts
        .into_iter()
        .find(|acc| acc.id == account_ref || acc.email.eq_ignore_ascii_case(account_ref))
        .ok_or_else(|| anyhow::anyhow!("Account not found matching: '{}'", account_ref))?;
    let was_active = storage::get_current_account_id().as_deref() == Some(target.id.as_str());

    // Also clears the active selection when it pointed at this account.
    storage::delete_account(&target.id).map_err(|e| anyhow::anyhow!(e))?;
    println!(
        "{} Deleted account: {}",
        "Success:".green().bold(),
        target.email.bright_green()
    );
    if was_active {
        println!("The active account was deleted. No active account is currently selected.");
        println!(
            "Antigravity clients stay signed in as {} until you switch to another account.",
            target.email
        );
    }

    Ok(())
}

fn clean_accounts() -> anyhow::Result<()> {
    let cleared = storage::clear_expired_access_tokens(chrono::Utc::now().timestamp())
        .map_err(|e| anyhow::anyhow!(e))?;
    if cleared.is_empty() {
        println!("No expired access tokens found.");
        return Ok(());
    }
    println!(
        "{} Cleared expired access tokens for {} account(s); refresh tokens were kept:",
        "Success:".green().bold(),
        cleared.len()
    );
    for account in &cleared {
        println!("  - {}", account.email);
    }
    println!("A fresh access token is fetched the next time an account is switched to.");
    Ok(())
}
