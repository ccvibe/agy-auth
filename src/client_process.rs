//! Detect running Antigravity clients before switching accounts.
//!
//! A running agy session (or IDE) keeps its OAuth token in memory and writes it back
//! to the system credential store when it refreshes, silently undoing a switch.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningClient {
    pub pid: u32,
    pub name: &'static str,
}

/// Running clients owned by the current user.
pub fn running_clients() -> Result<Vec<RunningClient>, String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::process::Command;
        let output = super::process_timeout::output_with_timeout(
            Command::new("ps").args(["-A", "-o", "uid=", "-o", "pid=", "-o", "comm="]),
            std::time::Duration::from_secs(5),
        )
        .map_err(|e| format!("Failed to run ps: {}", e))?;
        if !output.status.success() {
            return Err(format!(
                "ps failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        Ok(parse_ps(&String::from_utf8_lossy(&output.stdout), uid))
    }

    #[cfg(target_os = "windows")]
    {
        let output = std::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
            .map_err(|e| format!("Failed to run tasklist: {}", e))?;
        if !output.status.success() {
            return Err("tasklist failed".to_string());
        }
        Ok(parse_tasklist(&String::from_utf8_lossy(&output.stdout)))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Ok(Vec::new())
    }
}

/// Classify an executable path or image name.
fn client_name(command: &str) -> Option<&'static str> {
    let lower = command.trim().to_ascii_lowercase().replace('\\', "/");
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if base == "agy" || base == "agy.exe" {
        return Some("agy");
    }
    if lower.contains("helper") || lower.contains("crashpad") {
        return None;
    }
    // macOS bundles ("Antigravity Tools.app" is an unrelated third-party app).
    if lower.contains("/antigravity.app/contents/macos/")
        || lower.contains("/antigravity ide.app/contents/macos/")
    {
        return Some("Antigravity IDE");
    }
    if matches!(
        base,
        "antigravity" | "antigravity-ide" | "antigravity.exe" | "antigravity ide.exe"
    ) {
        return Some("Antigravity IDE");
    }
    None
}

/// Parse `ps -A -o uid= -o pid= -o comm=`; the command may contain spaces.
#[cfg(any(test, target_os = "macos", target_os = "linux"))]
fn parse_ps(output: &str, uid: u32) -> Vec<RunningClient> {
    let own_pid = std::process::id();
    output
        .lines()
        .filter_map(|line| {
            let (owner, rest) = line.trim_start().split_once(char::is_whitespace)?;
            let (pid, command) = rest.trim_start().split_once(char::is_whitespace)?;
            let pid = pid.parse().ok()?;
            if owner.parse::<u32>().ok()? != uid || pid == own_pid {
                return None;
            }
            Some(RunningClient {
                pid,
                name: client_name(command)?,
            })
        })
        .collect()
}

/// Parse `tasklist /FO CSV /NH`: `"image","pid",...`.
#[cfg(any(test, target_os = "windows"))]
fn parse_tasklist(output: &str) -> Vec<RunningClient> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().trim_matches('"').split("\",\"");
            let image = fields.next()?;
            let pid = fields.next()?.parse().ok()?;
            Some(RunningClient {
                pid,
                name: client_name(image)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_output_matches_only_own_clients() {
        let output = "\
  501   100 agy
  501   101 /Users/me/.local/bin/agy
    0   102 agy
  501   103 /Applications/Antigravity.app/Contents/MacOS/Electron
  501   104 /Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper (Renderer).app/Contents/MacOS/Antigravity Helper (Renderer)
  501   105 /Applications/Antigravity IDE.app/Contents/MacOS/Antigravity IDE
  501   106 /Applications/Antigravity Tools.app/Contents/MacOS/Antigravity Tools
  501   107 /usr/bin/agy-auth
  501   108 /opt/Antigravity/antigravity
  501   109 chrome_crashpad_handler
garbage line
";
        let pids: Vec<_> = parse_ps(output, 501)
            .into_iter()
            .map(|client| (client.pid, client.name))
            .collect();
        assert_eq!(
            pids,
            [
                (100, "agy"),
                (101, "agy"),
                (103, "Antigravity IDE"),
                (105, "Antigravity IDE"),
                (108, "Antigravity IDE"),
            ]
        );
    }

    #[test]
    fn tasklist_output_is_parsed() {
        let output = "\"agy.exe\",\"10\",\"Console\",\"1\",\"1 K\"\r\n\
                      \"Antigravity.exe\",\"11\",\"Console\",\"1\",\"1 K\"\r\n\
                      \"explorer.exe\",\"12\",\"Console\",\"1\",\"1 K\"\r\n";
        let pids: Vec<_> = parse_tasklist(output)
            .into_iter()
            .map(|client| client.pid)
            .collect();
        assert_eq!(pids, [10, 11]);
    }
}
