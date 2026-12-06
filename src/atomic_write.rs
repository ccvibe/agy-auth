//! Private, atomic credential writes. See THIRD_PARTY_NOTICES.md for upstream context.

use std::io::Write;
use std::path::{Path, PathBuf};

pub fn write_private(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Missing credential parent directory")?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create {}: {}", parent.display(), e))?;
    // Same-directory replacement; NamedTempFile starts with mode 0600 on Unix.
    // Do not create backups of refresh tokens, and clean up on every failure path.
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
        format!(
            "Failed to create private file in {}: {}",
            parent.display(),
            e
        )
    })?;
    temporary
        .write_all(content)
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
    temporary
        .persist(path)
        .map_err(|e| format!("Failed to replace {}: {}", path.display(), e.error))?;
    Ok(())
}

/// In-memory copy of a file taken before a multi-store update, used for rollback.
/// Never written to disk, so no credential backups are left behind.
pub struct FileSnapshot {
    path: PathBuf,
    original: Option<Vec<u8>>,
}

impl FileSnapshot {
    /// Reading every target up front also rejects unreadable targets (for example a
    /// directory in place of a file) before anything is changed.
    pub fn capture(path: &Path) -> Result<Self, String> {
        let original = match std::fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("Failed to read {}: {}", path.display(), error)),
        };
        Ok(Self {
            path: path.to_path_buf(),
            original,
        })
    }

    pub fn restore(&self) -> Result<(), String> {
        match &self.original {
            Some(bytes) => write_private(&self.path, bytes),
            None => match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(format!(
                    "Failed to remove {}: {}",
                    self.path.display(),
                    error
                )),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_replaces_private_files_without_backups() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/account.json");
        write_private(&path, b"old-secret").unwrap();
        write_private(&path, b"new-secret").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new-secret");
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn replacement_failure_cleans_up_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("blocked");
        std::fs::create_dir(&path).unwrap();
        let error = write_private(&path, b"fixture-secret").unwrap_err();
        assert!(!error.contains("fixture-secret"));
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn snapshots_restore_previous_content_or_absence() {
        let directory = tempfile::tempdir().unwrap();
        let existing = directory.path().join("existing");
        let missing = directory.path().join("missing");
        std::fs::write(&existing, "old").unwrap();
        let snapshots = [
            FileSnapshot::capture(&existing).unwrap(),
            FileSnapshot::capture(&missing).unwrap(),
        ];
        write_private(&existing, b"new").unwrap();
        write_private(&missing, b"new").unwrap();
        for snapshot in &snapshots {
            snapshot.restore().unwrap();
        }
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "old");
        assert!(!missing.exists());
        assert!(FileSnapshot::capture(directory.path()).is_err());
    }
}
