//! The copy of the state files taken before a schema upgrade.

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use super::{LOCK_SUFFIX, StateError, create_private_dir, io_error, write_atomic};

/// Copies the top-level state files of `dir` to `pre-migration-<schema>-<ts>/`.
///
/// An upgrade whose write failed is retried at every start; a backup of this schema that
/// already holds exactly these files is reused, so a retry adds no directory.
///
/// # Errors
///
/// [`StateError::Io`].
pub(super) fn before_migration(dir: &Path, schema: u32) -> Result<(), StateError> {
    let files = top_level_files(dir)?;
    let prefix = format!("pre-migration-{schema}-");
    let listing = fs::read_dir(dir).map_err(|error| io_error(dir, error))?;
    for listed in listing {
        let entry = listed.map_err(|error| io_error(dir, error))?;
        if entry.file_name().to_string_lossy().starts_with(&prefix)
            && holds_exactly(&entry.path(), &files)
        {
            return Ok(());
        }
    }
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis());
    let backup = dir.join(format!("{prefix}{millis}"));
    create_private_dir(&backup)?;
    for (name, bytes) in &files {
        write_atomic(&backup, name, bytes)?;
    }
    Ok(())
}

/// Whether `backup` holds each of `files` with the same bytes.
fn holds_exactly(backup: &Path, files: &[(String, Vec<u8>)]) -> bool {
    files
        .iter()
        .all(|(name, bytes)| fs::read(backup.join(name)).is_ok_and(|held| held == *bytes))
}

/// Name and bytes of every regular, non-hidden, non-lock file directly in `dir`.
///
/// # Errors
///
/// [`StateError::Io`].
fn top_level_files(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, StateError> {
    let mut files = Vec::new();
    let entries = fs::read_dir(dir).map_err(|error| io_error(dir, error))?;
    for listed in entries {
        let entry = listed.map_err(|error| io_error(dir, error))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let file_type = entry
            .file_type()
            .map_err(|error| io_error(&entry.path(), error))?;
        if file_type.is_dir()
            || file_type.is_symlink()
            || name.starts_with('.')
            || name.ends_with(LOCK_SUFFIX)
        {
            continue;
        }
        let bytes = fs::read(entry.path()).map_err(|error| io_error(&entry.path(), error))?;
        files.push((name.to_owned(), bytes));
    }
    Ok(files)
}
