//! Where a capture is written: the directories it creates are owner-only on Unix, and a
//! capture that exists already is found before anything is read.

use std::{fs, io, path::Path};

use super::directory_name;

/// Fails when `root` already holds the capture directory of `hw_id` and `title`, so a run
/// that could not write its capture never reads the router.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when that path exists (whatever it is); other I/O errors
/// from inspecting it.
#[inline]
pub fn ensure_free(root: &Path, hw_id: &str, title: &str) -> io::Result<()> {
    match fs::symlink_metadata(root.join(directory_name(hw_id, title))) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the capture directory exists already; use another --out",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Creates `path` and every missing parent, each owner-only (mode 0700 on Unix); a directory
/// that exists is left as it is.
///
/// # Errors
///
/// I/O errors from creating a directory.
pub(super) fn create_all(path: &Path) -> io::Result<()> {
    builder(true).create(path)
}

/// Creates the new directory `path`, owner-only (mode 0700 on Unix).
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when it exists; other I/O errors from creating it.
pub(super) fn create_new(path: &Path) -> io::Result<()> {
    builder(false).create(path)
}

/// A directory builder that makes owner-only directories.
fn builder(recursive: bool) -> fs::DirBuilder {
    let mut builder = fs::DirBuilder::new();
    let _: &mut fs::DirBuilder = builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let _: &mut fs::DirBuilder = builder.mode(0o700);
    }
    builder
}
