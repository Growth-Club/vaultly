//! Shared helpers for vaultly-core unit tests.

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// A temporary store directory that is deleted when the test ends, even on
/// panic. Derefs to its `PathBuf`, so tests keep using `dir.join(..)` and
/// `dir.clone()` (which yields a `PathBuf`) as before.
pub(crate) struct TestDir {
    _guard: tempfile::TempDir,
    path: PathBuf,
}

impl Deref for TestDir {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.path
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

pub(crate) fn test_dir(prefix: &str) -> TestDir {
    let guard = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("create temp dir");
    let path = guard.path().to_path_buf();
    TestDir {
        _guard: guard,
        path,
    }
}
