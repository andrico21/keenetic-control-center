//! Every code path that reads a router's saved configuration is tested on a real-shape file.
//!
//! The shape is what a real router sends: CRLF endings, six header lines, a checksum over
//! the raw body. `saved_readers.txt` lists each production source that reads one, with the
//! test that runs it on such a file.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::collections::BTreeSet;
    use core::error::Error;
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    /// The result of a test or of a helper of one.
    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    /// The table: its rows and the reasons of the sources that read nothing themselves.
    const TABLE: &str = include_str!("saved_readers.txt");

    /// What makes a source a reader of the saved configuration.
    const READS: [&str; 3] = [
        "ConfigKind::Startup",
        "SourceConfig::read(",
        "SourceConfig::from_bytes(",
    ];

    /// What a test file uses to run on a file in the router's shape: the shape's builder,
    /// or a fake router, which sends that shape.
    const SHAPES: [&str; 6] = [
        "saved_config",
        "FakeRouter",
        "Fixture",
        "Lab::",
        "Pair::",
        "Bench",
    ];

    /// The `crates` directory of the workspace.
    fn crates() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    /// Every `.rs` file below `directory`.
    fn sources(directory: &Path, found: &mut Vec<PathBuf>) -> TestResult {
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                sources(&path, found)?;
                continue;
            }
            if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
        Ok(())
    }

    /// The production sources that read a saved configuration, below `crates/`.
    fn readers() -> TestResult<BTreeSet<String>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(crates())? {
            let source = entry?.path().join("src");
            if source.is_dir() {
                sources(&source, &mut files)?;
            }
        }
        let mut found = BTreeSet::new();
        for file in files {
            let name = file
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            let text = fs::read_to_string(&file)?;
            let production = text.split("#[cfg(test)]").next().unwrap_or_default();
            if READS.iter().any(|read| production.contains(read)) {
                let relative = file
                    .strip_prefix(crates())?
                    .to_string_lossy()
                    .replace('\\', "/");
                let _: bool = found.insert(relative);
            }
        }
        Ok(found)
    }

    /// Whether a function `name` exists in a file of `crate_name`'s tests or sources that
    /// also uses one of the [`SHAPES`].
    fn runs_on_the_shape(crate_name: &str, name: &str) -> TestResult<bool> {
        let mut files = Vec::new();
        for part in ["tests", "src"] {
            let directory = crates().join(crate_name).join(part);
            if directory.is_dir() {
                sources(&directory, &mut files)?;
            }
        }
        let signature = format!("fn {name}(");
        for file in files {
            let text = fs::read_to_string(&file)?;
            if text.contains(&signature) && SHAPES.iter().any(|shape| text.contains(shape)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Todo 42: every source that reads a saved configuration has a row, every row names a
    /// source that reads one, and every named test exists and runs on the router's shape.
    #[test]
    fn every_reader_of_the_saved_configuration_is_tested_on_the_real_shape() -> TestResult {
        let mut listed = BTreeSet::new();
        let mut broken = Vec::new();
        for line in TABLE.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(" | ").map(str::trim).collect();
            match fields.as_slice() {
                [path, reason] if reason.starts_with("not a reader: ") => {
                    let _: bool = listed.insert((*path).to_owned());
                }
                [path, crate_name, test] => {
                    let _: bool = listed.insert((*path).to_owned());
                    if !runs_on_the_shape(crate_name, test)? {
                        broken.push(format!(
                            "{path}: no test {test} on the shape in {crate_name}"
                        ));
                    }
                }
                _ => broken.push(format!("not a row: {line}")),
            }
        }
        let found = readers()?;
        let missing: Vec<&String> = found.difference(&listed).collect();
        let stale: Vec<&String> = listed.difference(&found).collect();
        assert!(missing.is_empty(), "readers without a row: {missing:?}");
        assert!(
            stale.is_empty(),
            "rows of sources that read nothing: {stale:?}"
        );
        assert!(broken.is_empty(), "{broken:?}");
        Ok(())
    }
}
