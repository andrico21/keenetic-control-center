//! Paths are parsed once: nothing hostile becomes a router line.

use kcc_domain::{DomainError, storage::path::FilePath};

use crate::support::TestResult;

/// A path is the volume and its names, a trailing slash dropped, and it knows its parts.
#[test]
fn a_path_is_canonical_and_knows_its_parts() -> TestResult {
    let file = FilePath::parse("Media0:/docs/readme.txt/")?;
    assert_eq!(file.as_str(), "Media0:/docs/readme.txt");
    assert_eq!(file.name(), "readme.txt");
    assert_eq!(
        file.parent().map(|parent| parent.to_string()),
        Some("Media0:/docs".to_owned())
    );
    let root = FilePath::parse("Media0:/")?;
    assert_eq!(root.as_str(), "Media0:");
    assert!(root.is_volume());
    assert_eq!(root.parent(), None);
    assert_eq!(root.child("docs")?.as_str(), "Media0:/docs");
    assert!(matches!(
        root.child("a/b"),
        Err(DomainError::InvalidFilePath)
    ));
    Ok(())
}

/// Traversal, empty names, spaces, quotes, separators, control characters, options and
/// oversized paths are refused by the parser.
#[test]
fn hostile_paths_are_refused() {
    let too_long = format!("Media0:/{}", "a".repeat(600));
    let too_deep = format!("Media0:{}", "/a".repeat(13));
    let hostile = [
        "",
        "docs/readme.txt",
        "Media0",
        ":/docs",
        "Media0:docs",
        "Media0:/../etc",
        "Media0:/docs/../..",
        "Media0:/.",
        "Media0://docs",
        "Media0:/docs//a",
        "Media0:/a b",
        "Media0:/a;mkdir",
        "Media0:/a|b",
        "Media0:/a\"b",
        "Media0:/a'b",
        "Media0:/a\\b",
        "Media0:/a\nerase",
        "Media0:/a\tb",
        "Media0:/-rf",
        "Media 0:/docs",
        too_long.as_str(),
        too_deep.as_str(),
    ];
    for text in hostile {
        assert!(
            matches!(FilePath::parse(text), Err(DomainError::InvalidFilePath)),
            "{text:?}"
        );
    }
}
