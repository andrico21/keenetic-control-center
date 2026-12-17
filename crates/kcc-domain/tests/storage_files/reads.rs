//! The listing and the text of a file: bounded, redacted and gated.

use std::process;

use kcc_domain::{
    DomainError,
    storage::files::{
        EntryKind, MAX_LISTING_ROWS, MAX_TEXT_BYTES, MAX_VIEWABLE_BYTES, read_file, read_listing,
    },
};

use crate::{
    helpers::{asked, at, viewer},
    support::{Fixture, PROFILES, TestResult, administrator},
};

/// A volume lists its directories first, then its files with their sizes.
#[tokio::test]
async fn a_listing_names_directories_first_and_sizes() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let listing = read_listing(fixture.context(), &at("Media0:/")?).await?;
        let rows = listing
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.kind, entry.size))
            .collect::<Vec<_>>();
        assert_eq!(
            rows,
            [
                ("docs", EntryKind::Directory, None),
                ("notes.txt", EntryKind::File, Some(6)),
            ],
            "{firmware}"
        );
        assert!(!listing.truncated());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A directory of thousands of rows gives a surface the bound, and says it is cut.
#[tokio::test]
async fn a_huge_listing_is_bounded_and_says_so() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for index in 0..(MAX_LISTING_ROWS + 100) {
        fixture
            .handle()
            .plant_file(&format!("Media0:/big/f{index:04}.txt"), "x");
    }
    let listing = read_listing(fixture.context(), &at("Media0:/big")?).await?;
    assert_eq!(listing.entries.len(), MAX_LISTING_ROWS);
    assert_eq!(listing.total, MAX_LISTING_ROWS + 100);
    assert!(listing.truncated());
    fixture.shutdown().await?;
    Ok(())
}

/// A directory the router does not have is an error, not an empty listing.
#[tokio::test]
async fn a_missing_directory_does_not_list_as_empty() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let outcome = read_listing(fixture.context(), &at("Media0:/absent")?).await;
    assert!(matches!(outcome, Err(DomainError::Rci(_))), "{outcome:?}");
    fixture.shutdown().await?;
    Ok(())
}

/// A role that may only read cannot see file text, and the router is never asked.
#[tokio::test]
async fn viewing_a_file_needs_write_and_asks_nothing_without_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let file = at("Media0:/notes.txt")?;
        let refused = read_file(fixture.context(), "router", &viewer(), &file).await;
        assert!(matches!(refused, Err(DomainError::PermissionDenied)));
        assert_eq!(asked(&fixture, "more") + asked(&fixture, "ls"), 0);
        let text = read_file(fixture.context(), "router", &administrator(), &file).await?;
        assert_eq!(text.text, "notes\n");
        assert!(!text.truncated);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Text that holds a secret of the router's configuration is shown redacted, never raw.
#[tokio::test]
async fn a_viewed_file_has_its_secrets_redacted() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let marker = format!("planted{}", process::id());
    fixture.handle().plant_file(
        "Media0:/saved.conf",
        &format!("interface PPPoE0\n    authentication password {marker}\n    description kept\n"),
    );
    let text = read_file(
        fixture.context(),
        "router",
        &administrator(),
        &at("Media0:/saved.conf")?,
    )
    .await?;
    assert!(!text.text.contains(&marker), "{}", text.text);
    assert!(text.text.contains("description kept"));
    fixture.shutdown().await?;
    Ok(())
}

/// Text past the bound is cut at it, on a character boundary, and says so.
#[tokio::test]
async fn long_text_is_cut_at_the_bound() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    fixture
        .handle()
        .plant_file("Media0:/long.txt", &"\u{e9}".repeat(MAX_TEXT_BYTES));
    let text = read_file(
        fixture.context(),
        "router",
        &administrator(),
        &at("Media0:/long.txt")?,
    )
    .await?;
    assert!(text.truncated);
    assert!(text.text.len() <= MAX_TEXT_BYTES, "{}", text.text.len());
    fixture.shutdown().await?;
    Ok(())
}

/// A file over the viewable size, a directory and an absent file are refused, and `more`
/// is never sent for them.
#[tokio::test]
async fn files_that_cannot_be_viewed_are_refused_before_more() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let size = usize::try_from(MAX_VIEWABLE_BYTES)? + 1;
    fixture
        .handle()
        .plant_file("Media0:/huge.bin", &"a".repeat(size));
    let admin = administrator();
    let view = async |text: &str| {
        let file = at(text).map_err(|_error| DomainError::InvalidFilePath)?;
        read_file(fixture.context(), "router", &admin, &file).await
    };
    assert!(matches!(
        view("Media0:/huge.bin").await,
        Err(DomainError::FileTooLarge)
    ));
    assert!(matches!(
        view("Media0:/docs").await,
        Err(DomainError::FileKindMismatch)
    ));
    assert!(matches!(
        view("Media0:/Notes.txt").await,
        Err(DomainError::ItemAbsent)
    ));
    assert!(matches!(
        view("Media0:").await,
        Err(DomainError::InvalidFilePath)
    ));
    assert_eq!(asked(&fixture, "more"), 0);
    fixture.shutdown().await?;
    Ok(())
}
