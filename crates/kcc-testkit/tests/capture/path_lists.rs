//! The committed paths files read as Read on the catalog of their firmware line of a KN-1811
//! and name no item of the earlier capture.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, str::FromStr as _};
use std::{fs, io, path::Path};

use kcc_catalog::Catalog;
use kcc_rci::version::FirmwareVersion;
use kcc_testkit::capture::{Item, paths::PathList};

use super::tests::TestResult;

/// The text of the committed file `name`.
fn committed(name: &str) -> Result<String, io::Error> {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("capture-paths")
            .join(name),
    )
}

/// The items of `waves-bcd.txt` on the catalog of a KN-1811 on 5.1.10.
fn waves() -> Result<Vec<Item>, Box<dyn Error>> {
    let catalog =
        Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.10")?, Some("KN-1811"))?;
    Ok(PathList::parse(&committed("waves-bcd.txt")?)?.admit(&catalog)?)
}

/// Every line of `waves-bcd.txt` validates as a read on the 5.1 catalog of a KN-1811, none is
/// repeated, none carries an instance (the catalog would not know it) and none shares a name
/// with a fixed item.
#[test]
fn the_waves_file_is_all_read_on_the_5_1_catalog() -> TestResult {
    let items = waves()?;
    assert!(!items.is_empty(), "the file lists paths");
    Ok(())
}

/// No line of `waves-bcd.txt` names an item the earlier capture of the router has.
#[test]
fn the_waves_file_names_no_item_of_run_8() -> TestResult {
    let listed = committed("run8-items.txt")?;
    let taken: Vec<&str> = listed.lines().filter(|line| !line.is_empty()).collect();
    assert!(!taken.is_empty(), "the earlier items are listed");
    let repeated: Vec<String> = waves()?
        .into_iter()
        .map(|item| item.name)
        .filter(|name| taken.contains(&name.as_str()))
        .collect();
    assert!(repeated.is_empty(), "already captured: {repeated:?}");
    Ok(())
}

/// The items of `waves-5-2.txt` on the catalog of a KN-1811 on 5.2.2 (release `5.02.C.2.0-1`).
fn five_two() -> Result<Vec<Item>, Box<dyn Error>> {
    let catalog = Catalog::for_firmware_and_model(
        FirmwareVersion::from_release("5.02.C.2.0-1")?,
        Some("KN-1811"),
    )?;
    Ok(PathList::parse(&committed("waves-5-2.txt")?)?.admit(&catalog)?)
}

/// Every line of `waves-5-2.txt` validates as a read on the 5.2 catalog of a KN-1811, and the
/// 5.2 reads are unknown on the 5.1 catalog.
#[test]
fn the_5_2_file_is_all_read_on_the_5_2_catalog() -> TestResult {
    let items = five_two()?;
    assert!(!items.is_empty(), "the file lists paths");
    let older =
        Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.10")?, Some("KN-1811"))?;
    assert!(
        PathList::parse(&committed("waves-5-2.txt")?)?
            .admit(&older)
            .is_err(),
        "5.1 does not know the reads 5.2 adds"
    );
    Ok(())
}

/// No line of `waves-5-2.txt` names an item the earlier capture of the router has.
#[test]
fn the_5_2_file_names_no_item_of_run_8() -> TestResult {
    let listed = committed("run8-items.txt")?;
    let taken: Vec<&str> = listed.lines().filter(|line| !line.is_empty()).collect();
    let repeated: Vec<String> = five_two()?
        .into_iter()
        .map(|item| item.name)
        .filter(|name| taken.contains(&name.as_str()))
        .collect();
    assert!(repeated.is_empty(), "already captured: {repeated:?}");
    Ok(())
}
