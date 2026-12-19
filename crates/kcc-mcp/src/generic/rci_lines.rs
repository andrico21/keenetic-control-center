//! The firmware lines whose embedded catalog the raw tools and catalog resources know.

use kcc_catalog::{Catalog, CatalogVersion};
use kcc_rci::version::{FirmwareVersion, Stage};

use crate::McpFailure;

/// Every embedded catalog line, oldest first, with its (major, minor).
const LINES: [(CatalogVersion, u16, u16); 4] = [
    (CatalogVersion::V4_3, 4, 3),
    (CatalogVersion::V5_0, 5, 0),
    (CatalogVersion::V5_1, 5, 1),
    (CatalogVersion::V5_2, 5, 2),
];

/// Every embedded catalog line, oldest first.
pub(super) fn all() -> impl Iterator<Item = &'static str> {
    LINES.iter().map(|(line, _, _)| line.as_str())
}

/// Selects the generic catalog of a firmware line.
///
/// # Errors
///
/// Returns `InvalidArguments` for a line that is not embedded.
pub(super) fn catalog_for_line(line: &str) -> Result<Catalog, McpFailure> {
    let (_, major, minor) = LINES
        .iter()
        .find(|(candidate, _, _)| candidate.as_str() == line)
        .ok_or(McpFailure::InvalidArguments)?;
    let firmware = FirmwareVersion::new(*major, *minor, Stage::Release, 0, 0);
    Catalog::for_firmware_and_model(firmware, None).map_err(|_error| McpFailure::Internal)
}
