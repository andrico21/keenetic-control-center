//! The file manager: file paths, the listing and text reads, `mkdir`, `erase`, `copy` and the
//! permission rows, on every firmware profile of the fake router. Every shape is assumed: the
//! commands are not `show` reads and the owner keeps them off a real router.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "storage_files/access.rs"]
mod access;
#[path = "storage_files/helpers.rs"]
mod helpers;
#[path = "storage_files/paths.rs"]
mod paths;
#[path = "storage_files/reads.rs"]
mod reads;
#[path = "storage_files/refusals.rs"]
mod refusals;
mod support;
#[path = "storage_files/system.rs"]
mod system;
#[path = "storage_files/writes.rs"]
mod writes;
