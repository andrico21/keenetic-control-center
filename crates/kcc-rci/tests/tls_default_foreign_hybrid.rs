//! A process default another crate installed is accepted when it leads with the
//! post-quantum hybrid group, and is left in place.
//!
//! The default is process-wide and set once, so this file holds the one test that installs a
//! hybrid-first default before kcc gets to.

#![expect(
    clippy::missing_errors_doc,
    reason = "test functions propagate fixture errors"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test assertions report regressions"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "test assertions report regressions"
)]
#![expect(
    clippy::tests_outside_test_module,
    reason = "this file is an integration-test crate"
)]

use core::error::Error;

use kcc_rci::crypto;
use rustls::crypto::{CryptoProvider, aws_lc_rs};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

#[test]
fn a_default_that_leads_with_the_hybrid_group_is_accepted_and_kept() -> TestResult {
    let foreign = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    foreign
        .install_default()
        .map_err(|_installed| "a default was installed before the test")?;

    crypto::install_default()?;
    crypto::install_default()?;
    let kept = CryptoProvider::get_default().ok_or("no process default provider")?;
    assert_eq!(
        kept.kx_groups.len(),
        1,
        "the foreign default is not replaced by kcc's"
    );
    Ok(())
}
