//! A process whose TLS default is ring, as rmcp-server-kit leaves it when one of its
//! listeners starts first, is refused: ring offers no post-quantum key exchange.
//!
//! The default is process-wide and set once, so this file holds the one test that installs
//! ring before kcc gets to.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests drive the built process"
)]

use core::error::Error;

use kcc_rci::{LocalCause, RciError, TransportCause, crypto};
use rustls::crypto::ring;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

#[test]
fn a_ring_default_installed_first_is_refused() -> TestResult {
    ring::default_provider()
        .install_default()
        .map_err(|_installed| "a default was installed before the test")?;

    assert!(
        matches!(
            crypto::install_default(),
            Err(RciError::Transport(TransportCause::Local(
                LocalCause::ClientBuild
            )))
        ),
        "kcc keeps no classical-only TLS default"
    );
    Ok(())
}
