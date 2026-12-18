//! The TLS provider a test process runs on.

use kcc_rci::crypto;

/// Makes kcc's aws-lc-rs provider the process default.
///
/// Every in-process fixture that starts an rmcp-server-kit listener or builds a router
/// manager calls this first. The kit installs a ring provider as soon as one of its
/// listeners or OAuth clients starts while none is installed, and `crypto::install_default`
/// then refuses the whole process for good, so a test that runs after such a fixture would
/// fail on test order alone.
///
/// # Panics
///
/// When another provider already holds the process default and does not lead with the
/// post-quantum hybrid group: a fixture of this process started a kit component before
/// calling this.
#[inline]
#[expect(
    clippy::expect_used,
    reason = "a fixture without kcc's TLS provider must fail its test"
)]
pub fn install_default() {
    crypto::install_default()
        .expect("a fixture started a TLS component before kcc's provider was installed");
}
