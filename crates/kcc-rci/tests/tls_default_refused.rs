//! A process whose TLS default does not lead with the post-quantum hybrid group is refused,
//! not silently kept on a classical key exchange.
//!
//! The default is process-wide and set once, so this file holds the one test that installs a
//! classical-first default before kcc gets to.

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

use kcc_rci::{
    LocalCause, RciError, RouterUrl, TransportCause,
    auth::Credentials,
    crypto,
    session::{HttpTimeouts, Manager},
};
use rustls::{
    NamedGroup,
    crypto::{CryptoProvider, aws_lc_rs},
};
use secrecy::SecretString;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// The group a process default offers first.
fn first_group() -> TestResult<NamedGroup> {
    CryptoProvider::get_default()
        .ok_or("no process default provider")?
        .kx_groups
        .first()
        .map(|group| group.name())
        .ok_or_else(|| "the default offers no group".into())
}

#[test]
fn a_default_that_offers_the_hybrid_group_but_not_first_is_refused_for_good() -> TestResult {
    let foreign = CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ],
        ..aws_lc_rs::default_provider()
    };
    foreign
        .install_default()
        .map_err(|_installed| "a default was installed before the test")?;

    let refused = |result: Result<(), RciError>| {
        matches!(
            result,
            Err(RciError::Transport(TransportCause::Local(
                LocalCause::ClientBuild
            )))
        )
    };
    assert!(refused(crypto::install_default()), "the first call");
    assert!(
        refused(crypto::install_default()),
        "the refusal is not forgotten"
    );
    let manager = Manager::with_client_builder(
        "http://192.0.2.1".parse::<RouterUrl>()?,
        Credentials::new("admin".to_owned(), SecretString::from("x".to_owned())),
        HttpTimeouts::default(),
        reqwest::Client::builder(),
    );
    assert!(
        refused(manager.map(|_manager| ())),
        "a router manager does not build on a classical-first default"
    );
    assert_eq!(
        first_group()?,
        NamedGroup::X25519,
        "the foreign default is left in place"
    );
    Ok(())
}
