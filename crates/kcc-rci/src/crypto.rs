//! The rustls crypto provider every kcc TLS client and server is built from.
//!
//! The provider is aws-lc-rs. Its key-exchange list offers the post-quantum hybrid group
//! `X25519MLKEM768` first and keeps `X25519`, `secp256r1` and `secp384r1` behind it:
//! KeeneticOS 5.2 routers added ML-KEM and stopped using the classical curves, older
//! routers still answer a classical group, and one handshake settles on whichever the peer
//! supports. The order comes from rustls' `prefer-post-quantum` feature, set once in the
//! workspace manifest. [`install_default`] refuses a process default that does not lead with
//! the hybrid group, so a provider another crate installed first cannot turn it off silently.

use std::sync::OnceLock;

use rustls::{
    NamedGroup,
    crypto::{CryptoProvider, aws_lc_rs},
};

use crate::{LocalCause, RciError, TransportCause};

/// The provider every kcc rustls configuration is built from.
#[inline]
#[must_use]
pub fn provider() -> CryptoProvider {
    aws_lc_rs::default_provider()
}

/// Makes [`provider`] the process default, once, for the clients that take the default
/// (`reqwest`, rmcp-server-kit).
///
/// Call it before anything else touches TLS: rmcp-server-kit installs its own ring provider
/// when none is installed yet.
///
/// # Errors
///
/// Returns [`RciError::Transport`] with [`LocalCause::ClientBuild`] when another provider
/// already holds the default and does not offer `X25519MLKEM768` first.
// cancel-safe: synchronous, nothing to cancel.
#[inline]
pub fn install_default() -> Result<(), RciError> {
    static PREFERS_HYBRID: OnceLock<bool> = OnceLock::new();
    PREFERS_HYBRID
        .get_or_init(|| {
            drop(provider().install_default());
            CryptoProvider::get_default().is_some_and(|installed| {
                installed
                    .kx_groups
                    .first()
                    .is_some_and(|group| group.name() == NamedGroup::X25519MLKEM768)
            })
        })
        .then_some(())
        .ok_or(RciError::Transport(TransportCause::Local(
            LocalCause::ClientBuild,
        )))
}
