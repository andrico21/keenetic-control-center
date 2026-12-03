//! The preshared key typed into the peer dialog.
//!
//! It is write-only, taken out of the form before anything else reads it, and written by
//! the VPN client domain in the same change as the peer, with a read-back that checks
//! only that the router reports a key. A change that would ask for a confirmation first
//! refuses it: the confirmation sends the other values again, and never the key.

use kcc_app::workflow::CliChangeRequest;
use kcc_catalog::{Risk, ValidationIssue};
use kcc_domain::{DomainError, Result as DomainResult, RouterCtx, vpn_clients};
use kcc_i18n::keys;
use secrecy::{ExposeSecret as _, SecretString};

use super::check::is_wireguard_key;
use crate::{
    page_kit::{form::Errors, secret::write_only},
    secret_pages::dialog::take,
};

/// The form field of the key.
const FIELD: &str = "psk";

/// Takes the key out of `pairs`: the typed key, or `None` when the field was empty, which
/// keeps the peer's stored key.
pub(crate) fn typed(pairs: &mut Vec<(String, String)>) -> Option<SecretString> {
    write_only(take(pairs, FIELD))
}

/// The field error of a typed key that is not a WireGuard key; the key is never echoed.
pub(crate) fn problems(psk: Option<&SecretString>) -> Errors {
    match psk {
        Some(key) if !is_wireguard_key(key.expose_secret()) => {
            vec![(FIELD, keys::WEB_VPN_ERROR_PSK)]
        }
        Some(_) | None => Vec::new(),
    }
}

/// A preshared key for one peer of one connection.
pub(crate) struct PeerKey {
    /// The connection.
    tunnel: String,
    /// The peer's public key.
    public_key: String,
    /// The typed key.
    psk: SecretString,
}

impl PeerKey {
    /// The key `psk` for the peer of `tunnel` whose public key is `public_key`.
    pub(crate) fn new(tunnel: &str, public_key: &str, psk: SecretString) -> Self {
        Self {
            tunnel: tunnel.trim().to_owned(),
            public_key: public_key.trim().to_owned(),
            psk,
        }
    }

    /// `request`, planned at `risk`, with the key's protected write and its read-back
    /// appended.
    ///
    /// # Errors
    ///
    /// Returns the catalog's findings about the key, and a finding on the field when `risk`
    /// is one the kit confirms first: the confirmed request would not carry the key.
    pub(crate) fn joined(
        self,
        mut request: CliChangeRequest,
        risk: Risk,
        ctx: &RouterCtx,
    ) -> DomainResult<CliChangeRequest> {
        if risk > Risk::Write {
            return Err(DomainError::Validation {
                issues: vec![ValidationIssue::InvalidValue {
                    field: FIELD.to_owned(),
                }],
            });
        }
        let operation =
            vpn_clients::plan_wireguard_peer_psk(ctx, &self.tunnel, &self.public_key, self.psk)?;
        let written = vpn_clients::change_request(&operation)?;
        request.commands.extend(written.commands);
        request.verify.extend(written.verify);
        Ok(request)
    }
}
