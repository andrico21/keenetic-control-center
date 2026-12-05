//! Reveal: the separate, audited POST showing a WireGuard connection's private key and its
//! peers' preshared keys.
//!
//! `POST /ui/r/{router}/vpn/peers/{tunnel}/reveal` needs `RevealSecrets` on the router (the
//! audited 403 otherwise) and the CSRF token, reads the router again for the keys and answers
//! a dialog that is never stored. The peers page and every other page keep showing Set or Not
//! set; the audit entry names the router and the connection and carries no key.

use askama::Template;
use axum::{
    extract::{Path, State},
    http::{HeaderValue, header},
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::vpn_clients::{self, KeyState};
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use super::check;
use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    page::{Localize as _, Shell},
    page_kit::{
        action::Operation,
        audit::Record,
        context::fragment_shell,
        failure::plan_failure,
        family::Family,
        outcome::Outcome,
        request::missing,
        respond::{self, Answer},
    },
};

/// What the dialog's `Cache-Control` says: the keys are never stored.
const NEVER_STORED: &str = "no-store, no-cache, max-age=0";

/// The Reveal, audited as `web.wireguard_reveal`: the permission it needs is `RevealSecrets`.
const REVEAL: Operation = Operation::planned(
    "show interface",
    (Permission::RevealSecrets, Risk::Read),
    "web.wireguard_reveal",
);

/// One key of the dialog: its value, or why there is none.
struct Shown {
    /// The key, when the router reported it once and as text.
    value: Option<SecretString>,
    /// What the dialog says when there is no value.
    note: String,
}

impl Shown {
    /// What `key` shows: its value, `Not set` for a key the router lacks, and that the router
    /// does not report it for a key it has but cannot be shown (a peer listed twice, a value
    /// that is not text).
    fn of(locale: Locale, key: Option<&KeyState>) -> Self {
        let value = key.and_then(KeyState::value).cloned();
        let note = match key {
            Some(state) if !state.present() => keys::WEB_VPN_SECRET_UNSET,
            Some(_) | None => keys::WEB_VPN_REVEAL_UNREPORTED,
        };
        Self {
            value,
            note: tr(locale, note, None),
        }
    }

    /// The key as text, for the dialog's markup.
    fn text(&self) -> Option<&str> {
        self.value.as_ref().map(ExposeSecret::expose_secret)
    }
}

/// One peer of the dialog: its public key and its preshared key.
struct Peer {
    /// The peer's public key.
    public: String,
    /// Its preshared key.
    preshared: Shown,
}

/// The dialog of one Reveal: the keys of one connection, in plaintext.
#[derive(Template)]
#[template(path = "partials/vpn_reveal.html")]
struct Revealed {
    /// Locale carrier.
    shell: Shell,
    /// "Keys of <connection>".
    title: String,
    /// The connection's private key.
    private: Shown,
    /// Its peers.
    peers: Vec<Peer>,
}

localized!(Revealed);

/// `POST /ui/r/{router}/vpn/peers/{tunnel}/reveal`: the keys of the WireGuard connection
/// `tunnel`.
///
/// # Errors
///
/// Answers the audited 403 without `RevealSecrets` on the router, 404 for a connection the
/// router does not have, and the outcome naming the problem when the router cannot be read.
// NOT cancel-safe: a refusal or failed read queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn reveal(
    State(state): State<WebState>,
    Path((router, tunnel)): Path<(String, String)>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = REVEAL.open(&state, &user, &router).await?;
    let locale = action.locale();
    let name = check::tunnel(&tunnel).ok_or_else(missing)?;
    let ctx = action.context().await?;
    let clients = match vpn_clients::read_clients_revealed(&ctx).await {
        Ok(clients) => clients,
        Err(error) => {
            let shown = Outcome::failed(plan_failure(Family::Changes, locale, &error));
            action.abandon("failed").await;
            return Err(respond::retarget(shown.render(locale), "#page-outcome").into());
        }
    };
    let Some(wireguard) = clients
        .iter()
        .find(|client| client.id == name)
        .and_then(|client| client.wireguard.as_ref())
    else {
        action.abandon("not_found").await;
        return Err(missing());
    };
    let peers: Vec<Peer> = wireguard
        .peers
        .iter()
        .map(|(public, peer)| Peer {
            public: public.clone(),
            preshared: Shown::of(locale, peer.preshared_key.as_ref()),
        })
        .collect();
    Record::on_router("web.wireguard_reveal", &router, name.clone())
        .with_params(json!({ "peers": peers.len() }))
        .append(&state, &user, "shown")
        .await;
    let mut args = FluentArgs::new();
    args.set("name", name);
    let dialog = Revealed {
        shell: fragment_shell(locale),
        title: tr(locale, keys::WEB_VPN_REVEAL_TITLE, Some(&args)),
        private: Shown::of(locale, wireguard.private_key.as_ref()),
        peers,
    };
    let mut response = errors::render(&dialog);
    drop(response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(NEVER_STORED),
    ));
    Ok(response)
}
