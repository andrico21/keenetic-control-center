//! The values of the dynamic DNS dialogs once checked, the services a dialog offers, and what
//! a change to a profile's options would alter.

use kcc_domain::{
    RouterCtx,
    dyndns::{
        models::Profile,
        read::updaters,
        values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
    },
};
use secrecy::SecretString;

/// The values of a dialog that passed their checks.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the values are private to the dynamic DNS page; its Add and Edit submissions read them"
)]
pub(super) struct Parsed {
    /// The profile's name.
    pub(super) name: ProfileName,
    /// The service; none when the field is empty.
    pub(super) service: Option<String>,
    /// The domain name; none when the field is empty.
    pub(super) domain: Option<DomainName>,
    /// The account name; none when the field is empty.
    pub(super) username: Option<AccountName>,
    /// The update URL; none when the field is empty.
    pub(super) url: Option<UpdateUrl>,
    /// Whether the router sends its address.
    pub(super) send_address: bool,
    /// The update interval; none when its fields are empty.
    pub(super) interval: Option<Interval>,
    /// The password typed, when one was.
    pub(super) password: Option<SecretString>,
}

/// The services a dialog offers: those the router lists that its catalog can set, and the
/// router's other services, which kcc cannot set.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the services are private to the dynamic DNS page; its dialogs read them"
)]
pub(super) struct Services {
    /// The services a profile can be set to.
    pub(super) settable: Vec<String>,
    /// The services the router lists that the catalog does not know.
    pub(super) others: Vec<String>,
}

impl Services {
    /// The services of the router of `domain`: its catalog's types, narrowed to the ones the
    /// router lists when it lists any.
    // cancel-safe: only reads router state; cancellation changes nothing on the router.
    pub(super) async fn read(domain: &RouterCtx) -> Self {
        let catalog: Vec<String> = domain
            .catalog
            .lookup("dyndns profile type")
            .and_then(|command| command.arguments.get("type"))
            .map_or_default(|argument| argument.values.clone());
        let listed: Vec<String> = updaters(domain)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|updater| updater.service)
            .collect();
        let settable = if listed.is_empty() {
            catalog.clone()
        } else {
            catalog
                .iter()
                .filter(|service| {
                    listed
                        .iter()
                        .any(|found| found.eq_ignore_ascii_case(service))
                })
                .cloned()
                .collect()
        };
        let others = listed
            .into_iter()
            .filter(|found| {
                !catalog
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(found))
            })
            .collect();
        Self { settable, others }
    }
}

impl Parsed {
    /// Whether the values change something the router keeps of `current`.
    pub(super) fn changes(&self, current: &Profile) -> bool {
        let text = |now: Option<&str>, wanted: Option<&str>| match (now, wanted) {
            (Some(left), Some(right)) => !left.eq_ignore_ascii_case(right),
            (None, None) => false,
            (Some(_), None) | (None, Some(_)) => true,
        };
        text(current.service.as_deref(), self.service.as_deref())
            || text(
                current.domain.as_deref(),
                self.domain.as_ref().map(DomainName::as_str),
            )
            || text(
                current.username.as_deref(),
                self.username.as_ref().map(AccountName::as_str),
            )
            || text(
                current.url.as_deref(),
                self.url.as_ref().map(UpdateUrl::as_str),
            )
            || self.send_address != (current.send_address == Some(true))
            || self.interval != current.update_interval
            || self.password.is_some()
    }
}
