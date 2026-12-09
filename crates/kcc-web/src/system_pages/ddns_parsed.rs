//! The values of the dynamic DNS dialogs once checked, the services a dialog offers, and the
//! options an edit changes.

use kcc_domain::{
    RouterCtx,
    dyndns::{
        models::Profile,
        read::updaters,
        setting::{Field, Setting},
        values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
    },
};
use secrecy::SecretString;

/// What a dialog asks of an option that is kept, cleared or set.
pub(super) enum Wanted<T> {
    /// The dialog says nothing of the option: it stays as it is.
    Keep,
    /// The dialog clears the option.
    Clear,
    /// The dialog sets the option.
    Set(T),
}

/// The values of a dialog that passed their checks.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the values are private to the dynamic DNS page; its Add and Edit submissions read them"
)]
pub(super) struct Parsed {
    /// The profile's name.
    pub(super) name: ProfileName,
    /// The service.
    pub(super) service: Wanted<String>,
    /// The domain name; none when the field is empty.
    pub(super) domain: Option<DomainName>,
    /// The account name; none when the field is empty.
    pub(super) username: Option<AccountName>,
    /// The update URL; none when the field is empty.
    pub(super) url: Option<UpdateUrl>,
    /// Whether the router sends its address.
    pub(super) send_address: bool,
    /// The update interval.
    pub(super) interval: Wanted<Interval>,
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

/// One option of a profile that an edit changes.
pub(super) enum Edit {
    /// Sets the option.
    Set(Setting),
    /// Clears the option.
    Clear(Field),
}

/// The edit of a text option: set when `wanted` differs from what the router keeps, spelled
/// as typed, cleared when nothing is wanted, none when the option stays.
fn text_edit(field: Field, now: Option<&str>, wanted: Option<(String, Setting)>) -> Option<Edit> {
    match (now, wanted) {
        (Some(kept), Some((typed, _))) if kept == typed => None,
        (_, Some((_, setting))) => Some(Edit::Set(setting)),
        (Some(_), None) => Some(Edit::Clear(field)),
        (None, None) => None,
    }
}

impl Parsed {
    /// The options of `current` this dialog changes, in the order they are sent: the service
    /// is cleared first and set last, so a profile is never updating half set up. An option
    /// the dialog keeps, or sets to what the router keeps, is not among them; a domain, an
    /// account and an update URL are compared as typed, a service by the catalog's word.
    pub(super) fn edits(self, current: &Profile) -> Vec<Edit> {
        let mut first = Vec::new();
        let mut middle = Vec::new();
        let mut last = Vec::new();
        match self.service {
            Wanted::Clear if current.service.is_some() => first.push(Edit::Clear(Field::Service)),
            Wanted::Set(service)
                if !current
                    .service
                    .as_deref()
                    .is_some_and(|kept| kept.eq_ignore_ascii_case(&service)) =>
            {
                last.push(Edit::Set(Setting::Service(service)));
            }
            Wanted::Keep | Wanted::Clear | Wanted::Set(_) => {}
        }
        let texts = [
            text_edit(
                Field::Domain,
                current.domain.as_deref(),
                self.domain
                    .map(|value| (value.as_str().to_owned(), Setting::Domain(value))),
            ),
            text_edit(
                Field::Username,
                current.username.as_deref(),
                self.username
                    .map(|value| (value.as_str().to_owned(), Setting::Username(value))),
            ),
            text_edit(
                Field::Url,
                current.url.as_deref(),
                self.url
                    .map(|value| (value.as_str().to_owned(), Setting::Url(value))),
            ),
        ];
        middle.extend(texts.into_iter().flatten());
        if self.send_address != (current.send_address == Some(true)) {
            middle.push(if self.send_address {
                Edit::Set(Setting::SendAddress)
            } else {
                Edit::Clear(Field::SendAddress)
            });
        }
        match self.interval {
            Wanted::Set(interval) if current.update_interval != Some(interval) => {
                middle.push(Edit::Set(Setting::UpdateInterval(interval)));
            }
            Wanted::Clear if current.update_interval.is_some() => {
                middle.push(Edit::Clear(Field::UpdateInterval));
            }
            Wanted::Keep | Wanted::Clear | Wanted::Set(_) => {}
        }
        if let Some(secret) = self.password {
            middle.push(Edit::Set(Setting::Password(secret)));
        }
        first.extend(middle);
        first.extend(last);
        first
    }
}
