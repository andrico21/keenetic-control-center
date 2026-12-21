//! How a submitted form becomes a choice and how the keyword filter planner plans the choice.

use kcc_domain::{
    ChangeOp, Result as DomainResult, RouterCtx,
    ntce::keyword::{self, profile::ProfileEdit},
};
use kcc_i18n::keys;
use kcc_rci::{Mac, ObjectName};

use super::op::Op;
use crate::page_kit::{request::Params, submit::Invalid};

/// Longest name, schedule or interface typed, in characters.
pub(super) const NAME_CHARS: usize = 64;

/// What a submitted form of a change asks for.
pub(super) enum Chosen {
    /// A change of a profile.
    Edit(String, ProfileEdit),
    /// The removal of a profile.
    Remove(String),
    /// A profile for a client.
    AssignHost(Mac, String),
    /// The removal of a client's assignment, of the profile named when one is.
    AssignHostRemove(Mac, Option<String>),
    /// A profile for a segment.
    AssignInterface(ObjectName, String),
    /// The removal of a segment's assignment, of the profile named when one is.
    AssignInterfaceRemove(ObjectName, Option<String>),
}

/// The object name `text` is, when it is one of at most [`NAME_CHARS`] characters.
pub(super) fn object(text: &str) -> Option<ObjectName> {
    (text.chars().count() <= NAME_CHARS)
        .then(|| text.trim().parse().ok())
        .flatten()
}

/// The change of a profile the form names.
fn edit(params: &Params) -> Option<ProfileEdit> {
    let value = || params.text("value").trim().to_owned();
    Some(match params.text("change") {
        "description" => ProfileEdit::Description(Some(value())),
        "clear-description" => ProfileEdit::Description(None),
        "object-group" => ProfileEdit::ObjectGroup(Some(value())),
        "clear-object-group" => ProfileEdit::ObjectGroup(None),
        "schedule" => ProfileEdit::Schedule(Some(object(&value())?)),
        "clear-schedule" => ProfileEdit::Schedule(None),
        "enable" => ProfileEdit::Enabled(true),
        "disable" => ProfileEdit::Enabled(false),
        _ => return None,
    })
}

/// What the submitted `params` of `op` ask for, or the finding that stops the change. The values
/// are only parsed here; the domain's planner refuses what is not valid before anything is sent.
///
/// # Errors
///
/// Returns the field and rule of a value that is not of the kind the field takes.
pub(super) fn check(op: Op, params: &Params) -> Result<Chosen, Invalid> {
    let missing = |field: &'static str| Invalid::at(field, keys::WEB_NTCE_FIELD_NAME_ERROR);
    let text = |field: &str| params.text(field).trim().to_owned();
    let profile = || {
        let found = text("profile");
        (!found.is_empty()).then_some(found)
    };
    let mac = || {
        params
            .text("mac")
            .trim()
            .parse::<Mac>()
            .map_err(|_error| Invalid::at("mac", keys::WEB_CLIENTS_SPEED_MAC_ERROR))
    };
    let interface = || {
        object(params.text("interface"))
            .ok_or_else(|| Invalid::at("interface", keys::WEB_NTCE_FIELD_INTERFACE_ERROR))
    };
    match op {
        Op::Edit => edit(params)
            .map(|change| Chosen::Edit(text("name"), change))
            .ok_or_else(|| Invalid::at("value", keys::WEB_NTCE_FIELD_VALUE_ERROR)),
        Op::Remove => Ok(Chosen::Remove(text("name"))),
        Op::AssignHost => Ok(Chosen::AssignHost(
            mac()?,
            profile().ok_or_else(|| missing("profile"))?,
        )),
        Op::AssignHostRemove => Ok(Chosen::AssignHostRemove(mac()?, profile())),
        Op::AssignInterface => Ok(Chosen::AssignInterface(
            interface()?,
            profile().ok_or_else(|| missing("profile"))?,
        )),
        Op::AssignInterfaceRemove => Ok(Chosen::AssignInterfaceRemove(interface()?, profile())),
        Op::Add => Err(missing("name")),
    }
}

impl Chosen {
    /// The plan of the choice on the router of `domain`.
    ///
    /// # Errors
    ///
    /// Returns the domain's refusal: the catalog's findings, or an item that is not there.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, read requests; cancellation changes nothing on the router.
    pub(super) async fn plan(self, domain: &RouterCtx) -> DomainResult<ChangeOp> {
        match self {
            Self::Edit(name, change) => keyword::plan_edit(domain, &name, &change).await,
            Self::Remove(name) => keyword::plan_remove(domain, &name).await,
            Self::AssignHost(mac, profile) => {
                keyword::plan_assign_host(domain, mac, &profile).await
            }
            Self::AssignHostRemove(mac, profile) => {
                keyword::plan_remove_assign_host(domain, mac, profile.as_deref()).await
            }
            Self::AssignInterface(interface, profile) => {
                keyword::plan_assign_interface(domain, &interface, &profile).await
            }
            Self::AssignInterfaceRemove(interface, profile) => {
                keyword::plan_remove_assign_interface(domain, &interface, profile.as_deref()).await
            }
        }
    }
}
