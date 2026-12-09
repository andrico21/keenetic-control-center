//! How the dialogs of the two pages are built, how a submitted form becomes a choice and how
//! the `ntce` domain plans the choice.

use kcc_domain::{
    ChangeOp, Result as DomainResult, RouterCtx,
    ntce::{
        self,
        profile::{ProfileEdit, ProfileKind},
        upstream::{Direction, Rate},
    },
};
use kcc_i18n::keys;
use kcc_rci::{Mac, ObjectName};

use super::op::Op;
use crate::page_kit::{request::Params, submit::Invalid};

/// Longest name, schedule or interface typed, in characters.
const NAME_CHARS: usize = 64;

/// What a submitted form of a change asks for.
pub(super) enum Chosen {
    /// `IntelliQoS` on or off.
    Qos(bool),
    /// The priority of a category.
    Priority {
        /// The category.
        category: String,
        /// The priority.
        priority: u32,
    },
    /// The priority of a category back to the default.
    PriorityReset(String),
    /// An analyser switch on or off.
    Flag(ntce::qos::Flag, bool),
    /// An upstream limit.
    Upstream(ObjectName, Direction, Rate),
    /// The removal of an upstream limit.
    UpstreamRemove(ObjectName, Direction),
    /// A change of a profile.
    ProfileEdit(String, ProfileEdit),
    /// The removal of a profile.
    ProfileRemove(String),
    /// A profile for a client.
    AssignHost(Mac, String),
    /// The removal of a client's assignment, of the profile named when one is.
    AssignHostRemove(Mac, Option<String>),
    /// A profile for a segment.
    AssignInterface(ObjectName, String),
    /// The removal of a segment's assignment, of the profile named when one is.
    AssignInterfaceRemove(ObjectName, Option<String>),
}

/// The profile names a select offers.
#[derive(Default)]
pub(super) struct Choices {
    /// The profiles the router lists.
    profiles: Vec<String>,
}

impl Choices {
    /// The profiles the router lists.
    pub(super) fn profiles(&self) -> &[String] {
        &self.profiles
    }

    /// The profiles of the router of `domain`; none when they cannot be read.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(super) async fn read(domain: &RouterCtx) -> Self {
        let profiles = ntce::read_configuration(domain)
            .await
            .map_or_default(|held| held.profiles.into_iter().map(|row| row.name).collect());
        Self { profiles }
    }
}

/// The object name `text` is, when it is one of at most [`NAME_CHARS`] characters.
fn object(text: &str) -> Option<ObjectName> {
    (text.chars().count() <= NAME_CHARS)
        .then(|| text.trim().parse().ok())
        .flatten()
}

/// The direction the word names.
fn direction(word: &str) -> Option<Direction> {
    [Direction::Input, Direction::Output]
        .into_iter()
        .find(|candidate| candidate.word().eq_ignore_ascii_case(word))
}

/// The change of a profile the form names.
fn edit(params: &Params) -> Option<ProfileEdit> {
    let value = || params.text("value").trim().to_owned();
    Some(match params.text("change") {
        "kind" => ProfileEdit::Kind(ProfileKind::from_word(&value())?),
        "description" => ProfileEdit::Description(Some(value())),
        "clear-description" => ProfileEdit::Description(None),
        "schedule" => ProfileEdit::Schedule(Some(object(&value())?)),
        "clear-schedule" => ProfileEdit::Schedule(None),
        "add-application" => ProfileEdit::AddApplication(value()),
        "remove-application" => ProfileEdit::RemoveApplication(value()),
        "add-group" => ProfileEdit::AddGroup(value()),
        "remove-group" => ProfileEdit::RemoveGroup(value()),
        "enable" => ProfileEdit::Enable,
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
    let way = || {
        direction(params.text("direction"))
            .ok_or_else(|| Invalid::at("direction", keys::WEB_NTCE_FIELD_INTERFACE_ERROR))
    };
    match op {
        Op::Qos => Ok(Chosen::Qos(params.text("on") == "1")),
        Op::Flag => ntce::qos::Flag::ALL
            .into_iter()
            .find(|flag| flag.word() == params.text("flag"))
            .map(|flag| Chosen::Flag(flag, params.text("on") == "1"))
            .ok_or_else(|| missing("flag")),
        Op::Priority => {
            Ok(Chosen::Priority {
                category: text("category"),
                priority: params.text("priority").trim().parse().map_err(|_error| {
                    Invalid::at("priority", keys::WEB_NTCE_FIELD_PRIORITY_ERROR)
                })?,
            })
        }
        Op::PriorityReset => Ok(Chosen::PriorityReset(text("category"))),
        Op::Upstream => {
            let rate =
                if params.get("auto").is_some_and(|value| !value.is_empty()) {
                    Rate::Auto
                } else {
                    Rate::limit(
                        params.text("rate").trim().parse().map_err(|_error| {
                            Invalid::at("rate", keys::WEB_NTCE_FIELD_RATE_ERROR)
                        })?,
                    )
                    .map_err(|_error| Invalid::at("rate", keys::WEB_NTCE_FIELD_RATE_ERROR))?
                };
            Ok(Chosen::Upstream(interface()?, way()?, rate))
        }
        Op::UpstreamRemove => Ok(Chosen::UpstreamRemove(interface()?, way()?)),
        Op::ProfileEdit => edit(params)
            .map(|change| Chosen::ProfileEdit(text("name"), change))
            .ok_or_else(|| Invalid::at("value", keys::WEB_NTCE_FIELD_VALUE_ERROR)),
        Op::ProfileRemove => Ok(Chosen::ProfileRemove(text("name"))),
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
        Op::ProfileAdd => Err(missing("name")),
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
            Self::Qos(on) => ntce::plan_qos(domain, on).await,
            Self::Priority { category, priority } => {
                ntce::plan_qos_priority(domain, &category, priority).await
            }
            Self::PriorityReset(category) => ntce::plan_qos_priority_reset(domain, &category).await,
            Self::Flag(flag, on) => ntce::plan_flag(domain, flag, on),
            Self::Upstream(interface, way, rate) => {
                ntce::plan_upstream_limit(domain, &interface, way, rate).await
            }
            Self::UpstreamRemove(interface, way) => {
                ntce::plan_upstream_remove(domain, &interface, way).await
            }
            Self::ProfileEdit(name, change) => {
                ntce::filter::plan_profile_edit(domain, &name, &change).await
            }
            Self::ProfileRemove(name) => ntce::filter::plan_profile_remove(domain, &name).await,
            Self::AssignHost(mac, profile) => {
                ntce::filter::plan_assign_host(domain, mac, &profile).await
            }
            Self::AssignHostRemove(mac, profile) => {
                ntce::filter::plan_remove_assign_host(domain, mac, profile.as_deref()).await
            }
            Self::AssignInterface(interface, profile) => {
                ntce::filter::plan_assign_interface(domain, &interface, &profile).await
            }
            Self::AssignInterfaceRemove(interface, profile) => {
                ntce::filter::plan_remove_assign_interface(domain, &interface, profile.as_deref())
                    .await
            }
        }
    }
}
