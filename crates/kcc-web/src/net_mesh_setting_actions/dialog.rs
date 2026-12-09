//! The value dialog of the mesh settings: what it sets (`Kind`), its form and its options.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{DomainError, RouterCtx, components, mesh, schedules};
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_rci::ObjectName;

use crate::{
    net_change::Subject,
    page_kit::{
        action::Operation,
        form::{Choice, FormDialog, Input},
        request::{Params, with_query},
    },
};

/// A member's update channel, audited as `web.mesh_member_channel`.
const MEMBER_CHANNEL: Operation = Operation::write(
    &mesh::DESCRIPTOR,
    "member_update_channel",
    "web.mesh_member_channel",
);

/// The automatic-update channel, audited as `web.mesh_update_channel`.
const UPDATE_CHANNEL: Operation = Operation::write(
    &components::DESCRIPTOR,
    "auto_update_channel",
    "web.mesh_update_channel",
);

/// The automatic-update schedule, audited as `web.mesh_update_schedule`.
const UPDATE_SCHEDULE: Operation = Operation::write(
    &components::DESCRIPTOR,
    "auto_update_schedule",
    "web.mesh_update_schedule",
);

/// Asking the router which update channels it offers, audited as `web.mesh_channel_list`: a
/// write-class command that the channel dialog runs as a change of its own.
const CHANNEL_LIST: Operation = Operation::planned(
    "components list-sandboxes",
    (Permission::Write, Risk::Write),
    "web.mesh_channel_list",
);

/// The catalog command whose keywords are the update channels.
const CHANNEL_COMMAND: &str = "components auto-update channel";

/// The channels offered for a member that reports none of its own.
const DEFAULT_CHANNELS: [&str; 3] = ["draft", "preview", "stable"];

/// What a value dialog sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// The automatic-update channel.
    Channel,
    /// The automatic-update schedule.
    Schedule,
    /// One member's update channel.
    Member,
}

impl Kind {
    /// The kind a request's `do` names.
    pub(super) fn of(params: &Params) -> Option<Self> {
        match params.get("do")? {
            "channel" => Some(Self::Channel),
            "schedule" => Some(Self::Schedule),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    /// The operation that changes this kind.
    pub(super) const fn operation(self) -> Operation {
        match self {
            Self::Channel => UPDATE_CHANNEL,
            Self::Schedule => UPDATE_SCHEDULE,
            Self::Member => MEMBER_CHANNEL,
        }
    }

    /// The operation that opens this kind's dialog: the channel dialog asks the router which
    /// channels it offers, an action audited on its own; the others open what they change.
    pub(super) const fn dialog_operation(self) -> Operation {
        match self {
            Self::Channel => CHANNEL_LIST,
            Self::Schedule | Self::Member => self.operation(),
        }
    }

    /// The `do` value of this kind.
    pub(super) const fn word(self) -> &'static str {
        match self {
            Self::Channel => "channel",
            Self::Schedule => "schedule",
            Self::Member => "member",
        }
    }
}

/// The dialog of `kind` for `locale`, choosing among `choices` with `value` selected.
pub(super) fn dialog(
    (router, name, locale): (&str, Option<&ObjectName>, Locale),
    kind: Kind,
    (choices, value): (Vec<Choice>, String),
) -> FormDialog {
    let mut pairs = vec![("do", kind.word())];
    if let Some(member) = name {
        pairs.push(("name", member.as_str()));
    }
    let title = match (kind, name) {
        (Kind::Member, Some(member)) => {
            Subject::new(router, member, locale).title(keys::WEB_MESH_MEMBER_CHANNEL_TITLE)
        }
        (Kind::Schedule, _) => tr(locale, keys::WEB_MESH_SCHEDULE_TITLE, None),
        (Kind::Channel | Kind::Member, _) => tr(locale, keys::WEB_MESH_CHANNEL_TITLE, None),
    };
    let label = if kind == Kind::Schedule {
        keys::WEB_MESH_UPDATE_SCHEDULE
    } else {
        keys::WEB_MESH_UPDATE_CHANNEL
    };
    FormDialog::network(
        locale,
        title,
        with_query(&format!("/ui/r/{router}/mesh/value"), &pairs),
    )
    .with_input(Input::new("value", label, value).select(choices))
}

/// The update channels the catalog accepts: the keywords of `components auto-update channel`.
pub(super) fn channel_words(domain: &RouterCtx) -> Vec<String> {
    domain
        .catalog
        .lookup(CHANNEL_COMMAND)
        .and_then(|command| command.arguments.get("channel"))
        .map_or_else(Vec::new, |argument| argument.values.clone())
}

/// The options of the value dialog of `kind`.
///
/// That is the catalog's channel words (the router's own list is asked for once, by the
/// dialog that opens, and audited); the schedules the router has; or the channels a member
/// reports.
///
/// # Errors
///
/// Returns the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn choices(
    domain: &RouterCtx,
    kind: Kind,
    member: Option<&ObjectName>,
) -> Result<Vec<Choice>, DomainError> {
    Ok(match kind {
        Kind::Channel => channel_words(domain)
            .iter()
            .map(|word| Choice::plain(word))
            .collect(),
        Kind::Schedule => schedules::read_schedules(domain)
            .await?
            .iter()
            .filter_map(|schedule| schedule.name.as_deref())
            .map(Choice::plain)
            .collect(),
        Kind::Member => {
            let reported: Vec<String> = mesh::read_members(domain)
                .await?
                .into_iter()
                .filter(|row| row.id.as_deref() == member.map(ObjectName::as_str))
                .filter_map(|row| row.extra.get("fw-update-sandboxes").cloned())
                .filter_map(|list| list.as_array().cloned())
                .flatten()
                .filter_map(|sandbox| sandbox.get("name")?.as_str().map(str::to_owned))
                .collect();
            if reported.is_empty() {
                DEFAULT_CHANNELS
                    .iter()
                    .map(|word| Choice::plain(word))
                    .collect()
            } else {
                reported.iter().map(|word| Choice::plain(word)).collect()
            }
        }
    })
}
