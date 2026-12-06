//! The link settings of an Ethernet port on its interface drawer: speed, duplex, flow control
//! and link aggregation.
//!
//! A link setting renegotiates the link, so it can cut a client off, kcc included. It is
//! planned with the management verdict kcc detects: when the port carries kcc's own
//! connection (or the router cannot tell) the kit asks first, with the fail-safe
//! explanation, and the change runs inside the router's fail-safe timer. The confirmation
//! sends the choice again from its own address, so the value survives the dialog being
//! replaced. A port setting names one port and is read back from that port's own line.
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET|POST /ui/r/{router}/network/link/{speed|duplex|flowcontrol|link-group}?name=`:
//!   the dialog and the change (`Write`, a management change on the management port).

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::interfaces::{
    self,
    port_link::{self, Duplex, Kind, Setting, Speed},
};
use kcc_i18n::{bundle::MessageKey, keys};

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{Subject, refreshed, unread},
    net_pages::Call,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Invalid, Planned, Submission},
    },
};

/// The choice that returns a setting to the router's default.
const RESET: &str = "reset";

/// What a submitted link form asks for.
#[derive(Debug, Clone, Copy)]
enum Wanted {
    /// A value.
    Set(Setting),
    /// The router's default.
    Reset(Kind),
}

/// A link setting of the drawer.
#[derive(Debug, Clone, Copy)]
enum Link {
    /// The speed.
    Speed,
    /// The duplex mode.
    Duplex,
    /// Flow control.
    FlowControl,
    /// Link aggregation.
    Aggregation,
}

impl Link {
    /// The setting named by the route segment `slug`.
    fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "speed" => Some(Self::Speed),
            "duplex" => Some(Self::Duplex),
            "flowcontrol" => Some(Self::FlowControl),
            "link-group" => Some(Self::Aggregation),
            _ => None,
        }
    }

    /// The route segment.
    const fn slug(self) -> &'static str {
        match self {
            Self::Speed => "speed",
            Self::Duplex => "duplex",
            Self::FlowControl => "flowcontrol",
            Self::Aggregation => "link-group",
        }
    }

    /// The interfaces domain's write, with its audit action id.
    const fn operation(self) -> Operation {
        match self {
            Self::Speed => {
                Operation::write(&interfaces::DESCRIPTOR, "speed", "web.interface_speed")
            }
            Self::Duplex => {
                Operation::write(&interfaces::DESCRIPTOR, "duplex", "web.interface_duplex")
            }
            Self::FlowControl => Operation::write(
                &interfaces::DESCRIPTOR,
                "flowcontrol",
                "web.interface_flowcontrol",
            ),
            Self::Aggregation => Operation::write(
                &interfaces::DESCRIPTOR,
                "link_group",
                "web.interface_link_group",
            ),
        }
    }

    /// The dialog's title.
    const fn title(self) -> MessageKey {
        match self {
            Self::Speed => keys::WEB_NETWORK_LINK_SPEED_TITLE,
            Self::Duplex => keys::WEB_NETWORK_LINK_DUPLEX_TITLE,
            Self::FlowControl => keys::WEB_NETWORK_LINK_FLOWCONTROL_TITLE,
            Self::Aggregation => keys::WEB_NETWORK_LINK_GROUP_TITLE,
        }
    }

    /// The dialog of `subject` with `value` chosen (or `on` ticked).
    fn dialog(self, subject: Subject<'_>, value: &str, on: bool) -> FormDialog {
        let locale = subject.locale();
        let choice = |slug: &str, label: MessageKey| Choice::word(locale, slug, label);
        let default = || choice(RESET, keys::WEB_SYSTEM_OPTIONS_DEFAULT);
        let form = FormDialog::network(
            locale,
            subject.title(self.title()),
            subject.url(&format!("network/link/{}", self.slug()), &[]),
        );
        match self {
            Self::Speed => form.with_input(
                Input::new("value", keys::WEB_NETWORK_LINK_SPEED, value.to_owned())
                    .select(vec![
                        choice("auto", keys::WEB_NETWORK_LINK_AUTO),
                        choice("10", keys::WEB_NETWORK_LINK_SPEED_10),
                        choice("100", keys::WEB_NETWORK_LINK_SPEED_100),
                        choice("1000", keys::WEB_NETWORK_LINK_SPEED_1000),
                        default(),
                    ])
                    .help(keys::WEB_NETWORK_LINK_HELP),
            ),
            Self::Duplex => form.with_input(
                Input::new("value", keys::WEB_NETWORK_LINK_DUPLEX, value.to_owned())
                    .select(vec![
                        choice("auto", keys::WEB_NETWORK_LINK_AUTO),
                        choice("full", keys::WEB_NETWORK_LINK_DUPLEX_FULL),
                        choice("half", keys::WEB_NETWORK_LINK_DUPLEX_HALF),
                        default(),
                    ])
                    .help(keys::WEB_NETWORK_LINK_HELP),
            ),
            Self::FlowControl => form.with_input(
                Input::check("enabled", keys::WEB_NETWORK_LINK_FLOWCONTROL_ON, on)
                    .help(keys::WEB_NETWORK_LINK_HELP),
            ),
            Self::Aggregation => form.with_input(
                Input::check("enabled", keys::WEB_NETWORK_LINK_GROUP_ON, on)
                    .help(keys::WEB_NETWORK_LINK_HELP),
            ),
        }
    }

    /// What the submitted form asks for.
    ///
    /// # Errors
    ///
    /// Returns the finding that stops the change: a value the dialog does not offer.
    fn check(self, params: &Params) -> Result<Wanted, Invalid> {
        let on = params.get("enabled").is_some_and(|value| !value.is_empty());
        let word = params.text("value");
        let wrong = || Invalid::at("value", keys::WEB_NETWORK_LINK_ERROR);
        match self {
            Self::Speed if word == RESET => Ok(Wanted::Reset(Kind::Speed)),
            Self::Speed => Speed::from_word(word)
                .map(|speed| Wanted::Set(Setting::Speed(speed)))
                .ok_or_else(wrong),
            Self::Duplex if word == RESET => Ok(Wanted::Reset(Kind::Duplex)),
            Self::Duplex => Duplex::from_word(word)
                .map(|mode| Wanted::Set(Setting::Duplex(mode)))
                .ok_or_else(wrong),
            Self::FlowControl if on => Ok(Wanted::Set(Setting::FlowControl)),
            Self::FlowControl => Ok(Wanted::Reset(Kind::FlowControl)),
            Self::Aggregation if on => Ok(Wanted::Set(Setting::Aggregation)),
            Self::Aggregation => Ok(Wanted::Reset(Kind::Aggregation)),
        }
    }
}

/// `GET /ui/r/{router}/network/link/{setting}?name=`: the dialog.
///
/// # Errors
///
/// Answers 404 for a setting or interface name the page does not have, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let link = Link::from_slug(&slug).ok_or_else(missing)?;
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = link.operation().open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let interface = interfaces::read_interface(&domain, &name)
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    let on = interface
        .extra
        .get("link-group")
        .and_then(|group| group.get("enabled"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let subject = Subject::new(&router, &name, action.locale());
    Ok(link.dialog(subject, "auto", on).show())
}

/// `POST /ui/r/{router}/network/link/{setting}?name=`: asks with the fail-safe explanation,
/// then plans the setting with the detected management verdict and runs it.
///
/// # Errors
///
/// Answers the dialog with its field error (422) for a value the page does not offer, 404
/// for a missing interface name or setting, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn change(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let link = Link::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = link.operation().open(&state, &user, &router).await?;
    let subject = Subject::new(&router, &name, action.locale());
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/network/link/{slug}"),
            &[
                ("name", name.as_str()),
                ("value", params.text("value")),
                ("enabled", params.text("enabled")),
            ],
        ),
        "#page-outcome",
    );
    let call = Call::new(&state, &user, &router, &headers);
    Ok(Submission::new(
        action,
        &params,
        link.dialog(subject, params.text("value"), false),
        resubmit,
    )
    .submit(
        |typed| link.check(typed),
        async |wanted, domain| {
            let operation = match wanted {
                Wanted::Set(setting) => port_link::plan(domain, &name, setting).await?,
                Wanted::Reset(kind) => port_link::plan_reset(domain, &name, kind).await?,
            };
            let request = interfaces::change_request(&name, &operation)?;
            Ok(Planned::of(&[operation], Change::Cli(request)))
        },
        async |domain| refreshed(call, domain).await,
    )
    .await)
}
