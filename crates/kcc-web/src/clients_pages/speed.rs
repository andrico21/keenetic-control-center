//! The speed limits on the clients page: a limit per client, keyed by its MAC address, and
//! the one limit shared by every client the router has not registered.
//!
//! The region under the clients table lists the limits and offers Set, Change and Remove to
//! the roles that may change clients. A change names the client by its MAC address in the
//! query or the form; a removal reads the router again and answers 404 for an address it
//! lists no limit for, so nothing is sent and no other client's limit is ever removed.
//! [`client`] holds the handlers of a client's limit, [`unregistered`] those of the limit of
//! every unregistered client.

pub(super) mod client;
pub(super) mod unregistered;

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_domain::{
    ChangeOp, Result as DomainResult, RouterCtx, clients,
    traffic_shape::{
        self,
        model::{Limit, Shape, SpeedLimit},
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use crate::{
    markup::Rendered,
    page::{Localize as _, Shell},
    page_kit::{
        change::Applied,
        context::fragment_shell,
        form::{FormDialog, Input},
        request::{Params, rendered, with_query},
        submit::{Invalid, Planned},
    },
};

/// Longest schedule name accepted, in characters.
const NAME_CHARS: usize = 64;

/// The limit as a sentence: the rate, the two rates of an asymmetric limit, the schedule.
pub(crate) fn limit_text(locale: Locale, limit: &Limit) -> String {
    let mut args = FluentArgs::new();
    let rate = limit.rate.unwrap_or_default();
    let mut text = if let Some(upstream) = limit.asymmetric {
        args.set("first", rate);
        args.set("last", upstream);
        tr(locale, keys::WEB_OPTIONS_LIMIT_SPLIT, Some(&args))
    } else {
        args.set("value", rate);
        tr(locale, keys::WEB_OPTIONS_LIMIT_VALUE, Some(&args))
    };
    if let Some(schedule) = limit.schedule.as_deref().filter(|name| !name.is_empty()) {
        let mut scheduled = FluentArgs::new();
        scheduled.set("value", text);
        scheduled.set("name", schedule.to_owned());
        text = tr(locale, keys::WEB_OPTIONS_LIMIT_SCHEDULED, Some(&scheduled));
    }
    text
}

/// The typed rate, upload rate and schedule as a limit, or each finding at its field.
///
/// # Errors
///
/// Returns the findings: a rate or upload rate that is not a whole number in the range
/// [`SpeedLimit`] allows, a schedule that is not one router name.
pub(crate) fn checked_shape(params: &Params, schedule: bool) -> Result<Shape, Invalid> {
    let mut findings = Vec::new();
    let typed_rate = number(params.text("rate"));
    if typed_rate.is_none() {
        findings.push(("rate", keys::WEB_OPTIONS_ERROR_RATE));
    }
    let upstream_text = params.text("upstream").trim();
    let upstream = number(upstream_text);
    if !upstream_text.is_empty() && upstream.is_none() {
        findings.push(("upstream", keys::WEB_OPTIONS_ERROR_RATE));
    }
    let name_text = params.text("schedule").trim();
    let name = (!name_text.is_empty() && schedule)
        .then(|| {
            name_text
                .parse()
                .ok()
                .filter(|_found| name_text.chars().count() <= NAME_CHARS)
        })
        .flatten();
    if schedule && !name_text.is_empty() && name.is_none() {
        findings.push(("schedule", keys::WEB_OPTIONS_ERROR_NAME));
    }
    match typed_rate {
        Some(rate) if findings.is_empty() => {
            let mut shape = Shape::new(rate);
            if let Some(typed_upstream) = upstream {
                shape = shape.with_upstream(typed_upstream);
            }
            if let Some(schedule_name) = name {
                shape = shape.with_schedule(schedule_name);
            }
            Ok(shape)
        }
        Some(_) | None => Err(Invalid::from(findings)),
    }
}

/// `text` as a speed limit, when it is a whole number in range.
fn number(text: &str) -> Option<SpeedLimit> {
    let kilobits = text.trim().parse::<u32>().ok()?;
    SpeedLimit::new(kilobits).ok()
}

/// The dialog of a limit: the typed or current values, the client's address when the
/// limit is a client's.
fn dialog(
    locale: Locale,
    post_to: String,
    title: MessageKey,
    form: &Params,
    mac: Option<&str>,
) -> FormDialog {
    let value = |name: &str| form.text(name).to_owned();
    let mut dialog = FormDialog::new(locale, title, post_to);
    if let Some(address) = mac {
        dialog = dialog.with_input(
            Input::new("mac", keys::WEB_CLIENTS_SPEED_MAC, address.to_owned())
                .rule(keys::WEB_CLIENTS_SPEED_MAC_ERROR),
        );
    }
    dialog = dialog
        .with_input(
            Input::new("rate", keys::WEB_OPTIONS_RATE, value("rate"))
                .number(i64::from(SpeedLimit::MIN), i64::from(SpeedLimit::MAX))
                .rule(keys::WEB_OPTIONS_ERROR_RATE),
        )
        .with_input(
            Input::new("upstream", keys::WEB_OPTIONS_UPSTREAM, value("upstream"))
                .number(i64::from(SpeedLimit::MIN), i64::from(SpeedLimit::MAX))
                .optional()
                .rule(keys::WEB_OPTIONS_ERROR_RATE)
                .help(keys::WEB_OPTIONS_UPSTREAM_HELP),
        );
    if mac.is_some() {
        dialog = dialog.with_input(
            Input::new("schedule", keys::WEB_OPTIONS_SCHEDULE, value("schedule"))
                .max_chars(NAME_CHARS)
                .optional()
                .rule(keys::WEB_OPTIONS_ERROR_NAME)
                .help(keys::WEB_OPTIONS_SCHEDULE_HELP),
        );
    }
    dialog.refusing_at("rate")
}

/// The values a limit's dialog starts with.
pub(crate) fn prefill(limit: Option<&Limit>) -> Params {
    let text = |value: Option<u64>| value.map_or_else(String::new, |found| found.to_string());
    Params::of(vec![
        ("rate".to_owned(), text(limit.and_then(|found| found.rate))),
        (
            "upstream".to_owned(),
            text(limit.and_then(|found| found.asymmetric)),
        ),
        (
            "schedule".to_owned(),
            limit
                .and_then(|found| found.schedule.clone())
                .unwrap_or_default(),
        ),
    ])
}

/// The limits under the clients table (`partials/clients_speed.html`).
#[derive(Template)]
#[template(path = "partials/clients_speed.html")]
pub(crate) struct SpeedRegion {
    /// Locale carrier.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// One row per limited client: its address, its name, the limit as a sentence.
    rows: Vec<(String, Option<String>, String)>,
    /// The limit of unregistered clients as a sentence, when set.
    unregistered: Option<String>,
    /// Whether the role may change limits.
    edit: bool,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(SpeedRegion);
fragment!(SpeedRegion);

impl SpeedRegion {
    /// The limits `domain`'s router keeps, with the names of the clients that have them.
    ///
    /// # Errors
    ///
    /// Returns the read's failure.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        router: &str,
        locale: Locale,
    ) -> DomainResult<Self> {
        let shapes = traffic_shape::read_shapes(domain).await?;
        let known = clients::read_clients(domain).await.unwrap_or_default();
        let rows = shapes
            .hosts
            .iter()
            .filter_map(|row| {
                let mac = row.mac.clone()?;
                let name = known
                    .iter()
                    .find(|client| {
                        client
                            .mac
                            .as_deref()
                            .is_some_and(|found| found.eq_ignore_ascii_case(&mac))
                    })
                    .and_then(|client| client.name.clone())
                    .filter(|found| !found.is_empty());
                Some((mac, name, limit_text(locale, &row.limit)))
            })
            .collect();
        Ok(Self {
            shell: fragment_shell(locale),
            router: router.to_owned(),
            rows,
            unregistered: shapes
                .unregistered
                .as_ref()
                .map(|limit| limit_text(locale, limit)),
            edit: false,
            oob: false,
        })
    }

    /// Offers Set, Change and Remove when `edit`.
    pub(crate) const fn editable(mut self, edit: bool) -> Self {
        self.edit = edit;
        self
    }

    /// The region read back after a change, for an out-of-band swap; a failed read leaves
    /// the page's region as it is.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read_back(
        domain: &RouterCtx,
        router: &str,
        locale: Locale,
    ) -> Option<Rendered> {
        match Self::read(domain, router, locale).await {
            Ok(mut region) => {
                region.edit = true;
                region.oob = true;
                rendered(&region)
            }
            Err(error) => {
                tracing::warn!(%error, router, "speed limits not read back");
                None
            }
        }
    }

    /// The address of a limit's change or removal.
    fn address(&self, action: &str, mac: &str) -> String {
        with_query(
            &format!("/ui/r/{}/clients/{action}", self.router),
            &[("mac", mac)],
        )
    }
}

/// The work of applying a planned speed-limit change and reading it back.
pub(super) fn applied(operation: ChangeOp) -> Planned {
    let operations = [operation.clone()];
    Planned::working(&operations, move |changes, _context| {
        Box::pin(async move {
            traffic_shape::apply(changes, &operation)
                .await
                .map(|result| Applied::Cli {
                    unsaved: result.unsaved,
                    responses: result.responses,
                })
        })
    })
}

/// The client address the request names: the query's, else the form's.
fn address(params: &Params) -> String {
    params.text("mac").trim().to_ascii_lowercase()
}
