//! The brute-force lockout policies the security page changes: the dialog that asks for a
//! policy, what it checks and how the system domain plans the change and its removal.
//!
//! The number rules live in the domain's [`Policy`]; the page only turns the typed text into
//! numbers and shows the domain's refusal under the field it names.

use kcc_domain::{
    ChangeOp, DomainDescriptor, Result as DomainResult, RouterCtx,
    system::{
        self,
        lockout::{self, Policy, Service},
    },
};
use kcc_i18n::{keys, locale::Locale};

use crate::page_kit::{
    action::Operation,
    form::{FormDialog, Input},
    request::Params,
    submit::Invalid,
};

/// The system domain's lockout write of `service`, with its audit action id.
pub(super) const fn operation(service: Service) -> Operation {
    const SYSTEM: &DomainDescriptor = &system::DESCRIPTOR;
    Operation::write(SYSTEM, service.operation(), "web.system_lockout")
}

/// A service named by the `service` parameter, matched like the catalog matches keywords.
pub(super) fn service(params: &Params) -> Option<Service> {
    Service::from_slug(params.text("service"))
}

/// The dialog of `service`'s policy on `router`, holding the numbers the router has now.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, reads only.
pub(super) async fn dialog(
    domain: &RouterCtx,
    router: &str,
    locale: Locale,
    service: Service,
) -> FormDialog {
    let current = lockout::read(domain)
        .await
        .ok()
        .and_then(|rows| rows.into_iter().find(|row| row.service == service))
        .and_then(|row| row.configured)
        .unwrap_or_default();
    let shown = |value: Option<u64>| value.map_or_else(String::new, |number| number.to_string());
    again(
        router,
        locale,
        service,
        [
            shown(current.threshold),
            shown(current.duration),
            shown(current.observation_window),
        ],
    )
}

/// The dialog of `service` holding the `[threshold, duration, observation window]` texts.
pub(super) fn again(
    router: &str,
    locale: Locale,
    service: Service,
    [threshold, duration, window]: [String; 3],
) -> FormDialog {
    FormDialog::new(
        locale,
        keys::WEB_SYSTEM_SECURITY_LOCKOUT_DIALOG,
        format!("/ui/r/{router}/system/security/lockout"),
    )
    .intro(keys::WEB_SYSTEM_SECURITY_LOCKOUT_INTRO)
    .refusing_in_dialog()
    .with_input(Input::hidden("service", service.slug().to_owned()))
    .with_input(Input::field(
        "threshold",
        keys::WEB_SYSTEM_SECURITY_THRESHOLD,
        threshold,
    ))
    .with_input(Input::field(
        "duration",
        keys::WEB_SYSTEM_SECURITY_DURATION,
        duration,
    ))
    .with_input(Input::field(
        "observation_window",
        keys::WEB_SYSTEM_SECURITY_WINDOW,
        window,
    ))
}

/// The policy the submitted `params` ask for.
///
/// # Errors
///
/// Returns the finding that stops the change: a number the text is not, or one the domain's
/// bounds refuse, under its own field.
pub(super) fn check(params: &Params) -> Result<(Service, Policy), Invalid> {
    let service = service(params)
        .ok_or_else(|| Invalid::at("threshold", keys::WEB_SYSTEM_SECURITY_LOCKOUT_RULE))?;
    let number = |field: &'static str| {
        params
            .text(field)
            .trim()
            .parse::<u32>()
            .map_err(|_error| Invalid::at(field, keys::WEB_SYSTEM_SECURITY_LOCKOUT_RULE))
    };
    let (threshold, duration, window) = (
        number("threshold")?,
        number("duration")?,
        number("observation_window")?,
    );
    let policy = Policy::new(threshold, duration, window)
        .map_err(|_error| Invalid::at("threshold", keys::WEB_SYSTEM_SECURITY_LOCKOUT_RULE))?;
    if let Some(field) = service.bounds().refused(policy) {
        let name = if field == "observation-window" {
            "observation_window"
        } else {
            field
        };
        return Err(Invalid::at(name, keys::WEB_SYSTEM_SECURITY_LOCKOUT_RULE));
    }
    Ok((service, policy))
}

/// The plan of setting `policy` on `service`.
///
/// # Errors
///
/// Returns the domain's refusal: the catalog's findings or a failed read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn plan(
    domain: &RouterCtx,
    (service, policy): (Service, Policy),
) -> DomainResult<ChangeOp> {
    lockout::plan(domain, service, policy).await
}
