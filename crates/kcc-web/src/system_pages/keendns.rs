//! KeenDNS at `/ui/r/{router}/system/keendns`: the router's KeenDNS name and its state,
//! with Book and Release, the remote access level, and web proxy entries that publish a
//! home device under the name.
//!
//! Booking and releasing are writes; releasing the name kcc reaches the router by is a
//! management change. The access level and proxy entries change how the router and the
//! home network are reached from outside: they are management changes too. A management
//! change needs the change's own `Write`, asks first and runs inside the fail-safe timer.

use askama::Template;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_app::permissions::Permission;
use kcc_domain::{RouterCtx, keendns, keendns::access};
use kcc_i18n::keys;

use super::{
    keendns_entries::EntriesPanel,
    shared::Visit,
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    markup::Rendered,
    page::{Localize as _, Shell},
    page_kit::{
        context::fragment_shell,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::rendered,
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/system_keendns.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why KeenDNS could not be read.
    problem: Option<ReadProblem>,
    /// The name and its state.
    status: Option<StatusPanel>,
    /// The published web applications.
    entries: Option<EntriesPanel>,
    /// What the role may change.
    controls: Controls,
}

localized!(Page);

/// The panels a change sends again out of band: the name and the published entries.
#[derive(Template)]
#[template(path = "partials/system_keendns_refreshed.html")]
struct Refreshed {
    /// Locale carrier.
    shell: Shell,
    /// The name panel.
    status: Rendered,
    /// The entries panel, when the router could be read.
    entries: Option<Rendered>,
}

localized!(Refreshed);
fragment!(Refreshed);

/// The name panel; a change sends it again out of band.
#[derive(Template)]
#[template(path = "partials/system_keendns_status.html")]
pub(crate) struct StatusPanel {
    /// Locale carrier.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The booked full name.
    name: Option<String>,
    /// The registration state as the router reports it.
    state: Option<String>,
    /// Whether a name is booked.
    booked: bool,
    /// The name action the role may take.
    offer: Offer,
    /// Whether the role may obtain a transfer code for the booked name.
    code: bool,
    /// Whether the panel replaces the page's out of band.
    oob: bool,
}

/// The name action the panel offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Offer {
    /// Nothing the role may do.
    Nothing,
    /// Book a name.
    Book,
    /// Release the booked name.
    Release,
}

localized!(StatusPanel);
fragment!(StatusPanel);

/// What the role may change on the KeenDNS page of `router`.
pub(crate) fn controls(user: &CurrentUser, router: &str, domain: &RouterCtx) -> Controls {
    Controls::new(user.role(), router)
        .with_operations(keendns::DESCRIPTOR.write_ops, Some(&domain.catalog))
}

impl StatusPanel {
    /// The booked full name.
    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The registration state.
    fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }

    /// Whether the panel offers Book.
    fn books(&self) -> bool {
        self.offer == Offer::Book
    }

    /// Whether the panel offers Release.
    fn releases(&self) -> bool {
        self.offer == Offer::Release
    }
}

/// Who looks at the KeenDNS page of which router.
pub(crate) struct Viewer<'call> {
    /// The signed-in user.
    user: &'call CurrentUser,
    /// Router profile id.
    router: &'call str,
}

impl<'call> Viewer<'call> {
    /// `user` looking at the KeenDNS page of `router`.
    pub(crate) const fn new(user: &'call CurrentUser, router: &'call str) -> Self {
        Self { user, router }
    }

    /// The name panel read through `domain`.
    ///
    /// # Errors
    ///
    /// Returns the message to show when the router did not answer.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    async fn panel(&self, domain: &RouterCtx) -> Result<StatusPanel, ReadProblem> {
        let found = keendns::read_status(domain).await.map_err(|error| {
            tracing::warn!(%error, "KeenDNS could not be read");
            domain_problem(&error)
        })?;
        let allowed = controls(self.user, self.router, domain);
        let booked = found.booked.unwrap_or(false);
        let name = found
            .label_and_domain()
            .map(|(label, zone)| format!("{label}.{zone}"))
            .or_else(|| found.name.clone().filter(|name| !name.is_empty()));
        Ok(StatusPanel {
            shell: fragment_shell(self.user.locale()),
            router: self.router.to_owned(),
            name,
            state: found.status,
            booked,
            code: booked
                && allowed.holds(Permission::Write)
                && allowed.holds(Permission::RevealSecrets),
            offer: if booked && allowed.allows("drop_name") {
                Offer::Release
            } else if !booked && allowed.allows("book_name") {
                Offer::Book
            } else {
                Offer::Nothing
            },
            oob: false,
        })
    }

    /// The name panel read again through `domain` after a change, out of band.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn refreshed(&self, domain: &RouterCtx) -> Option<Rendered> {
        let panel = self.panel(domain).await.ok()?;
        let status = rendered(&StatusPanel { oob: true, ..panel })?;
        let entries = self
            .entries(domain)
            .await
            .and_then(EntriesPanel::out_of_band);
        rendered(&Refreshed {
            shell: fragment_shell(self.user.locale()),
            status,
            entries,
        })
    }

    /// The published web applications read through `domain`; none when the router could
    /// not be read, which the status panel already says.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    async fn entries(&self, domain: &RouterCtx) -> Option<EntriesPanel> {
        let found = access::read_access(domain)
            .await
            .inspect_err(|error| tracing::warn!(%error, "KeenDNS entries could not be read"))
            .ok()?;
        let allowed = controls(self.user, self.router, domain);
        Some(EntriesPanel::of(
            self.router,
            &found,
            (&allowed, self.user.locale()),
        ))
    }
}

/// `GET /ui/r/{router}/system/keendns`: the name, remote access and proxy entries.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let (shell, reading) = match Visit::new(&headers, &current, &user)
        .open(&state, &router)
        .await
    {
        Ok(opened) => opened,
        Err(refusal) => return refusal.into_response(),
    };
    let mut page = Page {
        shell,
        tabs: TabBar::new(router.clone(), Tab::KeenDns),
        router: router.clone(),
        problem: None,
        status: None,
        entries: None,
        controls: Controls::default(),
    };
    match reading {
        Ok((_, domain)) => {
            page.controls = controls(&user, &router, &domain);
            match Viewer::new(&user, &router).panel(&domain).await {
                Ok(panel) => page.status = Some(panel),
                Err(message) => page.problem = Some(message),
            }
            page.entries = Viewer::new(&user, &router).entries(&domain).await;
        }
        Err(message) => page.problem = Some(message),
    }
    errors::render(&page)
}
