//! The mesh page at `/ui/r/{router}/mesh`.
//!
//! The members of the router's mesh Wi-Fi system with their name, model, mode, address,
//! firmware, clients and internet reachability, and their status when the router reports
//! it. Check for updates and Update firmware are ordinary changes. Restart is
//! destructive: it needs the router name typed, then runs the mesh domain's terminal
//! member restart, whose own confirmation is satisfied by the one the user gave here. Remove
//! is destructive too ([`crate::net_mesh_remove`]).

use askama::Template;
use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_domain::{ChangeOp, DomainError, RouterCtx, components, mesh};
use kcc_i18n::keys;
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    markup::Rendered,
    net_mesh_remove,
    net_mesh_settings::{Gates, SettingsTables, tables},
    net_mesh_table::mesh_view,
    net_pages::{Call, Tab, Tabs, Viewer},
    page::{Localize as _, Shell},
    page_kit::{
        action::Operation,
        change::{Applied, Change},
        confirm::Resubmit,
        context,
        context::{Caller, fragment_shell},
        family::Family,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::{Params, missing, rendered, with_query},
        respond::Answer,
        submit::{Formless, Planned, Submission},
    },
    table::view::TableView,
};

/// Checking a member for updates, audited as `web.mesh_update_check`.
const CHECK: Operation =
    Operation::write(&mesh::DESCRIPTOR, "update_check", "web.mesh_update_check");

/// Updating a member's firmware, audited as `web.mesh_update_start`.
const UPDATE: Operation =
    Operation::write(&mesh::DESCRIPTOR, "update_start", "web.mesh_update_start");

/// Restarting a member, audited as `web.mesh_reboot`.
const RESTART: Operation = Operation::write(&mesh::DESCRIPTOR, "member_reboot", "web.mesh_reboot");

/// A mesh domain planner of an ordinary member action.
type Planner = fn(&RouterCtx, &str) -> Result<ChangeOp, DomainError>;

/// The page.
#[derive(Template)]
#[template(path = "pages/net_mesh.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The network pages' tab bar.
    tabs: Tabs,
    /// The members, when the router answered.
    listing: Option<Listing>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
}

localized!(Page);

/// `GET /ui/r/{router}/mesh`: the mesh members and the actions the role may run.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(&state, Tab::Mesh.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let mut page = Page {
        shell,
        tabs: Tabs::new(&router, Tab::Mesh),
        router: router.clone(),
        listing: None,
        problem: None,
    };
    match target.context(&state).await {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(mesh::DESCRIPTOR.write_ops, Some(facts.catalog()));
            let updates = Controls::new(user.role(), &router)
                .with_operations(components::DESCRIPTOR.write_ops, Some(facts.catalog()));
            let viewer = Call::new(&state, &user, &router, &headers).viewer(controls);
            match Listing::read(&domain, viewer, &updates).await {
                Ok(listing) => page.listing = Some(listing),
                Err(error) => {
                    tracing::warn!(%error, "mesh page: router read failed");
                    page.problem = Some(domain_problem(&error));
                }
            }
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}

/// The members read back after a change, out of band.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn refreshed(call: Call<'_>, domain: &RouterCtx) -> Option<Rendered> {
    let controls = Controls::new(call.user().role(), call.router())
        .with_operations(mesh::DESCRIPTOR.write_ops, Some(&domain.catalog));
    let updates = Controls::new(call.user().role(), call.router())
        .with_operations(components::DESCRIPTOR.write_ops, Some(&domain.catalog));
    let listing = Listing::read(domain, call.viewer(controls), &updates)
        .await
        .inspect_err(|error| tracing::warn!(%error, "mesh read-back failed"))
        .ok()?;
    rendered(&listing.out_of_band())
}

/// The members; a change sends them again out of band.
#[derive(Template)]
#[template(path = "partials/net_mesh_region.html")]
struct Listing {
    /// Locale carrier.
    shell: Shell,
    /// The members.
    table: TableView,
    /// The settings of the mesh as a whole; none when the router could not be read for
    /// them.
    settings: Option<SettingsTables>,
    /// Where the transition log is.
    log_href: String,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Listing);
fragment!(Listing);

impl Listing {
    /// Reads the members of the router of `domain`.
    ///
    /// # Errors
    ///
    /// Returns the router's error.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    async fn read(
        domain: &RouterCtx,
        viewer: Viewer,
        updates: &Controls,
    ) -> Result<Self, DomainError> {
        let members = mesh::read_members(domain).await?;
        let settings = mesh::settings::read_settings(domain)
            .await
            .inspect_err(|error| tracing::warn!(%error, "mesh page: settings read failed"))
            .ok();
        let (router, locale, controls) = viewer.into_parts();
        let gates = Gates {
            mesh: &controls,
            components: updates,
        };
        Ok(Self {
            shell: fragment_shell(locale),
            table: mesh_view(&router, &members, (&controls, locale)),
            settings: settings.map(|found| tables(&router, &found, &members, (&gates, locale))),
            log_href: format!("/ui/r/{router}/mesh/log"),
            oob: false,
        })
    }

    /// The region as an out-of-band replacement of the page's.
    const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}

/// `POST /ui/r/{router}/mesh/action?name=&do=check|update|restart|remove`: a member action.
///
/// # Errors
///
/// Answers 404 for a missing member name or action, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn action(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let member = params.object("name")?;
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Mesh);
    let (operation, plan): (Operation, Planner) = match params.get("do") {
        Some("check") => (CHECK, mesh::plan_update_check),
        Some("update") => (UPDATE, mesh::plan_update_start),
        Some("restart") => return restart(call, &member, &params).await,
        Some("remove") => return net_mesh_remove::remove(call, &member, &params).await,
        Some(_) | None => return Err(missing()),
    };
    let action = operation.open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/mesh/action")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), domain| {
                let planned = plan(domain, member.as_str())?;
                let request = mesh::change_request(&planned)?;
                Ok(Planned::of(&[planned], Change::Cli(request)))
            },
            async |domain| refreshed(call, domain).await,
        )
        .await)
}

/// Restarts `member` once the router name was typed.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: see `Action::run_planned`.
async fn restart(call: Call<'_>, member: &ObjectName, params: &Params) -> Result<Response, Answer> {
    let action = RESTART
        .open(call.state(), call.user(), call.router())
        .await?;
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{}/mesh/action", call.router()),
            &[("name", member.as_str()), ("do", "restart")],
        ),
        "#page-outcome",
    );
    let id = member.as_str().to_owned();
    Ok(Submission::new(action, params, Formless, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), _ctx| {
                Ok(Planned::described(move |changes, context| {
                    Box::pin(async move {
                        mesh::reboot_member(changes, context, &id, &id)
                            .await
                            .map(|result| Applied::Terminal(result.responses))
                            .map_err(WorkflowError::from)
                    })
                }))
            },
            async |_ctx| None,
        )
        .await)
}
