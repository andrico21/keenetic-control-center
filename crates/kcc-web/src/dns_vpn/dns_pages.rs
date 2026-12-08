//! The DNS pages at `/ui/r/{router}/dns`: the tabs, their dialogs and their changes.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    DomainError, RouterCtx,
    dns::{self, DnsChange},
    interfaces,
};
use kcc_i18n::keys;

use super::{
    dns_checks::Planned as Checked,
    dns_forms::{Choices, DnsForm},
    dns_read::DnsState,
    dns_tabs,
    flow::{Answers, Closed, InRegion, Viewer, Visit, unreadable},
    region::Region,
    screen::{Page, Tab, read_back},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors::{self, Kind},
    page_kit::{
        action::{Action, Operation},
        change::Change,
        confirm::Resubmit,
        context::Caller,
        failure::plan_failure,
        family::Family,
        form::{Errors, FormDialog},
        gate::Controls,
        read_failure::domain_problem,
        request::{Params, missing, shown_query},
        respond::Answer,
        submit::{Invalid, Planned, Submission},
    },
    table::{acts::Act, rows::TableQuery},
};

/// Interception on or off, audited as `web.dns_intercept`.
const INTERCEPT: Operation = Operation::write(&dns::DESCRIPTOR, "intercept", "web.dns_intercept");

/// `GET /ui/r/{router}/dns`: the servers tab.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn servers(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<TableQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let caller = Caller::new(&headers, &current, &user);
    show(
        Visit::new(&state, &user, &router).with_table_query(query),
        caller,
        Tab::Servers,
    )
    .await
}

/// `GET /ui/r/{router}/dns/{tab}`: the filtering, records, lists or routes tab.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn tab(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    Query(query): Query<TableQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let caller = Caller::new(&headers, &current, &user);
    let visit = Visit::new(&state, &user, &router).with_table_query(query);
    match Tab::dns(&slug) {
        Some(found) => show(visit, caller, found).await,
        None => errors::response(Kind::NotFound, visit.shell(caller, Tab::Servers).await),
    }
}

/// The page of the DNS `tab`.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn show(visit: Visit<'_>, caller: Caller<'_>, tab: Tab) -> Response {
    let shell = visit.shell(caller, tab).await;
    let locale = visit.locale();
    let router = visit.router().to_owned();
    let (region, actions) = match visit.open(dns::DESCRIPTOR.write_ops).await {
        Ok((ctx, viewer)) => region(&ctx, tab, &viewer).await,
        Err(Closed::Refused(refusal)) => return refusal.page(shell),
        Err(Closed::Unreadable(problem)) => (Region::unread(locale, &problem), Vec::new()),
    };
    errors::render(&Page::new(shell, (router, tab), region).with_actions(actions))
}

/// The region of `tab` and its page actions, read from the router of `ctx`.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn region(ctx: &RouterCtx, tab: Tab, viewer: &Viewer) -> (Region, Vec<Act>) {
    match DnsState::read(ctx).await {
        Ok(state) => dns_tabs::tab(&state, tab, viewer),
        Err(error) => (
            Region::unread(viewer.locale(), &domain_problem(&error)),
            Vec::new(),
        ),
    }
}

/// `GET /ui/r/{router}/dns/form/{form}`: a DNS dialog; the query fills its fields.
///
/// # Errors
///
/// Answers 404 for a dialog the page does not have, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    Query(prefill): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let form = DnsForm::from_slug(&slug).ok_or_else(missing)?;
    let values = Params::of(prefill);
    let action = form.operation(&values).open(&state, &user, &router).await?;
    Ok(again(form, &action, &values).await?.show())
}

/// `POST /ui/r/{router}/dns/form/{form}`: checks the values, plans the change with the DNS
/// domain, runs it and answers with its outcome and the tab read back.
///
/// # Errors
///
/// Answers the dialog with its errors (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn submit(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let form = DnsForm::from_slug(&slug).ok_or_else(missing)?;
    let values = Params::of(pairs);
    let action = form.operation(&values).open(&state, &user, &router).await?;
    let locale = action.locale();
    let checked = match form.check(&values) {
        Ok(planned) => unlisted(form, &action, planned).await?,
        Err(refused) => Err(refused),
    };
    let invalid = match &checked {
        Ok(_) => None,
        Err(_) => Some(again(form, &action, &values).await?),
    };
    let answers = Answers::new(invalid, (form, &router), &values);
    let resubmit = Resubmit::new(format!("/ui/r/{router}/dns/form/{slug}"), "#page-outcome");
    Ok(Submission::new(action, &values, answers, resubmit)
        .submit(
            |_values| checked.map_err(Invalid::from),
            async |change, ctx| {
                let operation = change.plan(ctx)?;
                let request = dns::change_request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |ctx| {
                let viewer = Viewer::new(&router, locale, controls(ctx, &user, &router))
                    .with_table_query(shown_query(&headers));
                read_back(region(ctx, form.tab(), &viewer).await)
            },
        )
        .await)
}

/// `POST /ui/r/{router}/dns/intercept`: turns DNS interception on (`enabled=on`) or off.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn intercept(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let values = Params::of(pairs);
    let action = INTERCEPT.open(&state, &user, &router).await?;
    let locale = action.locale();
    let resubmit = Resubmit::new(
        values.again(&format!("/ui/r/{router}/dns/intercept")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &values, InRegion, resubmit)
        .submit(
            |submitted| match submitted.text("enabled") {
                "on" => Ok(true),
                "off" => Ok(false),
                _ => Err(Invalid::at("enabled", keys::WEB_DNS_ERROR_CHOICE)),
            },
            async |enabled, ctx| {
                let operation = dns::plan_change(ctx, &DnsChange::Intercept { enabled })?;
                let request = dns::change_request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |ctx| {
                let viewer = Viewer::new(&router, locale, controls(ctx, &user, &router))
                    .with_table_query(shown_query(&headers));
                read_back(region(ctx, Tab::Filtering, &viewer).await)
            },
        )
        .await)
}

/// `planned` with a filter's interface spelled as its row, or the field error of a listed entry.
///
/// # Errors
///
/// Answers the failure, in the page's outcome region, when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn unlisted(
    form: DnsForm,
    action: &Action<'_>,
    planned: Checked,
) -> Result<Result<Checked, Errors>, Answer> {
    let Checked::Change(change) = &planned else {
        return Ok(Ok(planned));
    };
    let ctx = action.context().await?;
    match dns::require_listed(&ctx, change).await {
        Ok(spelled) => Ok(Ok(Checked::Change(spelled))),
        Err(DomainError::DnsEntryExists) => {
            let field = if form == DnsForm::Route {
                "list"
            } else {
                "name"
            };
            Ok(Err(vec![(field, keys::WEB_DNS_ERROR_EXISTS)]))
        }
        Err(error) => {
            let failure = plan_failure(Family::Changes, action.locale(), &error);
            Err(Answer::from(unreadable(failure, action.locale())))
        }
    }
}

/// What the role may change on `router` through the DNS domain, as `ctx`'s catalog has it.
pub(super) fn controls(ctx: &RouterCtx, user: &CurrentUser, router: &str) -> Controls {
    Controls::new(user.role(), router)
        .with_operations(dns::DESCRIPTOR.write_ops, Some(&ctx.catalog))
}

/// The dialog of `form` for `action`, filled with `values`; the lists, profiles and
/// interfaces it offers are read from the router.
///
/// # Errors
///
/// Answers the failure, in the page's outcome region, when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn again(form: DnsForm, action: &Action<'_>, values: &Params) -> Result<FormDialog, Answer> {
    let locale = action.locale();
    let choices = if form.reads_choices() {
        let ctx = action.context().await?;
        offered(form, &ctx).await.map_err(|error| {
            let failure = plan_failure(Family::Changes, locale, &error);
            Answer::from(unreadable(failure, locale))
        })?
    } else {
        Choices::default()
    };
    Ok(form
        .dialog(action.router(), locale, &choices)
        .values(values))
}

/// The lists, profiles and interfaces the dialog of `form` offers, read through `ctx`;
/// none for a dialog that offers none.
///
/// # Errors
///
/// Returns the router's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn offered(form: DnsForm, ctx: &RouterCtx) -> Result<Choices, DomainError> {
    if !form.reads_choices() {
        return Ok(Choices::default());
    }
    let state = DnsState::read(ctx).await?;
    let lists = state
        .lists()?
        .iter()
        .map(|list| list.name.clone())
        .collect();
    let profiles = state
        .profiles()
        .iter()
        .map(|entry| entry.name().to_owned())
        .collect();
    let found = interfaces::read_interfaces(ctx).await?;
    Ok(Choices::new(lists, profiles, found.into_keys().collect()))
}
