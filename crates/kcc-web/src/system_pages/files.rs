//! Files at `/ui/r/{router}/system/storage/files`.
//!
//! The page shows the volumes the router has, and the listing of one directory (`?dir=`) with
//! New folder, Remove, Copy and Erase where the role may run them and the router's catalog has
//! the command.
//!
//! Every path of a request is parsed first: a path that is not `<volume>:/<name>` with safe
//! names is answered, and nothing is asked of the router. A listing is cut at a bound and
//! says so; the router's own table is read whole.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use fluent_bundle::FluentArgs;
use kcc_app::permissions::Permission;
use kcc_domain::{
    RouterCtx,
    storage::{
        self,
        files::{self, Listing},
        path::FilePath,
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    files_table,
    shared::{Visit, value},
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    page::{Localize as _, Shell},
    page_kit::{
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::with_query,
    },
    table::view::TableView,
};

/// The page.
#[derive(Template)]
#[template(path = "pages/system_files.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why the files could not be read.
    problem: Option<ReadProblem>,
    /// The directory shown; none for the volumes.
    directory: Option<String>,
    /// Where the directory above is.
    up: Option<String>,
    /// Where the New folder dialog is, when the role may make one here.
    new_folder: Option<String>,
    /// What the router listed, or the volumes.
    table: Option<TableView>,
    /// That the listing is cut, localized.
    note: Option<String>,
}

localized!(Page);

/// The address of the files page of `router`, at `directory` when one is given.
pub(super) fn address(router: &str, directory: Option<&FilePath>) -> String {
    let base = format!("/ui/r/{router}/system/storage/files");
    directory.map_or_else(
        || base.clone(),
        |found| with_query(&base, &[("dir", found.as_str())]),
    )
}

/// The ids of the media the router has, as the volumes a listing can start from.
///
/// # Errors
///
/// Returns the message to show when the router did not answer with its media.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn volumes(domain: &RouterCtx) -> Result<Vec<FilePath>, ReadProblem> {
    let media = storage::read_media(domain)
        .await
        .map_err(|error| domain_problem(&error))?;
    let mut ids: Vec<&str> = media
        .iter()
        .filter_map(|volume| volume.id.as_deref())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids
        .into_iter()
        .filter_map(|id| FilePath::parse(&format!("{id}:")).ok())
        .collect())
}

/// `GET /ui/r/{router}/system/storage/files?dir=`: the volumes, or the listing of `dir`.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
    Query(pairs): Query<Vec<(String, String)>>,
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
        tabs: TabBar::new(router.clone(), Tab::Storage),
        router: router.clone(),
        problem: None,
        directory: None,
        up: None,
        new_folder: None,
        table: None,
        note: None,
    };
    let locale = user.locale();
    match reading {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(storage::DESCRIPTOR.write_ops, Some(facts.catalog()));
            match value(&pairs, "dir").filter(|text| !text.is_empty()) {
                None => match volumes(&domain).await {
                    Ok(found) => page.table = Some(files_table::volumes(&found, &router, locale)),
                    Err(problem) => page.problem = Some(problem),
                },
                Some(text) => match FilePath::parse(text) {
                    Err(_error) => {
                        page.problem = Some(ReadProblem::from(keys::WEB_FILES_ERROR_PATH));
                    }
                    Ok(path) => {
                        page.directory = Some(path.to_string());
                        page.up = Some(address(&router, path.parent().as_ref()));
                        page.new_folder = controls.allows("mkdir").then(|| {
                            with_query(
                                &format!("/ui/r/{router}/system/storage/files/mkdir"),
                                &[("dir", path.as_str())],
                            )
                        });
                        match files::read_listing(&domain, &path).await {
                            Ok(listing) => {
                                page.note = note(&listing, locale);
                                let viewing = controls.holds(Permission::Write);
                                page.table = Some(files_table::entries(
                                    &listing,
                                    (&controls, viewing),
                                    (&router, locale),
                                ));
                            }
                            Err(error) => {
                                tracing::warn!(%error, "router directory could not be listed");
                                page.problem = Some(domain_problem(&error));
                            }
                        }
                    }
                },
            }
        }
        Err(message) => page.problem = Some(message),
    }
    errors::render(&page)
}

/// The note that `listing` is cut, in `locale`.
fn note(listing: &Listing, locale: Locale) -> Option<String> {
    listing.truncated().then(|| {
        let mut args = FluentArgs::new();
        args.set("count", listing.entries.len());
        args.set("total", listing.total);
        tr(locale, keys::WEB_FILES_TRUNCATED, Some(&args))
    })
}
