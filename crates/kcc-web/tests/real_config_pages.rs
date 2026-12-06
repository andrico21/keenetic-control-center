//! Todo 31 (C): the Web table pages of a real router's configuration show every item.
//!
//! The router replays the capture named by `KCC_LIVE_CAPTURE_DIR` (absolute) when it is
//! set, and otherwise the committed real-shape fixtures of KN-1811 on 5.1.10. Each page of
//! `real_config_pages/pages.txt` must show one body row per item of its kind in the
//! replayed configuration; an empty table while the configuration has items fails, and a
//! table page the navigation reaches that the table does not list fails. The services page
//! lists the router's service catalog, so its check compares against that. Failures name
//! pages and counts only.

extern crate alloc;

#[path = "real_config_pages/columns.rs"]
mod columns;
#[path = "real_config_pages/html.rs"]
mod html;
#[path = "real_config_pages/pages.rs"]
mod pages;
#[path = "real_config_pages/sources.rs"]
mod sources;
#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use alloc::collections::BTreeSet;
    use core::fmt::Write as _;

    use kcc_catalog::Catalog;
    use kcc_i18n::keys;
    use serde_json::Value;

    use crate::{
        columns,
        html::{open_all, reached, rows_without},
        pages::{PAGES, Page, grown, pages, report, source},
        support::{
            outcome::TestResult,
            page::{body_rows, en},
            web::Fixture,
        },
    };

    /// The members the pages do not show: `<page path> | <member> | <reason>`.
    const NOT_SHOWN: &str = include_str!("real_config_pages/not_shown.txt");

    /// The services page.
    const SERVICES: &str = "/ui/r/home/system/services";

    /// The address pieces of a row's remove control.
    const REMOVE_MARKERS: &[&str] = &[
        "/remove",
        "/delete",
        "/drop",
        "/unbind",
        "action=remove",
        "network-remove",
    ];

    /// The page whose rows return an item to the router's default through a `/reset` path:
    /// there, and nowhere else, that path is a row's remove control.
    const RESET_PAGE: &str = "/ui/r/home/system/device";

    /// `Ok` when `problems` is empty, else the failure naming them under `what`.
    fn none(problems: &[String], what: &str) -> TestResult {
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!("{what}:\n{}", problems.join("\n")).into())
        }
    }

    /// Every table page whose row count differs from the configuration's items, the
    /// pagers followed through tables that run past a page.
    async fn problems() -> TestResult<Vec<String>> {
        let replay = grown(source()?);
        let fixture = Fixture::with_router(replay.builder()?.build()?).await?;
        let viewer = fixture.login("viewer").await?;
        let mut found = Vec::new();
        let mut section =
            String::from("## Web table pages\n\n| page | shown | configured |\n|---|---|---|\n");
        for Page {
            path,
            wanted,
            rows: _,
        } in pages(&replay)
        {
            let (status, shown, _html) = open_all(&fixture, &viewer, &path).await?;
            tracing::info!(path, shown, ?wanted, "table page rows");
            let expected = wanted.map_or_else(|| "no source".to_owned(), |rows| rows.to_string());
            let _written = writeln!(section, "| {path} | {shown} | {expected} |");
            if !status.is_success() || wanted.is_some_and(|rows| rows != shown) {
                found.push(format!(
                    "{path}: status {status}, shows {shown} rows, the configuration has {expected}"
                ));
            }
        }
        report(&section)?;
        Ok(found)
    }

    /// Todo 31, defects fixed by todo 32: the domain lists tab and the WireGuard peers pages
    /// show every configured item.
    #[tokio::test]
    async fn domain_lists_and_peers_are_shown() -> TestResult {
        let hits: Vec<String> = problems()
            .await?
            .into_iter()
            .filter(|problem| {
                ["/ui/r/home/dns/lists:", "/ui/r/home/vpn/peers/"]
                    .iter()
                    .any(|page| problem.starts_with(page))
            })
            .collect();
        none(&hits, "domain list and peer pages")?;
        Ok(())
    }

    /// Todo 31: every listed table page shows one row per configured item of its kind.
    #[tokio::test]
    async fn table_pages_show_every_configured_item() -> TestResult {
        none(&problems().await?, "table pages")
    }

    /// Todo 33, defects fixed by todo 33: the static routes and the port forwards are listed.
    ///
    /// One body row each, and the configuration has some: an empty page that agrees with an
    /// empty source proves nothing.
    #[tokio::test]
    async fn routes_and_forwards_are_shown() -> TestResult {
        let replay = source()?;
        let fixture = Fixture::with_router(replay.builder()?.build()?).await?;
        let viewer = fixture.login("viewer").await?;
        let mut problems = Vec::new();
        for page in pages(&replay)
            .into_iter()
            .filter(|page| ["/ui/r/home/routing", "/ui/r/home/nat"].contains(&page.path.as_str()))
        {
            let (_status, shown, _html) = open_all(&fixture, &viewer, &page.path).await?;
            if page.wanted.is_none_or(|rows| rows == 0 || rows != shown) {
                problems.push(format!(
                    "{}: shows {shown} rows, the configuration has {:?}",
                    page.path, page.wanted
                ));
            }
        }
        none(&problems, "routes and forwards")
    }

    /// Todo 33: the services page lists the router's whole catalog of services with their state.
    ///
    /// A service the configuration does not turn on must be listed to be turned on, and every
    /// configured service is shown on, the ones the catalog lacks included.
    #[tokio::test]
    async fn the_services_page_lists_the_catalog_and_every_configured_service_on() -> TestResult {
        let replay = source()?;
        let fixture = Fixture::with_router(replay.builder()?.build()?).await?;
        let viewer = fixture.login("viewer").await?;
        let (_status, _shown, html) = open_all(&fixture, &viewer, SERVICES).await?;
        let catalog = Catalog::for_firmware_and_model("5.1.10".parse()?, Some("KN-1811"))?;
        let known: BTreeSet<&str> = catalog
            .commands()
            .filter_map(|command| command.path.strip_prefix("service "))
            .filter(|name| !name.contains(' '))
            .collect();
        let rows = body_rows(&html);
        let on = en(keys::WEB_SYSTEM_SERVICES_ON);
        let state = |name: &str| {
            rows.iter()
                .find(|row| {
                    row.first()
                        .is_some_and(|cell| cell.split_whitespace().next() == Some(name))
                })
                .and_then(|row| row.get(1).cloned())
        };
        let configured: Vec<String> = replay
            .rc_tree()
            .get("service")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(name, _)| name.clone())
            .collect();
        let off_page = configured
            .iter()
            .filter(|name| state(name).as_deref() != Some(on.as_str()))
            .count();
        tracing::info!(
            listed = rows.len(),
            catalog = known.len(),
            configured = configured.len(),
            "services page"
        );
        let uncatalogued = configured
            .iter()
            .filter(|name| !known.contains(name.as_str()))
            .count();
        let mut problems = Vec::new();
        if rows.len() != known.len().saturating_add(uncatalogued) {
            let (listed, catalogued) = (rows.len(), known.len());
            problems.push(format!(
                "the page lists {listed} services, the catalog has {catalogued} and the configuration {uncatalogued} more"
            ));
        }
        if off_page > 0 {
            problems.push(format!(
                "{off_page} of {} configured services are not shown on",
                configured.len()
            ));
        }
        none(&problems, "services page")
    }

    /// Todo 31: a table page the navigation and tabs reach, with body rows on a router that
    /// has items, is in the page table (or the page is listed as one with no rows).
    #[tokio::test]
    async fn every_reachable_table_page_is_listed() -> TestResult {
        let replay = source()?;
        let fixture = Fixture::with_router(replay.builder()?.build()?).await?;
        let viewer = fixture.login("viewer").await?;
        let listed: BTreeSet<String> = pages(&replay).into_iter().map(|page| page.path).collect();
        let mut todo = vec!["/ui/r/home/clients".to_owned()];
        let mut seen = BTreeSet::new();
        let mut missing = Vec::new();
        while let Some(page) = todo.pop() {
            if !seen.insert(page.clone()) {
                continue;
            }
            let (next, rows) = reached(&fixture, &viewer, &page).await?;
            if rows > 0 && !listed.contains(&page) {
                missing.push(format!("{page}: {rows} rows, not in the page table"));
            }
            todo.extend(next);
        }
        none(&missing, "unlisted table pages")?;
        Ok(())
    }

    /// Todo 31: every member the router fills for the rows of a table page is shown by the
    /// page or listed in `not_shown.txt`.
    #[tokio::test]
    async fn pages_show_every_member_the_router_fills() -> TestResult {
        let replay = source()?;
        let fixture = Fixture::with_router(replay.builder()?.build()?).await?;
        let viewer = fixture.login("viewer").await?;
        let listed: BTreeSet<(String, String)> = NOT_SHOWN
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(" |").map(str::trim).collect();
                Some(((*fields.first()?).to_owned(), (*fields.get(1)?).to_owned()))
            })
            .collect();
        let mut problems = Vec::new();
        let mut section = String::from(
            "## Web page members\n\nA member is shown when a cell of a table of the page holds one of its values as a whole token; a member with no value of four or more characters is unchecked, not shown.\n\n| page | members | shown in a cell | listed as not shown | unchecked |\n|---|---|---|---|---|\n",
        );
        let mut by_column = String::from(
            "## Web page members by column\n\n| page | member | column header |\n|---|---|---|\n",
        );
        for Page {
            path,
            wanted: _,
            rows,
        } in pages(&replay)
        {
            let (_status, _shown, html) = open_all(&fixture, &viewer, &path).await?;
            let refs: Vec<&Value> = rows.iter().collect();
            let members = columns::members(&refs);
            let verdict = columns::check(&members, &html);
            tracing::info!(
                path,
                members = members.len(),
                not_shown = verdict.not_shown.len(),
                unchecked = verdict.unchecked.len(),
                "page members"
            );
            let mut allowed = 0_usize;
            for member in &verdict.not_shown {
                if listed.contains(&(path.clone(), member.clone())) {
                    allowed = allowed.saturating_add(1);
                } else {
                    problems.push(format!(
                        "{path}: the router fills {member}, no cell of the page shows it"
                    ));
                }
            }
            let _written = writeln!(
                section,
                "| {path} | {} | {} | {allowed} | {} |",
                members.len(),
                verdict.shown.len(),
                verdict.unchecked.len()
            );
            for (member, heads) in &verdict.shown {
                let named: Vec<&str> = heads.iter().map(String::as_str).collect();
                let _column = writeln!(by_column, "| {path} | {member} | {} |", named.join(", "));
            }
        }
        report(&section)?;
        report(&by_column)?;
        none(&problems, "page members")
    }

    /// Todo 31, tightened by todo 36: a page the table says offers a remove cell offers one on
    /// every row.
    ///
    /// A page marked `cell` in `pages.txt` holds, in each body row, a link or form to a
    /// `/remove`, `/delete`, `/drop` or `/unbind` path (on `RESET_PAGE` a `/reset` path too, or queues an `action=remove`); one marked
    /// `cell except: <reason>` says why some rows have none and needs one row that does. A kind the
    /// domain removes but whose rows do not all offer it is a finding, listed with `no remove:
    /// <reason>` there until it is built.
    #[tokio::test]
    async fn pages_offer_the_remove_cell_they_name() -> TestResult {
        let replay = grown(source()?);
        let fixture = Fixture::with_router(replay.builder()?.build()?).await?;
        let admin = fixture.login("admin").await?;
        let mut problems = Vec::new();
        let peers = pages(&replay)
            .into_iter()
            .map(|page| page.path)
            .filter(|path| path.starts_with("/ui/r/home/vpn/peers/"));
        let mut paths: Vec<(String, bool)> = PAGES
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            .filter_map(|line| {
                let fields: Vec<&str> = line.splitn(4, " | ").collect();
                let remove = fields.get(3)?;
                if remove.starts_with("cell") {
                    fields
                        .first()
                        .map(|path| ((*path).to_owned(), *remove == "cell"))
                } else {
                    None
                }
            })
            .collect();
        paths.extend(peers.map(|path| (path, true)));
        for (path, every_row) in &paths {
            let (_status, shown, html) = open_all(&fixture, &admin, path).await?;
            let reset = (path.as_str() == RESET_PAGE).then_some("/reset");
            let markers: Vec<&str> = REMOVE_MARKERS.iter().copied().chain(reset).collect();
            let lacking = rows_without(&html, &markers);
            if *every_row && lacking > 0 {
                problems.push(format!("{path}: {lacking} of {shown} rows offer no remove"));
            } else if !*every_row && lacking >= shown {
                problems.push(format!("{path}: no row of {shown} offers a remove"));
            } else {
                tracing::trace!(path, lacking, shown, "remove cells as the table says");
            }
        }
        none(&problems, "remove cells")
    }
}
