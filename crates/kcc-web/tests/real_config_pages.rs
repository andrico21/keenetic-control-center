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
    use std::{env, path::PathBuf};

    use kcc_catalog::Catalog;
    use kcc_i18n::keys;
    use kcc_testkit::capture::replay::Replay;
    use serde_json::Value;

    use crate::{
        columns,
        html::{open_all, reached},
        sources,
        support::{
            outcome::TestResult,
            page::{body_rows, en},
            web::Fixture,
        },
    };

    /// The page table: `<path> | <source>`.
    const PAGES: &str = include_str!("real_config_pages/pages.txt");

    /// The members the pages do not show: `<page path> | <member> | <reason>`.
    const NOT_SHOWN: &str = include_str!("real_config_pages/not_shown.txt");

    /// The services page.
    const SERVICES: &str = "/ui/r/home/system/services";

    /// The pages of the defects found on a real router that other fixes still owe, by page
    /// path and colon.
    ///
    /// The domain lists (an `object-group fqdn` map keyed by name) and a WireGuard
    /// connection's peers are fixed by the DNS and VPN fixes.
    const KNOWN: &[(&str, &str)] = &[
        ("/ui/r/home/dns/lists:", "domain lists are not shown"),
        ("/ui/r/home/vpn/peers/", "WireGuard peers are not shown"),
    ];

    /// `Ok` when `problems` is empty, else the failure naming them under `what`.
    fn none(problems: &[String], what: &str) -> TestResult {
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!("{what}:\n{}", problems.join("\n")).into())
        }
    }

    /// The replayed source: the capture when `KCC_LIVE_CAPTURE_DIR` is set.
    fn source() -> TestResult<Replay> {
        Ok(match env::var_os("KCC_LIVE_CAPTURE_DIR") {
            Some(directory) => Replay::load(&PathBuf::from(directory))?,
            None => Replay::committed()?,
        })
    }

    /// The number of items at `pointer` of `value`.
    fn count(value: &Value, pointer: &str) -> usize {
        match value.pointer(pointer) {
            Some(Value::Array(rows)) => rows.len(),
            Some(Value::Object(members)) => members.len(),
            Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) | None => 0,
        }
    }

    /// One table page: its path, the items it must show (`None` without a source) and the
    /// router's rows for them.
    struct Page {
        /// Path of the page.
        path: String,
        /// The number of items the configuration has.
        wanted: Option<usize>,
        /// The router's rows of those items.
        rows: Vec<Value>,
    }

    /// The pages of the table with the items each must show.
    fn pages(replay: &Replay) -> Vec<Page> {
        let rc = replay.rc_tree();
        let mut found: Vec<Page> = PAGES
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            .filter_map(|line| {
                let (path, expression) = line.split_once(" | ")?;
                let found = sources::items(replay, &rc, expression.trim());
                Some(Page {
                    path: path.trim().to_owned(),
                    wanted: found.as_ref().map(|items| items.count),
                    rows: found.map_or_default(|items| items.rows),
                })
            })
            .collect();
        for (name, node) in rc
            .get("interface")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter(|(name, _)| name.starts_with("Wireguard"))
        {
            found.push(Page {
                path: format!("/ui/r/home/vpn/peers/{name}"),
                wanted: Some(count(node, "/wireguard/peer")),
                rows: node
                    .pointer("/wireguard/peer")
                    .map_or_default(|peers| columns::rows(peers).into_iter().cloned().collect()),
            });
        }
        found
    }

    /// Appends `section` to the report file `KCC_COVERAGE_REPORT` names, when it is set.
    fn report(section: &str) -> TestResult {
        use std::{fs::OpenOptions, io::Write as _};

        let Some(path) = env::var_os("KCC_COVERAGE_REPORT") else {
            return Ok(());
        };
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(section.as_bytes())?;
        Ok(file.write_all(b"\n")?)
    }

    /// Every table page whose row count differs from the configuration's items.
    async fn problems() -> TestResult<Vec<String>> {
        let replay = source()?;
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

    /// Whether `problem` is a known defect's page.
    fn known(problem: &str) -> bool {
        KNOWN.iter().any(|(page, _)| problem.starts_with(page))
    }

    /// Todo 31: every listed table page shows one row per configured item of its kind; the
    /// known defects' pages are reported, not failed.
    #[tokio::test]
    async fn table_pages_show_every_configured_item() -> TestResult {
        let (known_pages, other): (Vec<String>, Vec<String>) = problems()
            .await?
            .into_iter()
            .partition(|problem| known(problem));
        tracing::warn!(pages = known_pages.len(), "known defects");
        none(&other, "table pages")?;
        Ok(())
    }

    /// Todo 31, known defects: the domain lists tab and the WireGuard peers pages show
    /// every configured item.
    #[tokio::test]
    #[ignore = "todo 32: domain lists and WireGuard peers are not shown"]
    async fn known_defects_domain_lists_and_peers_are_shown() -> TestResult {
        let hits: Vec<String> = problems()
            .await?
            .into_iter()
            .filter(|problem| known(problem))
            .collect();
        none(&hits, "known defect pages")?;
        Ok(())
    }

    /// Todo 33: the static routes and the port forwards of the configuration are listed,
    /// one body row each, and the configuration has some: an empty page that agrees with an
    /// empty source proves nothing.
    #[tokio::test]
    async fn known_defects_routes_and_forwards_are_shown() -> TestResult {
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
        for Page {
            path,
            wanted: _,
            rows,
        } in pages(&replay)
        {
            if known(&format!("{path}:")) {
                continue;
            }
            let (_status, _shown, html) = open_all(&fixture, &viewer, &path).await?;
            let refs: Vec<&Value> = rows.iter().collect();
            let members = columns::members(&refs);
            let missing = columns::not_shown(&members, &html);
            tracing::info!(
                path,
                members = members.len(),
                not_shown = missing.len(),
                "page members"
            );
            for member in &missing {
                if !listed.contains(&(path.clone(), member.clone())) {
                    problems.push(format!(
                        "{path}: the router fills {member}, the page does not show it"
                    ));
                }
            }
        }
        none(&problems, "page members")
    }
}
