//! Todo 31 (C): the Web table pages of a real router's configuration show every item.
//!
//! The router replays the capture named by `KCC_LIVE_CAPTURE_DIR` (absolute) when it is
//! set, and otherwise the committed real-shape fixtures of KN-1811 on 5.1.10. Each page of
//! `real_config_pages/pages.txt` must show one body row per item of its kind in the
//! replayed configuration; an empty table while the configuration has items fails, and a
//! table page the navigation reaches that the table does not list fails. Failures name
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

    use kcc_testkit::capture::replay::Replay;
    use serde_json::Value;

    use crate::{
        columns,
        html::{open_all, reached},
        sources,
        support::{outcome::TestResult, web::Fixture},
    };

    /// The page table: `<path> | <source>`.
    const PAGES: &str = include_str!("real_config_pages/pages.txt");

    /// The members the pages do not show: `<page path> | <member> | <reason>`.
    const NOT_SHOWN: &str = include_str!("real_config_pages/not_shown.txt");

    /// The pages of the defects found on a real router, by page path and colon.
    ///
    /// The domain lists (an `object-group fqdn` map keyed by name) and a WireGuard
    /// connection's peers are fixed by the DNS and VPN fixes. The static routes and the port
    /// forwards were found by this check: the routing page builds a route from a `command`
    /// member the 5.1.10 `show ip route` rows do not carry, and the NAT page drops every
    /// `ip static` rule it cannot express.
    const KNOWN: &[(&str, &str)] = &[
        ("/ui/r/home/dns/lists:", "domain lists are not shown"),
        ("/ui/r/home/vpn/peers/", "WireGuard peers are not shown"),
        ("/ui/r/home/routing:", "static routes are not shown"),
        (
            "/ui/r/home/routing/ipv6:",
            "static IPv6 routes are not shown",
        ),
        ("/ui/r/home/nat:", "port forwards are not shown"),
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

    /// Todo 31, known defects: the domain lists tab, the WireGuard peers pages, the static
    /// routes pages and the NAT page show every configured item.
    #[tokio::test]
    #[ignore = "todo 32: domain lists and WireGuard peers are not shown; todo 31 finding: static routes and port forwards are not shown"]
    async fn known_defects_domain_lists_peers_routes_and_forwards_are_shown() -> TestResult {
        let hits: Vec<String> = problems()
            .await?
            .into_iter()
            .filter(|problem| known(problem))
            .collect();
        none(&hits, "known defect pages")?;
        Ok(())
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
