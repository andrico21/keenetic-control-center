//! The traffic analyser and the `ntce` configuration, decoded from the capture: one ignored
//! test per read. The checks are structural (the rows a page needs are there), never a value.

use kcc_domain::{
    RouterCtx,
    ntce::{
        self,
        browse::{Page, Table},
    },
};

use crate::{capture::TestResult, decodes, decodes_shown};

/// The reference tables the capture holds: the table, the captured item and the show path.
const TABLES: [(Table, &str, &str); 5] = [
    (
        Table::Applications,
        "show-ntce-applications",
        "ntce/applications",
    ),
    (Table::Groups, "show-ntce-groups", "ntce/groups"),
    (Table::Groupsets, "show-ntce-groupsets", "ntce/groupsets"),
    (Table::Attributes, "show-ntce-attributes", "ntce/attributes"),
    (Table::Oses, "show-ntce-oses", "ntce/oses"),
];

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_ntce_tables() -> TestResult {
    for (table, item, path) in TABLES {
        decodes_shown(&[(item, path)], async |router: &RouterCtx| {
            let page = ntce::read_table(router, table, Page::new(0, 5))
                .await
                .map_err(|error| error.to_string())?;
            let nameless = page
                .rows
                .iter()
                .filter(|row| row.short.is_none() || row.id.is_none())
                .count();
            if page.total > 0 && !page.rows.is_empty() && nameless == 0 {
                Ok(page)
            } else {
                Err(format!(
                    "{item}: rows without an id or a short name, rows, total: {nameless}, {}, {}",
                    page.rows.len(),
                    page.total
                ))
            }
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_ntce_hosts() -> TestResult {
    decodes_shown(
        &[("show-ntce-hosts", "ntce/hosts")],
        async |router: &RouterCtx| {
            let page = ntce::read_hosts(router, Page::hosts(0, 10))
                .await
                .map_err(|error| error.to_string())?;
            let unnamed = page.rows.iter().filter(|row| row.mac.is_none()).count();
            if unnamed == 0 && !page.rows.is_empty() {
                Ok(page)
            } else {
                Err(format!(
                    "clients without a MAC address, clients: {unnamed}, {}",
                    page.rows.len()
                ))
            }
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_ntce_status() -> TestResult {
    decodes_shown(
        &[("show-ntce-status", "ntce/status")],
        async |router: &RouterCtx| {
            let status = ntce::read_status(router)
                .await
                .map_err(|error| error.to_string())?;
            if status.database.hosts.is_some() && status.event.count.is_some() {
                Ok(status)
            } else {
                Err("the database and event counters are missing".to_owned())
            }
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_ntce_configuration() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let held = ntce::read_configuration(router)
            .await
            .map_err(|error| error.to_string())?;
        let unprioritised = held
            .qos
            .categories
            .iter()
            .filter(|row| row.priority.is_none())
            .count();
        if unprioritised == 0 && !held.qos.categories.is_empty() {
            Ok(held)
        } else {
            Err(format!(
                "categories without a priority, categories: {unprioritised}, {}",
                held.qos.categories.len()
            ))
        }
    })
    .await
}
