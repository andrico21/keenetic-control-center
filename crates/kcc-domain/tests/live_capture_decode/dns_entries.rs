//! The DNS entries of todo 32 on the replayed capture.
//!
//! The domain lists, static records and routes by domain list read with the counts of the
//! real configuration, and the checks and read-backs of their changes are keyed on the
//! captured rows. The captured names stay in memory: every message names a step and counts
//! only.

use alloc::collections::BTreeMap;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError, RouterCtx,
    dns::{self, DnsChange, DnsRoute, configured},
};

use crate::{
    capture::TestResult,
    decodes,
    dns_tree::{self, Listed},
};

/// Todo 32, todo 35: every domain list of the capture's `show rc` tree reads with its name,
/// its description and its entries.
///
/// The count and the names come from the capture itself, so the test holds for any capture,
/// a list with no description and no entries included; a failure counts the differences and
/// names none.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dns_domain_lists() -> TestResult {
    let Some(tree) = dns_tree::tree()? else {
        return Ok(());
    };
    let configured = dns_tree::lists(&tree);
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let configuration = dns::read_configuration(router).await?;
        let lists = configured::lists(router.client.log_id(), &configuration)?;
        let read: BTreeMap<String, Listed> = lists
            .iter()
            .map(|list| {
                let counts = (
                    list.description.is_some(),
                    list.include.len(),
                    list.exclude.len(),
                );
                (list.name.clone(), counts)
            })
            .collect();
        let differing = read
            .iter()
            .filter(|(name, counts)| configured.get(*name) != Some(counts))
            .count()
            .saturating_add(
                configured
                    .keys()
                    .filter(|name| !read.contains_key(*name))
                    .count(),
            );
        if differing == 0 && lists.len() == configured.len() {
            Ok(lists.len())
        } else {
            Err(format!(
                "lists read: {}, configured: {}, differing by name, description or entries: {differing}",
                lists.len(),
                configured.len()
            )
            .into())
        }
    })
    .await
}

/// Todo 32, todo 35: the static records of the capture's `show rc` tree read with their
/// domains and addresses, none when it holds none.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dns_static_records() -> TestResult {
    let Some(tree) = dns_tree::tree()? else {
        return Ok(());
    };
    let configured = dns_tree::records(&tree);
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let configuration = dns::read_configuration(router).await?;
        let mut read: Vec<(String, String)> =
            configured::records(router.client.log_id(), &configuration)?
                .into_iter()
                .map(|record| (record.domain, record.address))
                .collect();
        read.sort();
        if read == configured {
            Ok(read.len())
        } else {
            Err(format!(
                "static records read: {}, configured: {}",
                read.len(),
                configured.len()
            )
            .into())
        }
    })
    .await
}

/// Todo 32: the one route by domain list reads with its list, interface, gateway and both
/// flags, and routes a list the router lists.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dns_routes() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let configuration = dns::read_configuration(router).await?;
        let log = router.client.log_id();
        let routes = configured::routes(log, &configuration)?;
        let lists = configured::lists(log, &configuration)?;
        let complete = routes
            .iter()
            .filter(|route| {
                route.interface.is_some()
                    && route.gateway.is_some()
                    && route.auto
                    && route.reject
                    && lists.iter().any(|list| list.name == route.group)
            })
            .count();
        if (routes.len(), complete) == (1, 1) {
            Ok(routes.len())
        } else {
            Err(format!(
                "routes, complete routes of a listed list: {}, {complete}",
                routes.len()
            )
            .into())
        }
    })
    .await
}

/// The outcome of `require_listed` for `change`, as a word.
async fn listed(router: &RouterCtx, change: &DnsChange) -> &'static str {
    match dns::require_listed(router, change).await {
        Ok(_spelled) => "passes",
        Err(DomainError::DnsEntryAbsent) => "absent",
        Err(DomainError::DnsEntryExists) => "exists",
        Err(_) => "failed",
    }
}

/// The outcome of the read-back of `change` against the router as captured, as a word.
async fn read_back(router: &RouterCtx, change: &DnsChange) -> TestResult<&'static str> {
    let operation = dns::plan_change(router, change)?;
    let [spec] = operation.verify.as_slice() else {
        return Err("one read-back".into());
    };
    Ok(match spec.check(&router.client).await {
        Ok(()) => "holds",
        Err(WorkflowError::VerificationFailed { field: _ }) => "fails",
        Err(_) => "unread",
    })
}

/// What a step of [`live_dns_entry_checks`] asks about a change.
#[derive(Clone, Copy)]
enum Check {
    /// Whether the router lists the entry the change names, or already lists the one it adds.
    Listed,
    /// Whether the read-back of the change holds on the router as captured.
    ReadBack,
}

/// The step, change, check and wanted outcome of each check on the captured list `name`
/// with its included `entry`, and the captured route of `group` through `interface`.
fn steps(
    (name, entry): (&str, &str),
    (group, interface): (&str, &str),
) -> Vec<(&'static str, DnsChange, Check, &'static str)> {
    let other = "Wireguard9";
    let list = |which: &str| DnsChange::RemoveFqdnGroup {
        name: which.to_owned(),
    };
    let include = |address: &str| DnsChange::RemoveFqdnInclude {
        name: name.to_owned(),
        address: address.to_owned(),
    };
    let route = |through: &str| DnsChange::RemoveRoute {
        group: group.to_owned(),
        interface: through.to_owned(),
    };
    let mut again = DnsRoute::new(group);
    again.interface = Some(interface.to_owned());
    vec![
        ("list removal", list(name), Check::Listed, "passes"),
        ("entry removal", include(entry), Check::Listed, "passes"),
        ("route removal", route(interface), Check::Listed, "passes"),
        (
            "unlisted route removal",
            route(other),
            Check::Listed,
            "absent",
        ),
        (
            "unlisted list removal",
            list("list-absent-0"),
            Check::Listed,
            "absent",
        ),
        (
            "list added again",
            DnsChange::FqdnGroup {
                name: name.to_owned(),
            },
            Check::Listed,
            "exists",
        ),
        (
            "route added again",
            DnsChange::Route(again),
            Check::Listed,
            "exists",
        ),
        ("entry read-back", include(entry), Check::ReadBack, "fails"),
        (
            "other entry read-back",
            include("absent.example.invalid"),
            Check::ReadBack,
            "holds",
        ),
        (
            "route read-back",
            route(interface),
            Check::ReadBack,
            "fails",
        ),
        (
            "other route read-back",
            route(other),
            Check::ReadBack,
            "holds",
        ),
    ]
}

/// Todo 32: the checks and read-backs of the DNS entry changes on the captured rows.
///
/// A removal of a listed list, entry or route passes its check and one of an unlisted key
/// is refused; a second add of the list or route is refused; each removal's read-back finds
/// the captured row by its key and lets another key through.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dns_entry_checks() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let configuration = dns::read_configuration(router).await?;
        let log = router.client.log_id();
        let lists = configured::lists(log, &configuration)?;
        let routes = configured::routes(log, &configuration)?;
        let with_entry = lists.iter().find(|list| !list.include.is_empty());
        let (Some(list), Some(route)) = (with_entry, routes.first()) else {
            return Err("no captured list with an entry, or route".into());
        };
        let (Some(entry), Some(interface)) = (list.include.first(), route.interface.as_deref())
        else {
            return Err("no captured entry or route interface".into());
        };
        let steps = steps((&list.name, entry), (&route.group, interface));
        let mut wrong = Vec::new();
        for (step, change, check, wanted) in &steps {
            let found = match check {
                Check::Listed => listed(router, change).await,
                Check::ReadBack => read_back(router, change).await?,
            };
            if found != *wanted {
                wrong.push(format!("{step}: {found}, wanted {wanted}"));
            }
        }
        if wrong.is_empty() {
            Ok(steps.len())
        } else {
            Err(wrong.join("; ").into())
        }
    })
    .await
}
