//! The kinds of item the typed-name removals of todo 36 are checked on, each with the lines that
//! give the router the item and one other of its kind, its removal and the line the removal
//! sends.

use kcc_testkit::Handle;

use crate::support::page::form;

/// The configuration lines the router was sent: every parser line but the reads.
pub(crate) fn sent(router: &Handle) -> Vec<String> {
    router
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .filter_map(|line| line.map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// The confirmation answer typing `name` for the object `object`.
pub(crate) fn typed(object: &str, name: &str) -> String {
    form(&[
        ("object", object),
        ("confirm", "yes"),
        ("confirm_name", name),
    ])
}

/// One kind of item and its removal.
pub(crate) struct Kind {
    /// The item's name in a failure message.
    pub what: &'static str,
    /// The configuration lines that give the router the item and one other of its kind.
    pub lines: Vec<String>,
    /// The removal's address.
    pub address: String,
    /// What the dialog asks to be typed.
    pub typed: String,
    /// The removal's address for an item the router does not list.
    pub unlisted: String,
    /// The one line a removal sends.
    pub line: String,
    /// The audit action of the removal.
    pub audit: &'static str,
    /// What an ignored removal is reported as.
    pub field: &'static str,
}

/// The removal of the start action of `night`.
const ACTION: &str =
    "/ui/r/home/system/schedules/action/remove?name=night&action=start&minute=0&hour=22&days=1%2C5";

/// The kinds under test.
pub(crate) fn kinds() -> Vec<Kind> {
    vec![
        Kind {
            what: "static lease",
            lines: vec![
                "ip dhcp host 02:00:00:00:36:01 192.0.2.50".to_owned(),
                "ip dhcp host 02:00:00:00:36:02 192.0.2.51".to_owned(),
            ],
            address: "/ui/r/home/dhcp/leases/remove?mac=02%3A00%3A00%3A00%3A36%3A01".to_owned(),
            typed: "02:00:00:00:36:01".to_owned(),
            unlisted: "/ui/r/home/dhcp/leases/remove?mac=02%3A00%3A00%3A00%3A36%3A09".to_owned(),
            line: "no ip dhcp host 02:00:00:00:36:01".to_owned(),
            audit: "web.dhcp_static_lease_remove",
            field: "ip dhcp host",
        },
        Kind {
            what: "DHCP pool",
            lines: vec![
                "ip dhcp pool pool-36".to_owned(),
                "ip dhcp pool pool-37".to_owned(),
            ],
            address: "/ui/r/home/dhcp/pools/remove?name=pool-36".to_owned(),
            typed: "pool-36".to_owned(),
            unlisted: "/ui/r/home/dhcp/pools/remove?name=pool-99".to_owned(),
            line: "no ip dhcp pool pool-36".to_owned(),
            audit: "web.dhcp_pool_remove",
            field: "ip dhcp pool",
        },
        Kind {
            what: "schedule",
            lines: vec!["schedule night".to_owned(), "schedule day".to_owned()],
            address: "/ui/r/home/system/schedules/remove?name=night".to_owned(),
            typed: "night".to_owned(),
            unlisted: "/ui/r/home/system/schedules/remove?name=week".to_owned(),
            line: "no schedule night".to_owned(),
            audit: "web.schedule_remove",
            field: "schedule",
        },
        Kind {
            what: "DNS filter profile",
            lines: vec![
                "dns-proxy filter profile kids".to_owned(),
                "dns-proxy filter profile guests".to_owned(),
            ],
            address: "/ui/r/home/dns/remove/profile?name=kids".to_owned(),
            typed: "kids".to_owned(),
            unlisted: "/ui/r/home/dns/remove/profile?name=work".to_owned(),
            line: "no dns-proxy filter profile kids".to_owned(),
            audit: "web.dns_profile_remove",
            field: "dns-proxy filter profile kids",
        },
        Kind {
            what: "schedule action",
            lines: vec![
                "schedule night".to_owned(),
                "schedule night action start 0 22 1,5".to_owned(),
                "schedule night action stop 30 6 1,5".to_owned(),
            ],
            address: ACTION.to_owned(),
            typed: "night".to_owned(),
            unlisted: ACTION.replace("hour=22", "hour=23"),
            line: "no schedule night action start 0 22 1,5".to_owned(),
            audit: "web.schedule_action_remove",
            field: "/schedule/night/action",
        },
    ]
}
