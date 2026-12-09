//! Small texts and addresses of the `IntelliQoS` region.

use fluent_bundle::FluentArgs;
use kcc_domain::ntce::{status::Status, upstream::Rate};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use crate::{ntce_pages::op::Op, page_kit::request::with_query};

/// `bytes` in the largest whole unit.
pub(super) fn size(locale: Locale, bytes: u64) -> String {
    let (key, value) = if bytes >= 1_u64 << 30_u32 {
        (keys::COMMON_UNIT_GIGABYTES, bytes >> 30_u32)
    } else if bytes >= 1_u64 << 20_u32 {
        (keys::COMMON_UNIT_MEGABYTES, bytes >> 20_u32)
    } else if bytes >= 1_u64 << 10_u32 {
        (keys::COMMON_UNIT_KILOBYTES, bytes >> 10_u32)
    } else {
        (keys::COMMON_UNIT_BYTES, bytes)
    };
    let mut args = FluentArgs::new();
    args.set("value", value);
    tr(locale, key, Some(&args))
}

/// The limit of one direction as text, empty when none.
pub(super) fn rate_text(locale: Locale, rate: Option<Rate>) -> String {
    match rate {
        Some(Rate::Auto) => tr(locale, keys::WEB_NTCE_RATE_AUTO, None),
        Some(Rate::Limit(value)) => value.to_string(),
        None | Some(_) => String::new(),
    }
}

/// The address of the dialog of `op` on `router`, naming its item by `pairs`.
pub(super) fn open(router: &str, op: Op, pairs: &[(&str, &str)]) -> String {
    with_query(&format!("/ui/r/{router}/ntce/{}", op.slug()), pairs)
}

/// The analyser's counters as label and value, those the router reports.
pub(super) fn counters(locale: Locale, status: &Status) -> Vec<(String, String)> {
    let count = |value: Option<u64>| value.map(|found| found.to_string());
    [
        (keys::WEB_NTCE_STATUS_HOSTS, count(status.database.hosts)),
        (
            keys::WEB_NTCE_STATUS_APPLICATIONS,
            count(status.database.applications),
        ),
        (keys::WEB_NTCE_STATUS_EVENTS, count(status.event.count)),
        (
            keys::WEB_NTCE_STATUS_MEMORY,
            status
                .database
                .memory
                .total
                .map(|bytes| size(locale, bytes)),
        ),
    ]
    .into_iter()
    .filter_map(|(label, value)| Some((tr(locale, label, None), value?)))
    .collect()
}
