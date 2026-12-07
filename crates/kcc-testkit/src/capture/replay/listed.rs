//! The reads the committed paths file lists, which the fixed items do not ask.

use alloc::collections::BTreeMap;
use core::str::FromStr as _;

use kcc_catalog::Catalog;
use kcc_rci::version::FirmwareVersion;

use super::Body;
use crate::{
    FakeRouterBuilder,
    capture::{Item, Request, paths::PathList},
};

/// The reads the committed paths file lists for KN-1811 on 5.1.10.
fn listed_reads() -> Vec<Item> {
    let admitted = FirmwareVersion::from_str("5.1.10")
        .ok()
        .and_then(|version| {
            let catalog = Catalog::for_firmware_and_model(version, Some("KN-1811")).ok()?;
            PathList::parse(include_str!("../../../capture-paths/waves-bcd.txt"))
                .ok()?
                .admit(&catalog)
                .ok()
        });
    admitted.unwrap_or_default()
}

/// `builder` serving each `show` the paths file lists that `items` has a body for, as it serves
/// the fixed ones.
pub(super) fn serve(
    mut builder: FakeRouterBuilder,
    items: &BTreeMap<String, Body>,
) -> FakeRouterBuilder {
    for item in listed_reads() {
        let (Request::Path(path), Some(Body::Json(value))) = (&item.request, items.get(&item.name))
        else {
            continue;
        };
        if path.config_verb().is_none() {
            let below: Vec<&str> = path.words().skip(1).collect();
            builder = builder.show_fixture(below.join("/"), value.clone());
        }
    }
    builder
}
