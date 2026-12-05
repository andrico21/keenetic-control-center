//! Which fixed items a capture reads under each choice about the configuration downloads.
#![expect(
    clippy::missing_panics_doc,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use super::Downloads;
use crate::capture::{Request, items};

/// `Skip` admits every fixed item but the two configuration downloads, `Fetch` admits all.
///
/// The saved and the running configuration are the only fixed items left out, in list order,
/// and the rest of the list keeps its length.
#[test]
fn skip_leaves_out_exactly_the_configuration_downloads_of_the_list() {
    let all = items();
    let left_out: Vec<&str> = all
        .iter()
        .filter(|item| !Downloads::Skip.admits(&item.request))
        .map(|item| item.name.as_str())
        .collect();
    assert_eq!(left_out, ["running-config", "startup-config"]);
    let kept = all
        .iter()
        .filter(|item| Downloads::Skip.admits(&item.request))
        .count();
    assert_eq!(kept, all.len().saturating_sub(2));
    assert!(
        all.iter()
            .all(|item| Downloads::Fetch.admits(&item.request)),
        "reading the downloads leaves out nothing"
    );
}

/// The statistics read planned for every interface is no download: it is read under both
/// choices.
#[test]
fn the_statistics_of_an_interface_are_read_under_skip() {
    let request = Request::InterfaceStat("GigabitEthernet0".to_owned());
    assert!(!request.is_config_download());
    assert!(Downloads::Skip.admits(&request));
}
