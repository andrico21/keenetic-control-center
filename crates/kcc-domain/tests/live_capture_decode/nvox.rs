//! Telephony, decoded from the capture: one ignored test per read. The checks are structural (the
//! rows a page needs are there, and no credential is kept), never a value.

use kcc_domain::{RouterCtx, nvox};

use crate::{capture::TestResult, decodes, decodes_shown};

/// The telephony items the capture holds: the captured item and the show path.
const SHOWN: [(&str, &str); 3] = [
    ("show-nvox-status", "nvox/status"),
    ("show-nvox-info", "nvox/info"),
    ("show-nvox-fxs-ports", "nvox/fxs-ports"),
];

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_nvox_configuration() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let read = nvox::read_configuration(router)
            .await
            .map_err(|error| error.to_string())?;
        let seen = format!("{read:?}");
        let unnamed = read
            .lines
            .iter()
            .chain(&read.ports)
            .chain(&read.handsets)
            .filter(|item| item.id.is_empty() || item.settings.is_empty())
            .count();
        if unnamed == 0 && !read.lines.is_empty() && !seen.contains("password: ") {
            Ok(read)
        } else {
            Err(format!(
                "items without an id or an option, lines: {unnamed}, {}",
                read.lines.len()
            ))
        }
    })
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_nvox_state() -> TestResult {
    decodes_shown(&SHOWN, async |router: &RouterCtx| {
        let live = nvox::read_live(router)
            .await
            .map_err(|error| error.to_string())?;
        if live.available && live.state.is_some() && !live.info.is_empty() {
            Ok(live)
        } else {
            Err(format!(
                "no state or no versions, available: {}",
                live.available
            ))
        }
    })
    .await
}
