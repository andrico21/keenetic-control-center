//! The keyword filter configuration, decoded from the capture: one ignored test.
//!
//! The check is structural (a row has a name), never a value. The capture router lists the
//! component but keeps no profile, so what it proves is that its `show rc ip hotspot` and
//! component list decode.

use kcc_domain::{RouterCtx, ntce::keyword};

use crate::{capture::TestResult, decodes};

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_keyword_filter_configuration() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let held = keyword::read_configuration(router)
            .await
            .map_err(|error| error.to_string())?;
        let nameless = held
            .profiles
            .iter()
            .filter(|row| row.name.is_empty())
            .count();
        if nameless == 0 {
            Ok(held)
        } else {
            Err(format!("profiles without a name: {nameless}"))
        }
    })
    .await
}
