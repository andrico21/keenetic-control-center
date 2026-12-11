//! The applications read from the capture: one ignored test per read. The checks are
//! structural (the flags and the lists decode, the user names carry no password), never a value.

use kcc_domain::{RouterCtx, applications};

use crate::{capture::TestResult, decodes_shown};

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_applications_configuration() -> TestResult {
    decodes_shown(
        &[("show-printers", "printers"), ("show-cifs", "cifs")],
        async |router: &RouterCtx| {
            let state = applications::read(router)
                .await
                .map_err(|error| error.to_string())?;
            if !(state.cifs.available && state.webdav.available && state.printers_available) {
                Err("the applications the router has are not reported as available".to_owned())
            } else if state.webdav.security_level.is_none() {
                Err("the WebDAV security level is not read".to_owned())
            } else {
                Ok(state)
            }
        },
    )
    .await
}
