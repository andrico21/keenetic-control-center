//! The published web applications of KeenDNS, replayed from a capture.

use kcc_domain::{RouterCtx, keendns::access};

use crate::{capture::TestResult, decodes};

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_keendns_access() -> TestResult {
    decodes(async |router: &RouterCtx| access::read_access(router).await).await
}
