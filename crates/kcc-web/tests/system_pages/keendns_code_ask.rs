//! A transfer code asks first: what `ndns get-update` does beyond issuing a code has not been
//! seen on a router, so nothing is sent before the question is answered.

use axum::http::StatusCode;
use kcc_testkit::FaultInjection;

use crate::support::{
    outcome::TestResult,
    page::{header_text, text},
    web::Fixture,
};

/// The transfer-code route of the KeenDNS page.
const PATH: &str = "/ui/r/home/system/keendns/transfer-code";

/// A run-time transfer code: hexadecimal and unlike any literal of the source.
fn code() -> String {
    format!("{}{}", "c0de".repeat(4), 7_u8)
}

#[tokio::test]
async fn a_transfer_code_is_asked_for_before_the_router_is_asked() -> TestResult {
    let marker = code();
    let fixture =
        Fixture::with_faults(FaultInjection::default().transfer_code(marker.clone())).await?;
    let admin = fixture.login("admin").await?;

    let asked = fixture.post(PATH, &admin, "").await?;

    assert_eq!(asked.status(), StatusCode::OK);
    let dialog = text(asked).await?;
    assert!(
        dialog.contains("name=\"confirm\" value=\"yes\""),
        "the dialog resubmits with a confirmation: {dialog}"
    );
    assert!(!dialog.contains(&marker), "{dialog}");
    assert!(
        !format!("{:?}", fixture.handle().request_log()).contains("get-update"),
        "nothing was asked of the router"
    );

    let shown = fixture.post(PATH, &admin, "confirm=yes").await?;

    assert!(
        header_text(&shown, "cache-control").is_some_and(|value| value.contains("no-store")),
        "never stored"
    );
    assert!(
        text(shown).await?.contains(&marker),
        "the code is shown once"
    );
    Ok(())
}
