//! The mesh transition log page and the update-channel dialog's options.
//!
//! The log is read from the continued exchange and listed oldest first, a quiet router says so,
//! and the channel dialog offers what the router offers and the catalog accepts.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::Value;

use crate::support::{
    outcome::TestResult,
    page::{said, text},
    web::Fixture,
};

/// The real-shape transition log answers of a KN-1811 on 5.1.10, synthetic values.
const REAL_LOG: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-mws-log.json");

#[tokio::test]
async fn the_log_page_lists_the_transitions_oldest_first() -> TestResult {
    let answers: Vec<Value> = serde_json::from_str::<Value>(REAL_LOG)?
        .as_array()
        .cloned()
        .ok_or("answers")?;
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .continued_fixture("show/mws/log", answers)
            .reached_directly()
            .build()?,
    )
    .await?;
    let viewer = fixture.login("viewer").await?;

    let response = fixture.get("/ui/r/home/mesh/log", &viewer).await?;

    assert_eq!(response.status(), StatusCode::OK);
    let page = text(response).await?;
    let order: Vec<usize> = ["02:00:00:00:10:01", "02:00:00:00:10:02", "Dec  9 10:00:12"]
        .iter()
        .filter_map(|shown| page.find(shown))
        .collect();
    assert_eq!(order.len(), 3, "every record shows: {page}");
    assert!(order.is_sorted(), "oldest first");
    for event in [keys::WEB_MESH_LOG_JOINED, keys::WEB_MESH_LOG_LEFT] {
        assert!(page.contains(&said(Locale::En, event)));
    }
    assert!(page.contains(&format!(
        "{} (ft)",
        said(Locale::En, keys::WEB_MESH_LOG_MOVED)
    )));
    Ok(())
}

#[tokio::test]
async fn a_quiet_router_says_so_on_the_log_page() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;

    let page = text(fixture.get("/ui/r/home/mesh/log", &viewer).await?).await?;

    assert!(page.contains(&said(Locale::En, keys::WEB_MESH_LOG_NONE)));
    Ok(())
}

/// A router that offers a channel the catalog has no word for (and none it accepts) gets the
/// catalog's words; one that offers only some of them gets those.
#[tokio::test]
async fn the_channel_dialog_offers_only_what_the_router_offers_and_the_catalog_accepts()
-> TestResult {
    for (offered, expected, absent) in [
        (
            serde_json::json!([{"name": "draft"}, {"name": "unheard-of"}]),
            vec!["draft"],
            vec!["stable", "unheard-of"],
        ),
        (
            serde_json::json!([{"name": "unheard-of"}]),
            vec!["draft", "preview", "stable"],
            vec!["unheard-of"],
        ),
    ] {
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("components/list-sandboxes", offered)
            .reached_directly()
            .build()?;
        let fixture = Fixture::with_router(fake).await?;
        let operator = fixture.login("operator").await?;

        let dialog = text(
            fixture
                .get("/ui/r/home/mesh/value?do=channel", &operator)
                .await?,
        )
        .await?;

        for channel in expected {
            assert!(
                dialog.contains(&format!("value=\"{channel}\"")),
                "{channel}: {dialog}"
            );
        }
        for channel in absent {
            assert!(
                !dialog.contains(&format!("value=\"{channel}\"")),
                "{channel}: {dialog}"
            );
        }
    }
    Ok(())
}

/// How many times the router has been asked for its update channels.
fn asked(fixture: &Fixture) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.path().ends_with("components/list-sandboxes"))
        .count()
}

/// The update-channel list is a write-class action: only the dialog of a role that can write asks.
///
/// No page load sends it, and a role that cannot write is refused the dialog first.
#[tokio::test]
async fn the_update_channel_list_is_asked_only_by_the_channel_dialog_of_a_writing_role()
-> TestResult {
    let fixture = Fixture::new().await?;
    for account in ["viewer", "operator"] {
        let browser = fixture.login(account).await?;
        for page in [
            "/ui/r/home/mesh",
            "/ui/r/home/mesh/log",
            "/ui/r/home/system",
        ] {
            drop(text(fixture.get(page, &browser).await?).await?);
        }
        assert_eq!(
            asked(&fixture),
            0,
            "{account}: a page load asked the router"
        );
    }

    let viewer = fixture.login("viewer").await?;
    let refused = fixture
        .get("/ui/r/home/mesh/value?do=channel", &viewer)
        .await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        asked(&fixture),
        0,
        "a viewer's refused dialog asked the router"
    );

    let operator = fixture.login("operator").await?;
    drop(
        text(
            fixture
                .get("/ui/r/home/mesh/value?do=channel", &operator)
                .await?,
        )
        .await?,
    );
    assert_eq!(asked(&fixture), 1, "the dialog asks once");
    Ok(())
}
