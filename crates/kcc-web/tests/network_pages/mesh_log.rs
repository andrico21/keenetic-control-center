//! The mesh transition log page and the update-channel dialog's options.
//!
//! The log is read from the continued exchange and listed oldest first, a quiet router says so,
//! and the channel dialog offers what the router offers and the catalog accepts.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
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
        (
            serde_json::json!("sandboxes: draft, stable"),
            vec!["draft", "stable"],
            vec!["preview"],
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
        .filter(|record| {
            record
                .commands()
                .flatten()
                .any(|line| line == "components list-sandboxes")
        })
        .count()
}

/// The update-channel list is a write-class action: only the dialog of a role that can write
/// asks, and the dialog's send and its refusal are audited.
///
/// No page load sends it, a role that cannot write is refused the dialog first (audited, nothing
/// sent), and an allowed dialog leaves its own audit entry and the workflow's.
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
    assert_eq!(
        fixture.outcomes("web.mesh_channel_list")?,
        Vec::<String>::new(),
        "a page load is audited as a channel list"
    );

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
    assert_eq!(
        fixture.outcomes("web.mesh_channel_list")?,
        ["forbidden"],
        "the refusal is audited"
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
    assert_eq!(
        fixture.outcomes("web.mesh_channel_list")?,
        ["forbidden", "success"],
        "the send is audited"
    );
    assert!(
        fixture.audit()?.iter().any(|entry| {
            entry.action == "router.change_cli_terminal"
                && entry.target.as_deref() == Some("components list-sandboxes")
        }),
        "the workflow audited the command"
    );

    drop(
        text(
            fixture
                .get("/ui/r/home/mesh/value?do=member&name=Extender0", &operator)
                .await?,
        )
        .await?,
    );
    assert_eq!(asked(&fixture), 1, "another dialog does not ask");
    Ok(())
}

/// A router that cannot list its channels is offered the catalog's own words: one whose catalog
/// lacks the command is not asked, and one whose answer is refused is, with the refusal audited.
#[tokio::test]
async fn a_router_that_cannot_list_its_channels_is_offered_the_catalogs_words() -> TestResult {
    let old = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V4_3)?)
        .reached_directly()
        .build()?;
    let refusing = FakeRouter::builder(Profile::default())
        .faults(FaultInjection::default().fail_parse_matching("components list-sandboxes", 1))
        .reached_directly()
        .build()?;
    for (fake, sends) in [(old, 0), (refusing, 1)] {
        let fixture = Fixture::with_router(fake).await?;
        let operator = fixture.login("operator").await?;

        let response = fixture
            .get("/ui/r/home/mesh/value?do=channel", &operator)
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let dialog = text(response).await?;
        for channel in ["draft", "preview", "stable"] {
            assert!(dialog.contains(&format!("value=\"{channel}\"")), "{dialog}");
        }
        assert_eq!(asked(&fixture), sends);
        assert_eq!(
            fixture.outcomes("web.mesh_channel_list")?.len(),
            sends,
            "only a send is audited"
        );
        assert!(
            !fixture.audited("web.mesh_channel_list", "success")?,
            "a router that could not list its channels reported success"
        );
    }
    Ok(())
}
