//! The mesh settings and the transition log on the mesh page.
//!
//! What each role sees, the management class of switching the backhaul on (it asks first and
//! runs inside the fail-safe timer, while switching it off is a plain write), the chosen
//! channel read back from the router, a removal the router does not list refused with
//! nothing sent.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};

use crate::support::{
    outcome::TestResult,
    page::{header_text, said, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/mesh";

/// Switching the backhaul on.
const BACKHAUL_ON: &str = "/ui/r/home/mesh/setting?do=backhaul&on=true";

/// Switching the backhaul off.
const BACKHAUL_OFF: &str = "/ui/r/home/mesh/setting?do=backhaul&on=false";

/// The catalog path of the fail-safe timer's arm and disarm lines.
const TIMER: &str = "system configuration fail-safe timer";

/// The targets of the change workflow's CLI entries, in order.
fn cli_targets(fixture: &Fixture) -> TestResult<Vec<String>> {
    Ok(fixture
        .audit()?
        .into_iter()
        .filter(|entry| entry.action == "router.change_cli")
        .map(|entry| entry.target.unwrap_or_default())
        .collect())
}

/// The configuration lines the router was sent, in order.
pub(crate) fn lines_sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn each_role_sees_the_settings_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        for shown in [
            said(Locale::En, keys::WEB_MESH_SETTINGS_TITLE),
            said(Locale::En, keys::WEB_MESH_BACKHAUL),
            said(Locale::En, keys::WEB_MESH_AUTO_AP),
            said(Locale::En, keys::WEB_MESH_AUTO_UPDATE),
            said(Locale::En, keys::WEB_MESH_UPDATE_CHANNEL),
            said(Locale::En, keys::WEB_MESH_LOG_LINK),
        ] {
            assert!(page.contains(&shown), "{account} misses {shown}");
        }
        for control in [
            "mesh/setting?do=backhaul&#38;on=true",
            "mesh/setting?do=ap&#38;on=true",
            "mesh/setting?do=update&#38;on=false",
            "mesh/value?do=channel",
            "mesh/value?do=member&#38;name=Extender0",
        ] {
            assert_eq!(page.contains(control), changes, "{account} {control}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn switching_the_backhaul_on_asks_then_runs_inside_the_timer_and_off_is_a_plain_write()
-> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    assert_eq!(
        fixture.post(BACKHAUL_ON, &viewer, "").await?.status(),
        StatusCode::FORBIDDEN,
        "a change needs Write"
    );
    let operator = fixture.login("operator").await?;
    drop(fixture.get(PAGE, &operator).await?);
    let before = fixture.handle().request_count();
    let asked = fixture.post(BACKHAUL_ON, &operator, "").await?;
    assert_eq!(
        header_text(&asked, "hx-retarget").as_deref(),
        Some("#dialog-content"),
        "the confirmation dialog"
    );
    drop(text(asked).await?);
    assert_eq!(
        fixture.handle().request_count(),
        before,
        "nothing reaches the router before the confirmation"
    );

    let applied = fixture.post(BACKHAUL_ON, &operator, "confirm=yes").await?;
    assert_eq!(applied.status(), StatusCode::OK);
    drop(text(applied).await?);
    assert_eq!(
        cli_targets(&fixture)?,
        [TIMER, "mws backhaul shutdown", TIMER],
        "armed, changed, disarmed"
    );
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(
        page.contains("mesh/setting?do=backhaul&#38;on=false"),
        "now offers to bring it back"
    );

    let back = fixture.post(BACKHAUL_OFF, &operator, "").await?;
    assert_eq!(
        back.status(),
        StatusCode::OK,
        "no confirmation to switch off"
    );
    drop(text(back).await?);
    assert_eq!(
        cli_targets(&fixture)?,
        [
            TIMER,
            "mws backhaul shutdown",
            TIMER,
            "mws backhaul shutdown"
        ],
        "the removal ran without the timer"
    );
    assert!(
        lines_sent(&fixture).contains(&"no mws backhaul shutdown".to_owned()),
        "the no form was sent"
    );
    assert!(fixture.audited("web.mesh_backhaul", "success")?, "audited");
    Ok(())
}

#[tokio::test]
async fn a_flag_the_page_does_not_offer_is_refused_with_nothing_sent() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_count();
    for path in [
        "/ui/r/home/mesh/setting?do=explode&on=true",
        "/ui/r/home/mesh/setting?do=backhaul&on=maybe",
        "/ui/r/home/mesh/setting?do=backhaul",
        "/ui/r/home/mesh/value?do=explode",
        "/ui/r/home/mesh/remove?do=explode",
    ] {
        let response = fixture.post(path, &operator, "").await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(fixture.handle().request_count(), before);
    Ok(())
}

#[tokio::test]
async fn a_chosen_update_channel_is_set_read_back_and_removed() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let dialog = text(
        fixture
            .get("/ui/r/home/mesh/value?do=channel", &operator)
            .await?,
    )
    .await?;
    for channel in ["preview", "stable"] {
        assert!(
            dialog.contains(&format!("value=\"{channel}\"")),
            "{channel}: {dialog}"
        );
    }
    assert!(
        !dialog.contains("value=\"draft\""),
        "the router offers no draft channel: {dialog}"
    );
    let set = fixture
        .post(
            "/ui/r/home/mesh/value?do=channel",
            &operator,
            "value=stable",
        )
        .await?;
    assert_eq!(set.status(), StatusCode::OK);
    drop(text(set).await?);
    assert!(
        lines_sent(&fixture).contains(&"components auto-update channel stable".to_owned()),
        "{:?}",
        lines_sent(&fixture)
    );
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(page.contains("stable"), "the page shows the channel");
    assert!(
        page.contains("mesh/remove?do=channel"),
        "and offers to remove it"
    );

    let removed = fixture
        .post("/ui/r/home/mesh/remove?do=channel", &operator, "")
        .await?;
    assert_eq!(removed.status(), StatusCode::OK);
    drop(text(removed).await?);
    assert!(
        lines_sent(&fixture).contains(&"no components auto-update channel".to_owned()),
        "{:?}",
        lines_sent(&fixture)
    );
    let emptied = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(
        !emptied.contains("mesh/remove?do=channel"),
        "nothing left to remove"
    );
    Ok(())
}

/// A channel outside the catalog's keywords and an empty choice are refused before anything
/// is sent, and a removal of a value the router does not keep sends nothing.
#[tokio::test]
async fn bad_values_and_a_missing_value_send_nothing() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let before = lines_sent(&fixture).len();
    let empty = fixture
        .post("/ui/r/home/mesh/value?do=channel", &operator, "value=")
        .await?;
    assert_eq!(
        empty.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "an empty choice"
    );
    let unknown = fixture
        .post(
            "/ui/r/home/mesh/value?do=channel",
            &operator,
            "value=nightly",
        )
        .await?;
    assert_ne!(
        unknown.status(),
        StatusCode::OK,
        "a channel the catalog does not list"
    );
    drop(text(unknown).await?);
    let missing = fixture
        .post("/ui/r/home/mesh/remove?do=channel", &operator, "")
        .await?;
    drop(text(missing).await?);
    assert_eq!(
        lines_sent(&fixture).len(),
        before,
        "no line reached the router: {:?}",
        lines_sent(&fixture)
    );
    Ok(())
}
