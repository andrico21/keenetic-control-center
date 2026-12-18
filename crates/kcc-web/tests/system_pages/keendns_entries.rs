//! The published web applications of KeenDNS and the transfer code.
//!
//! What each role sees, a mode chosen after asking and read back, a removal of an entry the
//! router does not list that sends nothing, a booking with a transfer code that stays out of
//! every answer, and a code obtained once by a role holding `RevealSecrets`.

use std::fs;

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::support::{
    outcome::TestResult,
    page::{en, form, header_text, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/keendns";

/// A run-time transfer code: hexadecimal and unlike any literal of the source.
fn code() -> String {
    format!("{}{}", "c0de".repeat(4), 9_u8)
}

/// A fixture whose router already publishes the entry `nas`.
async fn published(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = Fixture::with_faults(faults).await?;
    assert!(fixture.handle().configure("ip http proxy nas"));
    assert!(
        fixture
            .handle()
            .configure("ip http proxy nas security-level public")
    );
    Ok(fixture)
}

#[tokio::test]
async fn each_role_sees_the_entries_and_only_its_controls() -> TestResult {
    let fixture = published(FaultInjection::default()).await?;
    for (account, changes, code) in [
        ("viewer", false, false),
        ("operator", true, false),
        ("admin", true, true),
    ] {
        let browser = fixture.login(account).await?;
        let page = text(fixture.get(PAGE, &browser).await?).await?;
        assert!(page.contains("id=\"keendns-entries\""), "{account}");
        assert!(page.contains(">nas<"), "{account} misses the entry");
        assert!(
            page.contains(&en(keys::WEB_SYSTEM_KEENDNS_ACCESS_UNRESTRICTED)),
            "{account}"
        );
        assert_eq!(
            page.contains("keendns/entry/mode?name=nas"),
            changes,
            "{account} mode"
        );
        assert_eq!(
            page.contains("keendns/entry/options?name=nas"),
            changes,
            "{account} options"
        );
        assert_eq!(
            page.contains("keendns/entry/remove?name=nas"),
            changes,
            "{account} remove"
        );
        assert_eq!(
            page.contains("keendns/transfer-code"),
            code,
            "{account} code"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_mode_is_chosen_after_asking_and_read_back() -> TestResult {
    let fixture = published(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/entry/mode?name=nas");
    let asked = fixture
        .post(&path, &operator, &form(&[("mode", "password")]))
        .await?;
    assert_eq!(
        header_text(&asked, "hx-retarget").as_deref(),
        Some("#dialog-content"),
        "management asks first"
    );
    drop(text(asked).await?);
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("proxy nas auth"),
        "nothing before the confirmation"
    );

    let applied = text(
        fixture
            .post(
                &path,
                &operator,
                &form(&[("mode", "password"), ("confirm", "yes")]),
            )
            .await?,
    )
    .await?;

    assert!(
        applied.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "{applied}"
    );
    assert!(
        applied.contains(&en(keys::WEB_SYSTEM_KEENDNS_ACCESS_PASSWORD)),
        "the table is read back"
    );
    let config = fixture.handle().running_config_text();
    assert!(config.contains("ip http proxy nas auth"), "{config}");
    assert!(fixture.audited("web.keendns_access_mode", "success")?);
    let refused = fixture
        .post(&path, &operator, &form(&[("mode", "teleport")]))
        .await?;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    Ok(())
}

#[tokio::test]
async fn an_entry_is_removed_after_asking_and_an_unlisted_one_sends_nothing() -> TestResult {
    let fixture = published(FaultInjection::default()).await?;
    assert!(fixture.handle().configure("ip http proxy blog"));
    let operator = fixture.login("operator").await?;
    let asked = fixture
        .post(&format!("{PAGE}/entry/remove?name=nas"), &operator, "")
        .await?;
    assert_eq!(
        header_text(&asked, "hx-retarget").as_deref(),
        Some("#dialog-content")
    );
    drop(text(asked).await?);
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("ip http proxy nas")
    );

    let removed = text(
        fixture
            .post(
                &format!("{PAGE}/entry/remove?name=nas"),
                &operator,
                "confirm=yes",
            )
            .await?,
    )
    .await?;

    assert!(
        removed.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "{removed}"
    );
    let config = fixture.handle().running_config_text();
    assert!(!config.contains("ip http proxy nas"), "{config}");
    assert!(
        config.contains("ip http proxy blog"),
        "the neighbour stays: {config}"
    );
    let before = fixture.handle().request_log().len();
    let ghost = text(
        fixture
            .post(
                &format!("{PAGE}/entry/remove?name=ghost"),
                &operator,
                "confirm=yes",
            )
            .await?,
    )
    .await?;
    assert!(
        !ghost.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "nothing was applied"
    );
    assert!(
        !fixture
            .handle()
            .request_log()
            .iter()
            .skip(before)
            .filter_map(|record| record.command())
            .any(|line| line.contains("ghost")),
        "no line named the ghost"
    );
    Ok(())
}

#[tokio::test]
async fn a_booking_with_a_transfer_code_keeps_it_out_of_every_answer() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let marker = code();

    let both = fixture
        .post(
            &format!("{PAGE}/book"),
            &operator,
            &form(&[
                ("name", "office"),
                ("domain", "keenetic.pro"),
                ("access", "auto"),
                ("code", &marker),
            ]),
        )
        .await?;
    assert_eq!(
        both.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "an access mode and a code"
    );
    assert!(
        !text(both).await?.contains(&marker),
        "the refused dialog never echoes the code"
    );

    let applied = text(
        fixture
            .post(
                &format!("{PAGE}/book"),
                &operator,
                &form(&[
                    ("name", "office"),
                    ("domain", "keenetic.pro"),
                    ("access", ""),
                    ("code", &marker),
                ]),
            )
            .await?,
    )
    .await?;
    assert!(!applied.contains(&marker), "the answer");
    let config = fixture.handle().running_config_text();
    assert!(
        config.contains("ndns book-name office keenetic.pro"),
        "{config}"
    );
    assert!(!config.contains(&marker), "the router config");
    assert!(
        !format!("{:?}", fixture.handle().request_log()).contains(&marker),
        "the request log"
    );
    let audit = format!("{:?}", fixture.audit()?);
    assert!(!audit.contains(&marker), "the audit");
    let state = fs::read_dir(fixture.state_dir())?
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .collect::<String>();
    assert!(!state.contains(&marker), "the state");
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(!page.contains(&marker), "the page");
    Ok(())
}

#[tokio::test]
async fn a_transfer_code_is_shown_once_to_a_role_holding_reveal_secrets() -> TestResult {
    let marker = code();
    let fixture = published(FaultInjection::default().transfer_code(marker.clone())).await?;
    let operator = fixture.login("operator").await?;
    let denied = fixture
        .post(&format!("{PAGE}/transfer-code"), &operator, "")
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN, "no RevealSecrets");
    assert!(
        !format!("{:?}", fixture.handle().request_log()).contains("get-update"),
        "nothing was asked of the router"
    );

    let admin = fixture.login("admin").await?;
    let shown = fixture
        .post(&format!("{PAGE}/transfer-code"), &admin, "confirm=yes")
        .await?;

    assert_eq!(shown.status(), StatusCode::OK);
    assert!(
        header_text(&shown, "cache-control").is_some_and(|value| value.contains("no-store")),
        "never stored"
    );
    assert!(text(shown).await?.contains(&marker), "the code is shown");
    let page = text(fixture.get(PAGE, &admin).await?).await?;
    assert!(!page.contains(&marker), "no page keeps it");
    let audit = format!("{:?}", fixture.audit()?);
    assert!(!audit.contains(&marker), "the audit");
    assert!(
        fixture.audited("web.keendns_transfer_code", "success")?
            || audit.contains("ndns get-update"),
        "audited: {audit}"
    );
    let state = fs::read_dir(fixture.state_dir())?
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .collect::<String>();
    assert!(!state.contains(&marker), "the state");
    Ok(())
}
