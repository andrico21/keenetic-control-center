//! Router users.
//!
//! Per-role controls, an account added with its tags and no recovery timer, a half-made
//! account removed, the timer only when asked for, and a name refused before anything is
//! sent.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;
use serde_json::{Value, json};

use crate::{
    cli_targets,
    support::{
        outcome::TestResult,
        page::{en, form, header_text, text},
        web::{Fixture, ROUTER},
    },
};

/// The page under test.
pub(crate) const PAGE: &str = "/ui/r/home/system/users";

/// The accounts the fake router's running configuration has, keyed by name as a 5.1.10
/// router answers: name and tags.
pub(crate) async fn configured(fixture: &Fixture) -> TestResult<Vec<(String, Vec<String>)>> {
    let client = fixture.registry().client(ROUTER).await?;
    let reply = client.show_rc(json!({"user": {}})).await?;
    Ok(reply
        .configuration_tree()
        .get("user")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, user)| {
            let tags = user
                .get("tag")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            (name.clone(), tags)
        })
        .collect())
}

/// Adds the account `lab` with the `cli` and `readonly` tags as `admin`, confirmed.
pub(crate) async fn add_lab(fixture: &Fixture) -> TestResult<String> {
    let admin = fixture.login("admin").await?;
    let fields = [
        ("name", "lab"),
        ("tag", "cli"),
        ("tag", "readonly"),
        ("confirm", "yes"),
    ];
    text(fixture.post(PAGE, &admin, &form(&fields)).await?).await
}

#[tokio::test]
async fn each_role_sees_the_accounts_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    let add = "hx-get=\"/ui/r/home/system/users/new\"";
    for (account, adds) in [("viewer", false), ("operator", false), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        for shown in [
            en(keys::WEB_SYSTEM_USERS_TITLE),
            en(keys::WEB_SYSTEM_USERS_EMPTY),
            "href=\"/ui/r/home/system/services\"".to_owned(),
            "<a class=\"tabs__link\" href=\"/ui/r/home/system/users\" aria-current=\"page\">"
                .to_owned(),
            "id=\"page-outcome\"".to_owned(),
        ] {
            assert!(page.contains(&shown), "{account} misses {shown}");
        }
        assert_eq!(page.contains(add), adds, "{account} add");
    }
    let operator = fixture.login("operator").await?;
    let refused = fixture
        .post(
            PAGE,
            &operator,
            &form(&[("name", "lab"), ("confirm", "yes")]),
        )
        .await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN, "the route checks");
    let dialog = fixture.get(&format!("{PAGE}/new"), &operator).await?;
    assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "no dialog either");
    assert!(
        fixture.audited("web.router_user_create", "forbidden")?,
        "audited"
    );
    let missing = fixture.get("/ui/r/cottage/system/users", &operator).await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND, "unknown router");
    Ok(())
}

#[tokio::test]
async fn an_account_is_added_with_its_tags_and_no_timer() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let dialog = text(fixture.get(&format!("{PAGE}/new"), &admin).await?).await?;
    assert!(
        dialog.contains("name=\"tag\" value=\"cli\""),
        "tags from the catalog: {dialog}"
    );
    assert!(!dialog.contains("value=\"rights.\""), "no prefix families");
    let unconfirmed = fixture
        .post(PAGE, &admin, &form(&[("name", "lab"), ("tag", "cli")]))
        .await?;
    assert_eq!(
        header_text(&unconfirmed, "hx-retarget").as_deref(),
        Some("#dialog-content"),
        "asks first"
    );
    let prompt = text(unconfirmed).await?;
    assert!(
        prompt.contains(&en(keys::WEB_KIT_CONFIRM_MANAGEMENT_TITLE)),
        "the fail-safe dialog: {prompt}"
    );
    assert!(
        prompt.contains("hx-post=\"/ui/r/home/system/users?name=lab&#38;tag=cli\""),
        "sends the names again: {prompt}"
    );
    assert!(configured(&fixture).await?.is_empty(), "nothing yet");
    let body = add_lab(&fixture).await?;
    for expected in [
        en(keys::WEB_KIT_DONE_UNSAVED),
        "id=\"users-region\" aria-labelledby=\"users-title\" hx-swap-oob=\"true\"".to_owned(),
        "cli, readonly".to_owned(),
    ] {
        assert!(body.contains(&expected), "missing {expected} in {body}");
    }
    assert_eq!(
        configured(&fixture).await?,
        [(
            "lab".to_owned(),
            vec!["cli".to_owned(), "readonly".to_owned()]
        )],
        "read back"
    );
    let fail_safe = cli_targets(&fixture)?
        .into_iter()
        .filter(|target| target == "system configuration fail-safe timer")
        .count();
    assert_eq!(fail_safe, 0, "adding an account never arms a timer");
    assert!(
        fixture.audited("web.router_user_create", "success")?,
        "audited"
    );
    Ok(())
}

#[tokio::test]
async fn an_invalid_name_is_refused_before_anything_is_sent() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    drop(fixture.get(PAGE, &admin).await?);
    let before = fixture.handle().request_count();
    let response = fixture
        .post(
            PAGE,
            &admin,
            &form(&[("name", "lab user"), ("tag", "cli"), ("confirm", "yes")]),
        )
        .await?;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "422");
    assert_eq!(
        header_text(&response, "hx-retarget").as_deref(),
        Some("#dialog-content"),
        "back into the dialog"
    );
    let body = text(response).await?;
    assert!(
        body.contains(&en(keys::WEB_SYSTEM_USERS_NAME_ERROR)),
        "the rule: {body}"
    );
    assert!(body.contains("value=\"lab user\""), "as typed");
    assert!(
        body.contains("name=\"tag\" value=\"cli\" checked"),
        "tags kept"
    );
    assert_eq!(fixture.handle().request_count(), before, "nothing sent");
    assert!(
        fixture.audited("web.router_user_create", "validation_failed")?,
        "audited"
    );
    Ok(())
}

/// Adds the account `lab` with a typed password as `admin`, confirmed.
async fn add_with_password(fixture: &Fixture) -> TestResult<String> {
    let admin = fixture.login("admin").await?;
    let password = format!("{}-{}", "dummy", 7_u8);
    let fields = [
        ("name", "lab"),
        ("tag", "cli"),
        ("secret", password.as_str()),
        ("secret_again", password.as_str()),
        ("confirm", "yes"),
    ];
    text(fixture.post(PAGE, &admin, &form(&fields)).await?).await
}

/// A password the router refuses, or accepts without applying, leaves no half-made account:
/// the account this request created is removed and the answer says so.
#[tokio::test]
async fn an_account_whose_password_fails_is_removed_again() -> TestResult {
    for faults in [
        FaultInjection::default().fail_parse_matching("user lab password", 1),
        // The fake ignores whole lines; kcc quotes the typed password.
        FaultInjection::default()
            .silent_noop_path(format!("user lab password plain \"{}-{}\"", "dummy", 7_u8)),
    ] {
        let fixture = Fixture::with_faults(faults).await?;
        // As on a router that reports passwords: another account's hash is listed.
        let other = format!("user user-1 password md5 {}", "0".repeat(32));
        assert!(fixture.handle().configure(&other), "seeded");

        let body = add_with_password(&fixture).await?;

        assert!(
            configured(&fixture)
                .await?
                .iter()
                .all(|(name, _tags)| name != "lab"),
            "no account is left: {body}"
        );
        assert!(
            body.contains(&en(keys::WEB_SYSTEM_USERS_REMOVED)),
            "says it was removed: {body}"
        );
        assert!(!fixture.handle().recovery_armed(), "the timer is off");
    }
    Ok(())
}

/// When the removal fails too, the answer says the account is left and how to remove it.
#[tokio::test]
async fn a_half_made_account_that_cannot_be_removed_is_reported() -> TestResult {
    let faults = FaultInjection::default()
        .fail_parse_matching("user lab password", 1)
        .fail_parse_matching("no user lab", 1);
    let fixture = Fixture::with_faults(faults).await?;

    let body = add_with_password(&fixture).await?;

    assert_eq!(configured(&fixture).await?.len(), 1, "the account is left");
    assert!(body.contains("no user lab"), "the command to run: {body}");
    Ok(())
}

/// Without the dialog's box ticked a management change sends no timer line; with it the
/// change runs inside the timer. The dialog offers the box, unchecked.
#[tokio::test]
async fn a_management_change_arms_no_timer_unless_the_box_is_ticked() -> TestResult {
    let fixture = Fixture::new().await?;
    drop(add_lab(&fixture).await?);
    let admin = fixture.login("admin").await?;
    let tags = format!("{PAGE}/tags");
    let kind = "application/x-www-form-urlencoded";
    let asked = fixture
        .post(&tags, &admin, &form(&[("name", "lab"), ("tag", "cli")]))
        .await?;
    let prompt = text(asked).await?;
    let edit = fixture.get(&format!("{tags}?name=lab"), &admin).await?;
    let own_dialog = text(edit).await?;
    let new = text(fixture.get(&format!("{PAGE}/new"), &admin).await?).await?;
    let offered = "name=\"fail_safe\" value=\"on\">";
    assert!(prompt.contains(offered), "offered, unchecked: {prompt}");
    assert!(
        own_dialog.contains(offered),
        "the dialog that confirms itself offers it: {own_dialog}"
    );
    assert!(!new.contains(offered), "a new account has no timer: {new}");
    for (ticked, timer_lines) in [(None, 0), (Some(("fail_safe", "on")), 2)] {
        let before = timer_targets(&fixture)?;
        let tag = if ticked.is_none() { "cli" } else { "readonly" };
        let mut fields = vec![("name", "lab"), ("tag", tag), ("confirm", "yes")];
        fields.extend(ticked);
        let sent = fixture
            .post_body(&tags, &admin, (kind, form(&fields).into_bytes()))
            .await?;
        assert_eq!(sent.status(), StatusCode::OK);
        assert_eq!(timer_targets(&fixture)? - before, timer_lines, "{ticked:?}");
    }
    Ok(())
}

/// How many timer lines the router received.
fn timer_targets(fixture: &Fixture) -> TestResult<usize> {
    Ok(cli_targets(fixture)?
        .into_iter()
        .filter(|target| target == "system configuration fail-safe timer")
        .count())
}
