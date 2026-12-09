//! A whitelist over a list with no address on an access point kcc does not use: it shuts
//! out every client of that access point, so the type dialog asks first.

use kcc_i18n::keys;

use crate::support::{
    asked::{asks_first, runs_in_timer},
    outcome::TestResult,
    page::{form, text},
    web::Fixture,
};

/// The access point no segment includes, as a query value.
const OTHER: &str = "WifiMaster1%2FAccessPoint0";

/// The page under test.
const TYPE: &str = "/ui/r/home/wifi/acl/type";

#[tokio::test]
async fn a_whitelist_over_an_empty_list_asks_first_even_off_the_management_path() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let path = format!("{TYPE}?interface={OTHER}");
    let pairs = [("mode", "permit")];

    let confirm = asks_first(&fixture, &admin, (&path, &pairs)).await?;
    assert!(confirm.contains("wifi/acl/type"), "{confirm}");
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("mac access-list type permit"),
        "nothing changed before the confirmation"
    );
    runs_in_timer(&fixture, &admin, (&path, &pairs), "router").await?;
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("mac access-list type permit")
    );
    Ok(())
}

#[tokio::test]
async fn a_whitelist_over_a_list_that_names_a_client_is_set_without_asking() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture.handle().configure(
            "interface WifiMaster1/AccessPoint0 mac access-list address 02:00:00:00:00:01"
        )
    );
    let admin = fixture.login("admin").await?;

    let done = text(
        fixture
            .post(
                &format!("{TYPE}?interface={OTHER}"),
                &admin,
                &form(&[("mode", "permit")]),
            )
            .await?,
    )
    .await?;

    assert!(done.contains("data-tone=\"success\""), "{done}");
    assert!(
        !done.contains(keys::WEB_KIT_CONFIRM_MANAGEMENT_TEXT.id()),
        "{done}"
    );
    Ok(())
}
