//! The Files and Permissions pages: what each role sees, a hostile path asks the router
//! nothing, and the changes run through the typed confirmations and the router's own listing.

use axum::http::StatusCode;
use kcc_i18n::keys;

use crate::support::{
    outcome::TestResult,
    page::{en, form, html, text},
    web::Fixture,
};

/// The files page.
const FILES: &str = "/ui/r/home/system/storage/files";

/// The file manager lines the router heard.
pub(super) fn heard(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .filter(|line| {
            ["mkdir ", "erase ", "copy ", "access ", "no access "]
                .iter()
                .any(|word| line.starts_with(word))
        })
        .collect()
}

/// How many times the router was asked `command`.
fn asked(fixture: &Fixture, command: &str) -> usize {
    let path = format!("/rci/{command}");
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.path() == path)
        .count()
}

/// Each role sees the volumes and the rows of a directory, and only the controls it may use.
///
/// The viewer gets none, the operator the folder controls, the administrator the text, Erase
/// and Copy as well.
#[tokio::test]
async fn each_role_sees_the_files_and_only_the_controls_it_may_use() -> TestResult {
    let fixture = Fixture::new().await?;
    let erase = html(
        "hx-post=\"/ui/r/home/system/storage/files/erase?path=Media0%3A%2Fnotes.txt&dir=Media0%3A\"",
    )
    .replace("&#34;", "\"");
    let view = "/system/storage/files/view?path=Media0%3A%2Fnotes.txt";
    let new_folder = "/system/storage/files/mkdir?dir=Media0%3A";
    for (account, folder, destructive, viewing) in [
        ("viewer", false, false, false),
        ("operator", true, false, false),
        ("admin", true, true, true),
    ] {
        let browser = fixture.login(account).await?;
        let volumes = text(fixture.get(FILES, &browser).await?).await?;
        assert!(volumes.contains("Media0:"), "{account}: {volumes}");
        let page = text(
            fixture
                .get(&format!("{FILES}?dir=Media0%3A"), &browser)
                .await?,
        )
        .await?;
        for shown in [">docs<", "notes.txt"] {
            assert!(page.contains(shown), "{account} misses {shown}");
        }
        assert_eq!(page.contains(new_folder), folder, "{account} new folder");
        assert_eq!(page.contains(view), viewing, "{account} view link");
        assert_eq!(
            page.contains(erase.as_str()),
            destructive,
            "{account} erase"
        );
    }
    Ok(())
}

/// A path that is not safe is answered on the page and the router is never asked.
#[tokio::test]
async fn a_hostile_directory_asks_the_router_nothing() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    for dir in [
        "Media0%3A%2F..%2Fetc",
        "Media0%3A%2Fa%20b",
        "nothing",
        "Media0%3A%2Fa%3Bb",
    ] {
        let page = text(fixture.get(&format!("{FILES}?dir={dir}"), &viewer).await?).await?;
        assert!(
            page.contains(&en(keys::WEB_FILES_ERROR_PATH)),
            "{dir}: {page}"
        );
    }
    assert_eq!(asked(&fixture, "ls"), 0);
    Ok(())
}

/// The text of a file needs `Destructive`: a viewer and an operator are refused and the router
/// is not asked, an administrator reads it.
#[tokio::test]
async fn a_files_text_needs_destructive() -> TestResult {
    let fixture = Fixture::new().await?;
    let url = format!("{FILES}/view?path=Media0%3A%2Fnotes.txt");
    for account in ["viewer", "operator"] {
        let browser = fixture.login(account).await?;
        let refused = fixture.get(&url, &browser).await?;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{account}");
    }
    assert_eq!(asked(&fixture, "more"), 0);
    assert_eq!(asked(&fixture, "ls"), 0);
    let admin = fixture.login("admin").await?;
    let shown = text(fixture.get(&url, &admin).await?).await?;
    assert!(shown.contains("notes"), "{shown}");
    assert_eq!(asked(&fixture, "more"), 1);
    Ok(())
}

/// A folder is made by the operator once its name is safe, and a name that is not is
/// answered in the dialog with nothing sent.
#[tokio::test]
async fn a_folder_is_made_from_a_safe_name_only() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let post = format!("{FILES}/mkdir?dir=Media0%3A");
    for name in ["a b", "..", "x;y", ""] {
        let answer = fixture
            .post(&post, &operator, &form(&[("name", name)]))
            .await?;
        assert_eq!(
            answer.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name:?}"
        );
    }
    assert_eq!(heard(&fixture), Vec::<String>::new());
    let made = fixture
        .post(&post, &operator, &form(&[("name", "new")]))
        .await?;
    assert_eq!(made.status(), StatusCode::OK);
    assert_eq!(heard(&fixture), ["mkdir Media0:/new"]);
    assert!(fixture.handle().file_listed("Media0:/new"));
    assert!(fixture.audited("web.storage_mkdir", "success")?);
    Ok(())
}

/// Erasing asks for the router name first, is refused for a role without `Destructive`, and
/// erases once the name is typed.
#[tokio::test]
async fn erase_needs_destructive_and_the_typed_router_name() -> TestResult {
    let fixture = Fixture::new().await?;
    let url = format!("{FILES}/erase?path=Media0%3A%2Fnotes.txt&dir=Media0%3A");
    let operator = fixture.login("operator").await?;
    assert_eq!(
        fixture.post(&url, &operator, "").await?.status(),
        StatusCode::FORBIDDEN
    );
    let admin = fixture.login("admin").await?;
    let asked_name = text(fixture.post(&url, &admin, "").await?).await?;
    assert!(
        asked_name.contains(&en(keys::WEB_KIT_CONFIRM_DESTRUCTIVE_TITLE)),
        "{asked_name}"
    );
    assert_eq!(heard(&fixture), Vec::<String>::new());
    let wrong = text(
        fixture
            .post(&url, &admin, "confirm=yes&confirm_name=other")
            .await?,
    )
    .await?;
    assert!(
        wrong.contains(&en(keys::WEB_KIT_CONFIRM_DESTRUCTIVE_TITLE)),
        "{wrong}"
    );
    assert_eq!(heard(&fixture), Vec::<String>::new());
    let done = fixture
        .post(&url, &admin, "confirm=yes&confirm_name=home")
        .await?;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(heard(&fixture), ["erase Media0:/notes.txt"]);
    assert!(!fixture.handle().file_listed("Media0:/notes.txt"));
    Ok(())
}

/// Erasing a file the router does not list with this spelling, or a directory, sends nothing.
#[tokio::test]
async fn erasing_an_unlisted_name_sends_nothing() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    for path in [
        "Media0%3A%2FNOTES.txt",
        "Media0%3A%2Fabsent.txt",
        "Media0%3A%2Fdocs",
        "Media0%3A",
    ] {
        let url = format!("{FILES}/erase?path={path}&dir=Media0%3A");
        let _answer = fixture
            .post(&url, &admin, "confirm=yes&confirm_name=home")
            .await?;
    }
    assert_eq!(heard(&fixture), Vec::<String>::new());
    Ok(())
}

/// Erasing or copying system storage (a volume `show media` does not list, a startup
/// configuration name) is refused with the system-storage sentence and nothing is sent.
#[tokio::test]
async fn erasing_or_copying_system_storage_sends_nothing() -> TestResult {
    let fixture = Fixture::new().await?;
    fixture
        .handle()
        .plant_file("Media0:/startup-config", "config\n");
    let admin = fixture.login("admin").await?;
    let confirmed = "confirm=yes&confirm_name=home";
    for path in [
        "flash%3A%2Fstartup-config",
        "Media0%3A%2Fstartup-config",
        "Media0%3A%2FSTARTUP-CONFIG.",
    ] {
        let url = format!("{FILES}/erase?path={path}&dir=Media0%3A");
        let answer = text(fixture.post(&url, &admin, confirmed).await?).await?;
        assert!(
            answer.contains(&en(keys::DOMAINS_FILE_SYSTEM)),
            "{path}: {answer}"
        );
    }
    let url = format!("{FILES}/copy?path=Media0%3A%2Fnotes.txt&dir=Media0%3A");
    for destination in ["Media0:/startup-config", "flash:/notes.txt"] {
        let body = form(&[
            ("destination", destination),
            ("confirm", "yes"),
            ("confirm_name", "home"),
        ]);
        let answer = text(fixture.post(&url, &admin, &body).await?).await?;
        assert!(
            answer.contains(&en(keys::DOMAINS_FILE_SYSTEM)),
            "{destination}: {answer}"
        );
    }
    assert_eq!(heard(&fixture), Vec::<String>::new());
    Ok(())
}

/// A copy takes a destination and the router name, refuses an unsafe destination in the
/// dialog, and copies once both are given.
#[tokio::test]
async fn a_copy_needs_a_safe_destination_and_the_router_name() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let url = format!("{FILES}/copy?path=Media0%3A%2Fnotes.txt&dir=Media0%3A");
    let unsafe_destination = fixture
        .post(&url, &admin, &form(&[("destination", "Media0:/../x")]))
        .await?;
    assert_eq!(
        unsafe_destination.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(heard(&fixture), Vec::<String>::new());
    let body = form(&[
        ("destination", "Media0:/copy.txt"),
        ("confirm", "yes"),
        ("confirm_name", "home"),
    ]);
    let done = fixture.post(&url, &admin, &body).await?;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(heard(&fixture), ["copy Media0:/notes.txt Media0:/copy.txt"]);
    Ok(())
}

/// An empty folder is removed once its name is typed back; a full one is refused.
#[tokio::test]
async fn a_folder_is_removed_when_empty_and_its_name_is_typed() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure("mkdir Media0:/old"));
    let operator = fixture.login("operator").await?;
    let url = |name: &str| format!("{FILES}/rmdir?path=Media0%3A%2F{name}&dir=Media0%3A");
    let wrong = fixture
        .post(
            &url("old"),
            &operator,
            &form(&[("object", "old"), ("confirm_name", "x"), ("confirm", "yes")]),
        )
        .await?;
    assert_eq!(wrong.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(heard(&fixture), Vec::<String>::new());
    let full = fixture
        .post(
            &url("docs"),
            &operator,
            &form(&[
                ("object", "docs"),
                ("confirm_name", "docs"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    assert_ne!(full.status(), StatusCode::NO_CONTENT);
    assert_eq!(heard(&fixture), Vec::<String>::new());
    let done = fixture
        .post(
            &url("old"),
            &operator,
            &form(&[
                ("object", "old"),
                ("confirm_name", "old"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(heard(&fixture), ["erase Media0:/old"]);
    Ok(())
}

/// An empty folder beyond the first 500 rows of its parent is still found and removed.
#[tokio::test]
async fn a_folder_beyond_the_listing_bound_is_removed() -> TestResult {
    let fixture = Fixture::new().await?;
    for index in 0..600_u32 {
        assert!(
            fixture
                .handle()
                .configure(&format!("mkdir Media0:/d{index:03}"))
        );
    }
    let operator = fixture.login("operator").await?;
    let url = format!("{FILES}/rmdir?path=Media0%3A%2Fd599&dir=Media0%3A");
    let done = fixture
        .post(
            &url,
            &operator,
            &form(&[
                ("object", "d599"),
                ("confirm_name", "d599"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(heard(&fixture), ["erase Media0:/d599"]);
    assert!(!fixture.handle().file_listed("Media0:/d599"));
    Ok(())
}
