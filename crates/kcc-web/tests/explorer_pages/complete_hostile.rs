//! Command completion on the "RCI console" page, a hostile router answer and the masking
//! of router text (todo 41 fix round).

use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_testkit::FaultInjection;
use serde_json::{Map, Value, json};

use crate::support::{
    outcome::TestResult,
    page::{form, text},
    web::Fixture,
};

/// The completion endpoint of the router `home`.
const ENDPOINT: &str = "/ui/r/home/explorer/complete";

/// The most keywords a fragment lists.
const RENDER_CAP: usize = 200;

/// A secret as a router would write it, built at run time.
fn blob() -> String {
    format!("{} {}", "ns3", "A".repeat(24))
}

/// `count` keywords with a long description each, as a `help` answer's `command` member.
fn many(count: usize) -> Value {
    let mut command = Map::new();
    for index in 0..count {
        drop(command.insert(
            format!("kw{index:05}"),
            json!({"description": format!("{}-{index}", "d".repeat(120))}),
        ));
    }
    json!({ "command": command })
}

/// The tag of the element with `id` in `page`.
fn tag_with_id<'page>(page: &'page str, id: &str) -> Option<&'page str> {
    let at = page.find(&format!("id=\"{id}\""))?;
    let start = page.get(..at)?.rfind('<')?;
    let tag = page.get(start..)?;
    tag.get(..=tag.find('>')?)
}

/// The "RCI console" page mounts the CLI console's combobox on its path field.
///
/// It asks the same endpoint, and the path's words are completed like a line: the words
/// of a catalog path (`ip hotspot `) get the next keywords.
#[tokio::test]
async fn the_rci_console_completes_its_path_like_a_line() -> TestResult {
    let fixture = Fixture::new().await?;
    let browser = fixture.login("admin").await?;
    let page = text(fixture.get("/ui/r/home/console/rci", &browser).await?).await?;
    let input = tag_with_id(&page, "rci-path").ok_or("no #rci-path")?;
    for needle in [
        "role=\"combobox\"",
        "aria-autocomplete=\"list\"",
        "aria-controls=\"complete-list\"",
        "aria-expanded=\"false\"",
    ] {
        assert!(input.contains(needle), "{needle}: {input}");
    }
    let region = tag_with_id(&page, "rci-complete").ok_or("no completion region")?;
    for needle in [
        "hx-post=\"/ui/r/home/explorer/complete\"",
        "input from:#rci-path",
        "hx-params=\"path\"",
    ] {
        assert!(region.contains(needle), "{needle}: {region}");
    }
    assert!(
        page.contains("complete.js") && page.contains("id=\"complete-status\""),
        "the script and the live region: {page}"
    );
    let answer = text(
        fixture
            .post(ENDPOINT, &browser, &form(&[("path", "ip hotspot ")]))
            .await?,
    )
    .await?;
    assert!(
        answer.contains("data-line=\"ip hotspot host \""),
        "the words after `ip hotspot`: {answer}"
    );
    Ok(())
}

/// A router that lists thousands of keywords gets a bounded fragment: at most the render
/// cap, a note that more exist and a size nothing like the answer's.
#[tokio::test]
async fn a_hostile_answer_is_cut_to_the_render_cap() -> TestResult {
    let fixture =
        Fixture::with_faults(FaultInjection::default().help_answer("show ", many(10_000))).await?;
    let browser = fixture.login("viewer").await?;
    let body = text(
        fixture
            .post(ENDPOINT, &browser, &form(&[("line", "show ")]))
            .await?,
    )
    .await?;
    let listed = body.matches("role=\"option\"").count();
    assert!(
        (1..=RENDER_CAP).contains(&listed),
        "{listed} options in a {} byte fragment",
        body.len()
    );
    assert!(body.len() < 100_000, "{} bytes", body.len());
    assert!(
        body.contains("data-truncated=\"true\""),
        "the fragment says more exist"
    );
    assert!(
        body.contains(&tr(Locale::En, keys::WEB_COMPLETE_MORE, None)),
        "and says it in words"
    );
    Ok(())
}

/// Router text is masked for a role without `RevealSecrets` and shown as written for one
/// that holds it: the keyword, the description and the hint.
#[tokio::test]
async fn router_text_is_masked_unless_the_role_may_reveal_secrets() -> TestResult {
    let secret = blob();
    let planted = json!({
        "hint": secret,
        "command": {
            "probe": {"description": secret},
            secret.clone(): {"description": "x"},
        },
    });
    let fixture =
        Fixture::with_faults(FaultInjection::default().help_answer("show ", planted)).await?;
    let viewer = fixture.login("viewer").await?;
    let masked = text(
        fixture
            .post(ENDPOINT, &viewer, &form(&[("line", "show ")]))
            .await?,
    )
    .await?;
    assert!(
        masked.contains("role=\"option\"") && !masked.contains("AAAAAAAA"),
        "a viewer sees no secret: {masked}"
    );
    let admin = fixture.login("admin").await?;
    let shown = text(
        fixture
            .post(ENDPOINT, &admin, &form(&[("line", "show ")]))
            .await?,
    )
    .await?;
    assert!(
        shown.matches("AAAAAAAAAAAAAAAAAAAAAAAA").count() >= 3,
        "an administrator sees the keyword, the description and the hint: {shown}"
    );
    Ok(())
}
