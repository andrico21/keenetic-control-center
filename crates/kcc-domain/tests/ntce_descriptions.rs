//! The description of an application filter profile: set to the text it already has, a profile
//! reads back as the same row and the change is not reported as failed, whatever the text holds.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ntce_support/helpers.rs"]
mod ntce_support;
mod support;

use kcc_domain::ntce::{
    self,
    profile::{ProfileEdit, ProfileKind},
    profile_add::ProfileSpec,
};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{held, listing},
    support::{PROFILES, TestResult},
};

/// The texts a description takes: words, quotes, a backslash, the characters a CLI line is
/// split on, other scripts, words the CLI itself uses and the longest text of 256 bytes.
fn texts() -> Vec<String> {
    [
        "plain",
        "two words",
        "a  b",
        "with \"quotes\"",
        "back\\slash",
        "\\\"",
        "semi;colon",
        "pipe|bar",
        "hash # sign",
        "#",
        "!bang",
        "\u{fc}n\u{ef}code \u{442}\u{435}\u{43a}\u{441}\u{442}",
        "no x",
        "enable",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(["x".repeat(256), "\u{e9}".repeat(128)])
    .collect()
}

/// A profile that has the description `text` and sets it again.
///
/// The router state is right, so the change is not reported as failed: it reads back and leaves
/// exactly the one row, and a different text still replaces it.
#[tokio::test]
async fn a_description_set_to_the_text_it_has_reads_back() -> TestResult {
    for firmware in PROFILES {
        for text in texts() {
            let fixture = listing(firmware, FaultInjection::default()).await?;
            let router = fixture.context();
            let mut changes = fixture.changes().await?;
            let mut spec = ProfileSpec::new("profile-1".to_owned(), ProfileKind::Deny);
            spec.description = Some(text.clone());
            drop(ntce::filter::apply_profile_add(&mut changes, router, &spec).await?);

            let same = ntce::filter::plan_profile_edit(
                router,
                "profile-1",
                &ProfileEdit::Description(Some(text.clone())),
            )
            .await?;
            let outcome = ntce::apply(&mut changes, &same).await;
            let other = ntce::filter::plan_profile_edit(
                router,
                "profile-1",
                &ProfileEdit::Description(Some("other text".to_owned())),
            )
            .await?;
            drop(ntce::apply(&mut changes, &other).await?);

            assert!(outcome.is_ok(), "{firmware:?} {text:?}: {outcome:?}");
            assert_eq!(
                held(&fixture, "ntce filter profile profile-1 description")?.len(),
                1,
                "{firmware:?} {text:?}"
            );
            let description = ntce::read_configuration(router)
                .await?
                .profiles
                .first()
                .and_then(|profile| profile.description.clone());
            assert_eq!(description.as_deref(), Some("other text"), "{firmware:?}");
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
