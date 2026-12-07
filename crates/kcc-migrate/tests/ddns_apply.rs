//! A dynamic DNS profile with a password is applied whole to a target router.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared migration fixture; this suite needs part of it"
)]
#[path = "support/apply_fixture.rs"]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish migration safety"
)]
mod tests {
    use core::error::Error;

    use kcc_app::audit::verify_chain;
    use kcc_config::ns3;
    use kcc_migrate::{apply::Applier, planner::Choices};
    use kcc_testkit::{FaultInjection, model::Profile};
    use secrecy::SecretString;

    use super::support::Fixture;

    /// A profile whose password holds a space is built from its `ns3` line.
    ///
    /// The engine decodes the password into protected storage, so the profile reaches the
    /// target with its password, its service and every other option, and the secret is in no
    /// report, audit entry or debug text.
    #[tokio::test]
    async fn a_profile_with_a_password_that_holds_a_space_reaches_the_target_whole()
    -> Result<(), Box<dyn Error>> {
        let fixture = Fixture::spawn(Profile::default(), FaultInjection::default()).await?;
        let secret = "pass phrase with spaces";
        let encoded = ns3::encode(&SecretString::from(secret.to_owned()))?;
        let text = format!(
            "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\ndyndns profile office\n type noip\n domain office.example.invalid\n username user-1\n password ns3 {encoded}\n send-address\n!\n"
        );
        let request = fixture.plan_text(text, &Choices::default()).await?;
        let (_id, done) = Applier::start(&fixture.runner, request).await?;
        let mut applier = done.await??;

        assert_eq!(applier.report().failure, None);
        let running = fixture.handle.running_config_text();
        for expected in [
            "dyndns profile office",
            " type noip",
            " domain office.example.invalid",
            " username user-1",
            " password ns3 ",
            " send-address",
        ] {
            assert!(running.contains(expected), "{expected}: {running}");
        }
        assert!(!running.contains(secret));
        let public = format!(
            "{applier:?} {}",
            serde_json::to_string(&verify_chain(fixture.state.dir())?)?
        );
        assert!(!public.contains(secret));
        assert!(!public.contains(&encoded));
        applier.rollback().await?;
        drop(applier);
        fixture.handle.shutdown().await?;
        Ok(())
    }
}
