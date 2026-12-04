//! A raw restore compares the backup's `Model` with the `Model` the target's own
//! configuration names, never with what `show version` prints.
//!
//! A saved configuration spells its model `<brand> <name>` and `show version` prints
//! `<name> (<hardware id>)`, so no comparison of the two can accept a router's own backup.
//! The target's configuration is spelled like the backup by construction.
//!
//! The target is a replay of the committed real-shape fixtures, or, with
//! `KCC_LIVE_CAPTURE_DIR` set, of a real capture (its real `show version` and header).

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
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use core::error::Error;
    use std::{env, path::PathBuf};

    use kcc_migrate::{
        apply::{Applier, ApplyError, RawRestore},
        source::SourceConfig,
    };
    use kcc_rci::SecretBytes;
    use kcc_testkit::{
        FakeRouter, FaultInjection,
        capture::replay::Replay,
        migration,
        model::Profile,
        saved_config::{self, real_shape},
    };

    use crate::support::Fixture;

    /// The body of every backup the tests restore.
    const BODY: &str = "interface Bridge8\n description raw-source\n!\n";

    /// The replay the target serves: the capture named by `KCC_LIVE_CAPTURE_DIR`, else the
    /// committed fixtures.
    fn replay() -> Result<Replay, Box<dyn Error>> {
        Ok(match env::var_os("KCC_LIVE_CAPTURE_DIR") {
            Some(dir) => Replay::load(&PathBuf::from(dir))?,
            None => Replay::committed()?,
        })
    }

    /// The `Model` the replayed router's own configuration names.
    fn own_model(replay: &Replay) -> Result<String, Box<dyn Error>> {
        let running = replay.running_config().ok_or("no running configuration")?;
        SourceConfig::from_bytes(running.as_bytes())?
            .header
            .model
            .ok_or_else(|| "the router's configuration names no model".into())
    }

    /// A prepared raw restore onto `router`.
    async fn restore_onto(router: FakeRouter) -> Result<(Fixture, RawRestore), Box<dyn Error>> {
        let mut scenario = migration::Fixture::default();
        scenario.mode = Some("router".to_owned());
        let fixture = Fixture::from_router(router.with_migration(scenario), "admin").await?;
        let request = fixture.request(0).await?;
        let applier = Applier::prepare(request).await?;
        Ok((fixture, RawRestore::new(applier, true)?))
    }

    /// A backup whose header names `model` and a firmware the target has.
    fn backup(model: &str) -> SecretBytes {
        SecretBytes::from(real_shape(&saved_config::header(model, "4.3.0"), BODY).into_bytes())
    }

    /// How many requests of the target went to the upload endpoint.
    fn uploads(fixture: &Fixture) -> usize {
        fixture
            .handle
            .request_log()
            .iter()
            .filter(|entry| entry.path().starts_with("/fui/"))
            .count()
    }

    /// Todo 47: a router's own backup restores onto a router that reports that very router.
    ///
    /// The replay's `show version` spells the model differently from the saved header (the
    /// premise of the test); the guard passes because it reads the target's own header, and
    /// the backup reaches the upload. The replay cannot reproduce an uploaded file, so the
    /// restore ends at its verification, not at the hardware check.
    #[tokio::test]
    async fn a_routers_own_backup_is_accepted_by_a_replay_of_the_same_router()
    -> Result<(), Box<dyn Error>> {
        let replay = replay()?;
        let model = own_model(&replay)?;
        let printed = replay
            .json("show-version")
            .and_then(|version| version.get("model"))
            .and_then(|value| value.as_str())
            .ok_or("no model in show version")?;
        assert_ne!(
            printed, model,
            "show version and the saved header spell the model alike: the test proves nothing"
        );
        let (fixture, mut restore) = restore_onto(replay.builder()?.build()?).await?;
        let outcome = restore.restore(&backup(&model)).await;
        assert_ne!(
            outcome,
            Err(ApplyError::HardwareMismatch),
            "the router's own backup was refused"
        );
        assert_eq!(uploads(&fixture), 1, "the backup reached the upload");
        drop(restore);
        fixture.handle.shutdown().await?;
        Ok(())
    }

    /// Todo 47: a backup of another model is refused before anything is sent.
    #[tokio::test]
    async fn a_backup_of_another_model_is_refused_and_nothing_is_sent() -> Result<(), Box<dyn Error>>
    {
        let replay = replay()?;
        let own = own_model(&replay)?;
        let (fixture, mut restore) = restore_onto(replay.builder()?.build()?).await?;
        let before = fixture.handle.startup_config_text();
        let other = format!("{own} Plus");
        assert_eq!(
            restore.restore(&backup(&other)).await,
            Err(ApplyError::HardwareMismatch)
        );
        assert_eq!(restore.report().failure, Some(ApplyError::HardwareMismatch));
        assert_eq!(uploads(&fixture), 0, "nothing was uploaded");
        assert_eq!(fixture.handle.startup_config_text(), before);
        drop(restore);
        fixture.handle.shutdown().await?;
        Ok(())
    }

    /// Todo 47: the models are compared exactly, the way the realm is.
    ///
    /// A model that differs only in case is another model; a backup that names none, and a
    /// target whose configuration names none, cannot be confirmed and are refused.
    #[tokio::test]
    async fn the_comparison_is_exact_and_an_unnamed_model_is_refused() -> Result<(), Box<dyn Error>>
    {
        let replay = replay()?;
        let own = own_model(&replay)?;
        let (fixture, mut restore) = restore_onto(replay.builder()?.build()?).await?;
        for refused in [own.to_ascii_uppercase(), own.to_ascii_lowercase()] {
            assert_ne!(refused, own, "the model has no letters to change");
            assert_eq!(
                restore.restore(&backup(&refused)).await,
                Err(ApplyError::HardwareMismatch),
                "{refused}"
            );
        }
        let unnamed = SecretBytes::from(
            b"! $$$ Version: 4.3.0\ninterface Bridge8\n description raw-source\n!\n".to_vec(),
        );
        assert_eq!(
            restore.restore(&unnamed).await,
            Err(ApplyError::HardwareMismatch)
        );
        assert_eq!(uploads(&fixture), 0, "nothing was uploaded");
        drop(restore);
        fixture.handle.shutdown().await?;

        let headerless = FakeRouter::builder(Profile::default())
            .faults(
                FaultInjection::default()
                    .config_answers_text("running-config.txt", "interface Bridge0\n!\n"),
            )
            .build()?;
        let (blind, mut guard) = restore_onto(headerless).await?;
        assert_eq!(
            guard.restore(&backup(&own)).await,
            Err(ApplyError::HardwareMismatch),
            "the target names no model"
        );
        assert_eq!(uploads(&blind), 0, "nothing was uploaded");
        drop(guard);
        blind.handle.shutdown().await?;
        Ok(())
    }
}
