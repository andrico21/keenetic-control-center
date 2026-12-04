//! Every number a plan and an apply report carry is the line's number in the whole source,
//! whatever the operator left out (todo 47).
//!
//! The phases of a plan used to number the lines of the trimmed source while its items
//! carried whole-source numbers, so an apply report attributed a failure to another line.
//! Prune entries are numbered after the last line of the whole source, so they never share
//! a number with a line, and the applier still recognizes a management line by its number.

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
    use alloc::{collections::BTreeSet, sync::Arc};
    use core::error::Error;

    use kcc_app::audit::{Actor, ActorKind};
    use kcc_config::config_text::flatten;
    use kcc_migrate::{
        apply::{Applier, ApplyRequest, ApplySource},
        inventory::{InventoryClient, TargetInventory, source_version},
        planner::{Choices, MigrationMaps, MigrationPlan, PlanError, PlannedLine, Planner},
        source::SourceConfig,
    };
    use kcc_rci::SecretBytes;
    use kcc_testkit::{
        FaultInjection,
        model::Profile,
        saved_config::{self, real_shape},
    };
    use secrecy::SecretString;

    use crate::support::Fixture;

    /// The password of the management line of [`source`].
    const SECRET: &str = "migrated-management-secret";

    /// A saved source of four lines: a bridge (0), the management login's new password
    /// (1) and two more bridges (2, 3).
    fn source() -> String {
        real_shape(
            &saved_config::header("Keenetic Giga", "4.3.0"),
            &format!(
                "interface Bridge11\n description first\n!\nuser admin password plain {SECRET}\n!\ninterface Bridge12\n description third\n!\ninterface Bridge13\n description fourth\n!\n"
            ),
        )
    }

    /// The inventory of the fixture's target.
    async fn inventory(fixture: &Fixture) -> Result<TargetInventory, Box<dyn Error>> {
        let client = fixture
            .registry
            .bootstrap_client(&fixture.role, "target")
            .await?;
        Ok(TargetInventory::collect(
            &InventoryClient::from_client(&client),
            Some(source_version("4.3.0")?),
        )
        .await?)
    }

    /// The numbers of the lines of a phase.
    fn numbers(lines: &[PlannedLine]) -> Vec<usize> {
        lines.iter().map(|line| line.source_index).collect()
    }

    /// The numbers of the plan's items.
    fn items(plan: &MigrationPlan) -> Vec<usize> {
        plan.items.iter().map(|item| item.source_index).collect()
    }

    /// Choices that confirm the reconnect address of the fixture's target.
    fn choices(fixture: &Fixture) -> Choices {
        Choices::default().with_reconnect_url(fixture.url.as_str().to_owned())
    }

    /// Todo 47: a plan of a source with a line left out numbers items and phases alike.
    ///
    /// The whole source numbers its lines 0 to 3 and puts the management line in the
    /// management phase; leaving line 0 out changes no number, and a plan blocked for a
    /// missing reconnect address names the management line by its whole-source number.
    #[tokio::test]
    async fn items_and_phases_carry_the_numbers_of_the_whole_source() -> Result<(), Box<dyn Error>>
    {
        let fixture = Fixture::spawn(Profile::default(), FaultInjection::default()).await?;
        let target = inventory(&fixture).await?;
        let whole = SourceConfig::from_bytes(source().as_bytes())?;
        let maps = MigrationMaps::default();

        let entire = Planner::plan(&whole, &target, &maps, &choices(&fixture))?;
        assert_eq!(items(&entire), [0, 1, 2, 3]);
        assert_eq!(numbers(&entire.phases.additive), [0, 2, 3]);
        assert_eq!(numbers(&entire.phases.management), [1]);

        let trimmed = whole.without(&BTreeSet::from([0]));
        let left = Planner::plan(&trimmed, &target, &maps, &choices(&fixture))?;
        assert_eq!(items(&left), [1, 2, 3]);
        assert_eq!(numbers(&left.phases.additive), [2, 3]);
        assert_eq!(numbers(&left.phases.management), [1]);

        let blocked = Planner::plan(&trimmed, &target, &maps, &Choices::default());
        let Err(PlanError::PlanBlocked { items: blocking }) = blocked else {
            return Err("a management line without a reconnect address did not block".into());
        };
        assert_eq!(
            blocking
                .iter()
                .map(|item| item.source_index)
                .collect::<Vec<_>>(),
            [1]
        );
        fixture.handle.shutdown().await?;
        Ok(())
    }

    /// Todo 47: a prune entry is numbered after the last line of the whole source.
    ///
    /// Numbered after the trimmed source, it would share a number with the last line kept.
    #[tokio::test]
    async fn a_prune_entry_is_numbered_after_the_whole_source() -> Result<(), Box<dyn Error>> {
        let fixture = Fixture::spawn(Profile::default(), FaultInjection::default()).await?;
        let target = inventory(&fixture).await?;
        let trimmed = SourceConfig::from_bytes(source().as_bytes())?.without(&BTreeSet::from([0]));
        let mut found = None;
        for candidate in flatten(&target.running_config)
            .iter()
            .map(ToString::to_string)
        {
            let mut choices = choices(&fixture);
            let _new = choices.prune_lines.insert(candidate);
            let plan = Planner::plan(&trimmed, &target, &MigrationMaps::default(), &choices)?;
            if !plan.phases.prune.is_empty() {
                found = Some(plan);
                break;
            }
        }
        let plan = found.ok_or("no line of the target can be pruned")?;
        assert_eq!(
            numbers(&plan.phases.prune),
            [4],
            "after the whole source's lines 0 to 3"
        );
        assert_eq!(items(&plan), [1, 2, 3]);
        fixture.handle.shutdown().await?;
        Ok(())
    }

    /// Todo 47: the applier applies a plan of a trimmed source, management line included,
    /// and its report names the lines by their whole-source numbers.
    #[tokio::test]
    async fn an_apply_report_names_lines_by_the_numbers_of_the_whole_source()
    -> Result<(), Box<dyn Error>> {
        let fixture = Fixture::spawn(Profile::default(), FaultInjection::default()).await?;
        let target = inventory(&fixture).await?;
        let text = source();
        let trimmed = SourceConfig::from_bytes(text.as_bytes())?.without(&BTreeSet::from([0]));
        let plan = Planner::plan(
            &trimmed,
            &target,
            &MigrationMaps::default(),
            &choices(&fixture),
        )?;
        let mut request = ApplyRequest::new(
            Arc::clone(&fixture.workflow),
            fixture.audit.clone(),
            Actor::new(ActorKind::Cli, "operator".to_owned()),
            fixture.role.clone(),
            "target".to_owned(),
            plan,
            ApplySource::File(SecretBytes::from(text.into_bytes())),
        );
        request.options.management_password = Some(SecretString::from(SECRET.to_owned()));
        let (_id, done) = Applier::start(&fixture.runner, request).await?;
        let applier = done.await??;
        assert_eq!(applier.report().failure, None);
        let mut sent = applier.report().applied.clone();
        sent.sort_unstable();
        assert_eq!(sent, [1, 2, 3], "line 0 was left out and never sent");
        assert_eq!(applier.report().failed, Vec::<usize>::new());
        drop(applier);
        fixture.handle.shutdown().await?;
        Ok(())
    }
}
