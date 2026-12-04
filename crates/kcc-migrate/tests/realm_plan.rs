//! A planned migration copies a router user's hash only to the exact realm of its source.
//!
//! The hash is `md5(login:realm:password)` over the realm's bytes, so the plan of a source
//! whose saved `Model` equals the target's realm sends the hash, and one that differs in
//! any way, letter case included, is held for a typed password. No surface shows a hash or a
//! typed password.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use core::{error::Error, net::SocketAddr, str::FromStr as _};

    use kcc_i18n::locale::Locale;
    use kcc_migrate::{
        inventory::{InventoryClient, TargetInventory, source_version},
        planner::{Choices, MigrationMaps, MigrationPlan, PlanError, Planner},
        report::MigrationReport,
        rules::reason::NeededInput,
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, log_capture, model::Profile,
        outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// The realm the saved configuration was made on.
    const SOURCE_REALM: &str = "Keenetic Ultra";

    /// A real read-only inventory of a fake router that advertises `realm`.
    async fn target(realm: &str) -> Result<TargetInventory, Box<dyn Error>> {
        let router = FakeRouter::builder(Profile::default())
            .realm(realm)
            .build()?;
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let collected = TargetInventory::collect(&client, Some(source_version("4.3.0")?)).await?;
        handle.shutdown().await?;
        Ok(collected)
    }

    /// Every printed form of `plan` and of its reports, and the captured log.
    fn surfaces(plan: &MigrationPlan, logs: &str) -> Result<Vec<String>, Box<dyn Error>> {
        let report = MigrationReport::from_plan(plan, Locale::En);
        Ok(vec![
            format!("{plan:?}"),
            serde_json::to_string(plan)?,
            report.to_json()?,
            report.to_markdown(Locale::En),
            report.to_html(Locale::En)?,
            logs.to_owned(),
        ])
    }

    /// Todo 47 follow-up: the realm is compared exactly, in the plan and in every shown text.
    ///
    /// The same realm sends the hash; a realm that differs only in case, another realm and a
    /// target that names none block the plan and ask for the user's password; a typed
    /// password is sent in place of the hash (a plain password is a management line, so the
    /// plan names the URL to reach the router at afterwards). The hash and the typed
    /// password are in no shown form of the plan, no report and no log.
    #[tokio::test]
    async fn the_realm_of_a_hash_is_compared_exactly_in_the_plan() -> Result<(), Box<dyn Error>> {
        let hash = format!("{:x}", u64::from(u32::MAX).wrapping_mul(0x9e37_79b9));
        let typed = format!("typed-{}", hash.chars().rev().collect::<String>());
        let text = format!(
            "! $$$ Model: {SOURCE_REALM}\n! $$$ Version: 4.3.0\nuser operator password md5 {hash}\n"
        );
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let maps = MigrationMaps::default();
        let (logs, _guard) = log_capture::start();

        let same = Planner::plan(
            &source,
            &target(SOURCE_REALM).await?,
            &maps,
            &Choices::default(),
        )?;
        assert!(
            same.phases.additive.iter().any(|line| {
                line.expose_command() == format!("user operator password md5 {hash}")
            }),
            "the hash of the same realm is sent"
        );
        let mut shown = surfaces(&same, &logs.text())?;

        for realm in ["keenetic ultra", "KEENETIC ULTRA", "Keenetic Giga"] {
            let held = Planner::plan(&source, &target(realm).await?, &maps, &Choices::default());
            let items = match held {
                Err(PlanError::PlanBlocked { items }) => items,
                other => return Err(format!("{realm:?} is not blocked: {other:?}").into()),
            };
            assert_eq!(
                items
                    .iter()
                    .map(|item| item.input.clone())
                    .collect::<Vec<_>>(),
                [Some(NeededInput::Password {
                    user: "operator".to_owned()
                })],
                "{realm}"
            );
            shown.push(format!("{items:?}"));
            let mut choices = Choices::default();
            let _previous = choices
                .new_passwords
                .insert("operator".to_owned(), SecretString::from(typed.clone()));
            choices.reconnect_url = Some("http://192.0.2.2".to_owned());
            let plan = Planner::plan(&source, &target(realm).await?, &maps, &choices)?;
            assert!(
                plan.phases.management.iter().any(|line| {
                    line.expose_command() == format!("user operator password plain {typed}")
                }),
                "{realm}: the typed password is sent"
            );
            shown.extend(surfaces(&plan, &logs.text())?);
        }
        for (index, surface) in shown.iter().enumerate() {
            assert!(!surface.contains(&hash), "surface {index} shows the hash");
            assert!(
                !surface.contains(&typed),
                "surface {index} shows the typed password"
            );
        }
        Ok(())
    }
}
