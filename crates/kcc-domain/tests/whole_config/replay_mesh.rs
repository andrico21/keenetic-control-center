//! (B) Every mesh operation, replayed on every member of the mesh read.

use kcc_domain::{
    DomainError, DomainId,
    mesh::{self, settings::MeshSetting},
};

use crate::{
    capture::TestResult,
    outcome,
    replay_ops::{Outcomes, Replayed, go},
    support::Fixture,
};

/// Every mesh operation on every member of the mesh read.
pub(crate) async fn mesh_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Mesh;
    for (op, setting) in [
        ("backhaul_shutdown", MeshSetting::BackhaulShutdown(true)),
        ("auto_ap_shutdown", MeshSetting::AutoApShutdown(true)),
    ] {
        let planned = mesh::settings::plan_setting(router, &setting).await;
        go(
            fixture,
            out,
            (domain, op),
            planned.and_then(|planned_op| mesh::change_request(&planned_op)),
        )
        .await?;
    }
    for member in mesh::read_members(router).await.unwrap_or_default() {
        let Some(id) = member.id.clone().or_else(|| member.mac.clone()) else {
            continue;
        };
        let channel = MeshSetting::MemberChannel {
            member: id.clone(),
            channel: Some("stable".to_owned()),
        };
        let plans = [
            (
                "member_update_channel",
                mesh::settings::plan_setting(router, &channel).await,
            ),
            ("acquire", mesh::plan_acquire(router, &id)),
            (
                "member_remove",
                mesh::removal::plan_remove(router, &id).await,
            ),
            ("update_check", mesh::plan_update_check(router, &id)),
            ("update_start", mesh::plan_update_start(router, &id)),
        ];
        for (op, planned) in plans {
            go(
                fixture,
                out,
                (domain, op),
                planned.and_then(|planned_op| mesh::change_request(&planned_op)),
            )
            .await?;
        }
        let mut changes = fixture.changes().await?;
        let rebooted = mesh::reboot_member(&mut changes, router, &id, &id).await;
        drop(changes);
        let result = match rebooted {
            Ok(_done) => Ok(()),
            Err(mesh::RebootError::Domain(error)) => Err(error),
            Err(mesh::RebootError::Workflow(error)) => Err(error.into()),
            Err(_other) => Err(DomainError::ConfirmationRequired),
        };
        out.push(Replayed::new(domain, "member_reboot", outcome::of(&result)));
    }
    Ok(())
}
