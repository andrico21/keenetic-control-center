//! The mesh planners of the registry coverage, on synthetic inputs.

use kcc_domain::{
    ChangeOp, RouterCtx,
    mesh::{self, settings::MeshSetting},
};

use crate::support::TestResult;

/// The plan of the mesh operation `op` on synthetic inputs.
pub(super) async fn mesh_plan(router: &RouterCtx, op: &str) -> TestResult<ChangeOp> {
    Ok(match op {
        "acquire" => mesh::plan_acquire(router, "coverage67")?,
        "member_remove" => mesh::removal::plan_remove(router, "Extender0").await?,
        "backhaul_shutdown" => {
            mesh::settings::plan_setting(router, &MeshSetting::BackhaulShutdown(true)).await?
        }
        "auto_ap_shutdown" => {
            mesh::settings::plan_setting(router, &MeshSetting::AutoApShutdown(true)).await?
        }
        "member_update_channel" => {
            let set = MeshSetting::MemberChannel {
                member: "Extender0".to_owned(),
                channel: Some("stable".to_owned()),
            };
            mesh::settings::plan_setting(router, &set).await?
        }
        _ => return Err("uncovered mesh operation".into()),
    })
}
