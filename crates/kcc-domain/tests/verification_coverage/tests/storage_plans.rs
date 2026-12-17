//! Registry coverage of the file manager writes: each plans on a fake router that holds the
//! file it acts on and carries a read-back.

use kcc_domain::storage::{
    access::{AccessMode, plan_access_remove, plan_access_set},
    change_request,
    file_plan::{plan_copy, plan_erase, plan_mkdir, plan_remove_directory},
    path::FilePath,
};

use crate::{
    support::{Fixture, TestResult, administrator},
    tests::checked,
};

/// Plans the registry write `op` of the storage domain and checks its read-back.
///
/// # Panics
///
/// Panics when the router refuses the setup line the plan needs.
pub(crate) async fn check(fixture: &Fixture, op: &str) -> TestResult {
    let (ctx, admin) = (fixture.context(), administrator());
    let at = |text: &str| FilePath::parse(text);
    let user = "user-67";
    assert!(fixture.handle().configure(&format!("user {user}")));
    let plan = match op {
        "mkdir" => plan_mkdir(ctx, "router", &admin, &at("Media0:/cover67")?).await?,
        "rmdir" => {
            assert!(fixture.handle().configure("mkdir Media0:/cover67"));
            plan_remove_directory(ctx, "router", &admin, &at("Media0:/cover67")?).await?
        }
        "erase" => plan_erase(ctx, "router", &admin, &at("Media0:/notes.txt")?, true).await?,
        "copy" => {
            let source = at("Media0:/notes.txt")?;
            plan_copy(
                ctx,
                "router",
                &admin,
                (&source, &at("Media0:/cover67.txt")?),
                true,
            )
            .await?
        }
        "access_set" => {
            plan_access_set(
                ctx,
                "router",
                &admin,
                (&at("Media0:/docs")?, user),
                AccessMode::Read,
            )
            .await?
        }
        "access_remove" => {
            assert!(
                fixture
                    .handle()
                    .configure(&format!("access Media0:/docs {user} read"))
            );
            plan_access_remove(ctx, "router", &admin, (&at("Media0:/docs")?, user)).await?
        }
        _ => return Err("uncovered storage operation".into()),
    };
    checked(change_request(&plan)?)
}
