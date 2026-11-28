//! The Entware drive on the captured `show media` shape: the guard, the wait for ext4 and
//! the eligible drives all name the medium by its key.

use kcc_domain::{DomainError, entware, storage};
use kcc_testkit::model::Firmware;
use serde_json::{Value, json};

use crate::{
    media_as,
    support::{Fixture, PROFILES, TestResult, administrator},
};

/// The medium name a storage plan sends.
fn planned_name(plan: &kcc_domain::ChangeOp) -> Option<Value> {
    let request = plan.requests.first()?;
    request.value().get("name").cloned()
}

/// Todo 18: with `opkg disk` naming the captured partition by its label or uuid, ejecting or
/// initializing its medium is refused until acknowledged, and then planned for the medium's
/// key.
#[tokio::test]
async fn the_entware_partition_guards_its_medium_until_acknowledged() -> TestResult {
    for disk in ["volume-1:/", "00000000-0000-0000-0000-000000000001:/"] {
        let fixture =
            Fixture::spawn_with_show(Firmware::V5_1, [("media", media_as("ext4")?)]).await?;
        assert!(fixture.handle().configure(&format!("opkg disk {disk}")));
        let ctx = fixture.context();
        let role = administrator();

        let configured = entware::configured_media(ctx).await?;

        assert_eq!(configured.as_deref(), Some("FlashStorage"), "{disk}");
        let used = configured.as_deref();
        let medium = "FlashStorage";
        let eject = storage::plan_eject(ctx, "router", &role, medium, true, used, false);
        let initialize = storage::plan_initialize(ctx, "router", &role, medium, true, used, false);
        assert!(
            matches!(eject, Err(DomainError::EntwareDriveInUse)),
            "{disk}: {eject:?}"
        );
        assert!(
            matches!(initialize, Err(DomainError::EntwareDriveInUse)),
            "{disk}: {initialize:?}"
        );
        let ejected = storage::plan_eject(ctx, "router", &role, medium, true, used, true)?;
        let initialized = storage::plan_initialize(ctx, "router", &role, medium, true, used, true)?;
        assert_eq!(planned_name(&ejected), Some(json!(medium)), "{disk}");
        assert_eq!(planned_name(&initialized), Some(json!(medium)), "{disk}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 18: the wait for an initialized medium ends once the answer shows an ext4 partition
/// on it.
#[tokio::test]
async fn the_wait_ends_on_an_ext4_partition_of_the_medium() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("media", media_as("ext4")?)]).await?;

        let waited = storage::wait_initialized(fixture.context(), "FlashStorage").await;

        fixture.shutdown().await?;
        waited?;
    }
    Ok(())
}

/// Todo 18: Entware lists the captured ext4 partition with a unique label as an eligible
/// drive of its medium, and a medium with two partitions is offered for initialize once.
#[tokio::test]
async fn entware_lists_the_ext4_partition_by_its_medium() -> TestResult {
    for firmware in PROFILES {
        let mut media = media_as("ext4")?;
        let medium = media.get_mut("FlashStorage").ok_or("the medium")?;
        let partitions = medium
            .get_mut("partition")
            .and_then(Value::as_object_mut)
            .ok_or("the partitions")?;
        drop(partitions.insert(
            "Partition2".to_owned(),
            json!({"id": "Partition2", "fstype": "swap", "total": "300", "free": "300"}),
        ));
        let fixture = Fixture::spawn_with_show(firmware, [("media", media)]).await?;

        let read = entware::read_status(fixture.context()).await;

        fixture.shutdown().await?;
        let status = read?;
        let drives: Vec<(&str, &str, Option<u64>)> = status
            .drives
            .iter()
            .map(|drive| {
                (
                    drive.media_id.as_str(),
                    drive.disk_arg.as_str(),
                    drive.free_bytes,
                )
            })
            .collect();
        assert_eq!(
            drives,
            [("FlashStorage", "volume-1:/", Some(0x10_0000))],
            "{firmware}"
        );
        assert_eq!(status.initializable, ["FlashStorage"], "{firmware}");
    }
    Ok(())
}
