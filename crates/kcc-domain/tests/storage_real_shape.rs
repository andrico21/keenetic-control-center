//! Storage, USB and UPnP reads of the answers a real router gives: `show media` keyed by
//! medium with a `partition` map, `show usb` keyed by device under `device`, and `{}` for
//! no UPnP redirect.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "storage_real_shape/entware.rs"]
mod entware;
mod support;

use kcc_domain::{firewall::read, storage};
use kcc_testkit::model::Firmware;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show media` fixture.
const MEDIA: &str = include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-media.json");

/// The real-shape `show usb` fixture.
const USB: &str = include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-usb.json");

/// The real-shape `show upnp redirect` fixture.
const UPNP: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-upnp-redirect.json");

/// The real-shape `show media` fixture, its partition formatted as `fstype` and its medium
/// able to initialize ext4.
pub(crate) fn media_as(fstype: &str) -> TestResult<Value> {
    let mut media: Value = serde_json::from_str(MEDIA)?;
    let medium = media.get_mut("FlashStorage").ok_or("the medium")?;
    *medium
        .pointer_mut("/partition/Partition1/fstype")
        .ok_or("the partition")? = json!(fstype);
    *medium
        .pointer_mut("/initialize-supported")
        .ok_or("the initialize list")? = json!(["ext4"]);
    Ok(media)
}

/// The volumes `show media` gives when the fake answers `media`.
async fn volumes(firmware: Firmware, media: Value) -> TestResult<Vec<Value>> {
    let fixture = Fixture::spawn_with_show(firmware, [("media", media)]).await?;
    let read = storage::read_media(fixture.context()).await;
    fixture.shutdown().await?;
    Ok(read?
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()?)
}

/// Todo 18: the captured medium gives one volume per partition: the medium's key as `id`,
/// the partition's id, label, filesystem and decimal sizes as typed fields, and the other
/// fields once each.
#[tokio::test]
async fn the_real_media_answer_gives_one_volume_per_partition() -> TestResult {
    for firmware in PROFILES {
        let fixture =
            Fixture::spawn_with_show(firmware, [("media", serde_json::from_str(MEDIA)?)]).await?;
        let outcome = storage::read_media(fixture.context()).await;
        fixture.shutdown().await?;
        let found = outcome?;

        assert_eq!(found.len(), 1, "{firmware}");
        let volume = found.first().ok_or("a volume")?;
        assert_eq!(volume.id.as_deref(), Some("FlashStorage"));
        assert_eq!(volume.label.as_deref(), Some("volume-1"));
        assert_eq!(volume.filesystem.as_deref(), Some("ubifs"));
        assert_eq!(volume.size, Some(0x40_0000));
        assert_eq!(volume.free, Some(0x10_0000));
        for (key, value) in [
            ("uuid", json!("00000000-0000-0000-0000-000000000001")),
            ("state", json!("MOUNTED")),
            ("bus", json!("mtd")),
            ("removable", json!(false)),
            ("ejectable", json!(false)),
            ("initialize-supported", json!([])),
            ("used-by", json!([])),
            ("check-supported", json!(false)),
        ] {
            assert_eq!(volume.extra.get(key), Some(&value), "{key}");
        }
        for key in [
            "id",
            "label",
            "filesystem",
            "size",
            "free",
            "partition",
            "fstype",
            "total",
            "serial",
        ] {
            assert!(!volume.extra.contains_key(key), "{key}");
        }
        let text = serde_json::to_string(volume)?;
        assert_eq!(text.matches("\"id\":").count(), 1, "{text}");
        let shown: Value = serde_json::from_str(&text)?;
        assert_eq!(shown.get("id"), Some(&json!("FlashStorage")));
        assert_eq!(shown.get("partition"), Some(&json!("Partition1")));
    }
    Ok(())
}

/// Todo 18: bare and partitioned media decode, and so does the previous bare list.
///
/// A medium without partitions is one volume without a partition (its size is the
/// medium's); a medium with two partitions is two volumes of the same id (a partition
/// without an `id` is named by its key).
#[tokio::test]
async fn bare_and_partitioned_media_and_the_previous_list_decode() -> TestResult {
    let media = json!({
        "Media0": {"bus": "usb", "size": "1000", "state": "ACTIVE", "partition": {}},
        "Media1": {"bus": "usb", "initialize-supported": ["ext4"], "partition": {
            "Partition2": {"fstype": "swap", "total": 300_u32, "free": "300"},
            "Partition1": {"id": "Partition1", "label": "volume-2", "fstype": "ext4", "total": "900", "free": "100"}
        }}
    });
    let previous =
        json!([{"id":"Media9","label":"volume-9","filesystem":"ext4","size":7_u8,"free":3_u8}]);
    for firmware in PROFILES {
        let read = volumes(firmware, media.clone()).await?;
        let seen: Vec<(Value, Value, Value, Value)> = read
            .iter()
            .map(|volume| {
                let field = |name: &str| volume.get(name).cloned().unwrap_or(Value::Null);
                (
                    field("id"),
                    field("partition"),
                    field("filesystem"),
                    field("size"),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (json!("Media0"), Value::Null, Value::Null, json!(1000_u16)),
                (
                    json!("Media1"),
                    json!("Partition1"),
                    json!("ext4"),
                    json!(900_u16)
                ),
                (
                    json!("Media1"),
                    json!("Partition2"),
                    json!("swap"),
                    json!(300_u16)
                ),
            ],
            "{firmware}"
        );
        let old = volumes(firmware, previous.clone()).await?;
        assert_eq!(old.len(), 1, "{firmware}");
        let volume = old.first().ok_or("the previous volume")?;
        assert_eq!(volume.get("id"), Some(&json!("Media9")));
        assert_eq!(volume.get("label"), Some(&json!("volume-9")));
        assert_eq!(volume.get("size"), Some(&json!(7_u8)));
    }
    Ok(())
}

/// Todo 18: the captured `show usb` gives one connected device per key under `device`, with
/// its fields kept; the previous bare list and an empty answer still decode.
#[tokio::test]
async fn the_real_usb_answer_gives_one_device_per_key() -> TestResult {
    let previous = json!([{"id":"Usb9","vendor":"vendor-9","connected":false}]);
    for firmware in PROFILES {
        for (answer, ids) in [
            (serde_json::from_str::<Value>(USB)?, vec!["1-1"]),
            (previous.clone(), vec!["Usb9"]),
            (json!({}), Vec::new()),
            (json!({"device": {}}), Vec::new()),
        ] {
            let fixture = Fixture::spawn_with_show(firmware, [("usb", answer)]).await?;
            let read = storage::read_usb(fixture.context()).await;
            fixture.shutdown().await?;
            let devices = read?;

            let read_ids: Vec<&str> = devices
                .iter()
                .filter_map(|device| device.id.as_deref())
                .collect();
            assert_eq!(read_ids, ids, "{firmware}");
            if let Some(device) = devices
                .first()
                .filter(|device| device.id.as_deref() == Some("1-1"))
            {
                assert_eq!(device.connected, Some(true));
                assert_eq!(device.extra.get("subsystem"), Some(&json!("storage")));
                assert_eq!(device.extra.get("usb-version"), Some(&json!("2.00")));
                let text = serde_json::to_string(device)?;
                assert_eq!(text.matches("\"id\":").count(), 1, "{text}");
            }
        }
    }
    Ok(())
}

/// Todo 18: `{}` is no UPnP redirect; a bare list and an object with one list still decode.
#[tokio::test]
async fn an_empty_upnp_answer_is_no_redirect() -> TestResult {
    let row = json!({"protocol":"tcp","external-port":40000_u16,"internal-address":"192.0.2.40","internal-port":40000_u16});
    for firmware in PROFILES {
        for (answer, count) in [
            (serde_json::from_str::<Value>(UPNP)?, 0_usize),
            (json!([row.clone()]), 1),
            (json!({"redirect": [row.clone()]}), 1),
        ] {
            let fixture = Fixture::spawn_with_show(firmware, [("upnp/redirect", answer)]).await?;
            let read = read::upnp_redirects(fixture.context()).await;
            fixture.shutdown().await?;
            let redirects = read?;

            assert_eq!(redirects.len(), count, "{firmware}");
            if let Some(redirect) = redirects.first() {
                assert_eq!(redirect.external_port, Some(40_000));
                assert_eq!(redirect.internal_address.as_deref(), Some("192.0.2.40"));
            }
        }
    }
    Ok(())
}
