//! The simulator's default storage, USB and UPnP answers in the shapes a real router gives.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use kcc_rci::{RciClient, RciPath};
    use kcc_testkit::{
        FaultInjection,
        model::{Model, Profile},
    };
    use serde_json::{Value, json};

    use crate::support::{TestResult, json, spawned};

    /// The raw answer of `show <segments>`.
    async fn raw(client: &RciClient, segments: &[&str]) -> TestResult<Value> {
        let path = RciPath::from_segments([&["show"][..], segments].concat())?;
        json(client.show(&path, &()).await?)
    }

    /// Asserts the captured `show media` shape: media keyed by name, each with its own
    /// fields and a `partition` map keyed by partition id.
    fn assert_media(media: &Value, profile: Profile) -> TestResult {
        let medium = media.get("Media0").ok_or("Media0 keyed by name")?;
        for key in ["bus", "ejectable", "removable", "state", "size"] {
            assert!(medium.get(key).is_some(), "{profile:?} medium lacks {key}");
        }
        assert!(
            medium
                .get("initialize-supported")
                .is_some_and(Value::is_array)
        );
        for key in ["id", "label", "filesystem", "free", "uuid"] {
            assert!(medium.get(key).is_none(), "{profile:?} medium has {key}");
        }
        let partition = medium
            .pointer("/partition/Partition1")
            .ok_or("a partition keyed by id")?;
        assert_eq!(partition.get("id"), Some(&json!("Partition1")));
        assert_eq!(partition.get("fstype"), Some(&json!("ext4")));
        for key in ["label", "uuid", "state"] {
            assert!(partition.get(key).is_some_and(Value::is_string), "{key}");
        }
        for key in ["total", "free"] {
            let text = partition.get(key).and_then(Value::as_str).ok_or(key)?;
            assert!(
                text.parse::<u64>().is_ok(),
                "{profile:?} {key} is decimal text"
            );
        }
        Ok(())
    }

    /// Todo 18: on every profile the default `show media`, `show usb` and `show upnp
    /// redirect` answers are the captured shapes.
    #[tokio::test]
    async fn default_storage_usb_and_upnp_answers_keep_the_captured_shapes() -> TestResult {
        let mut checked = 0_usize;
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let (handle, client) = spawned(profile, FaultInjection::default()).await?;
                let media = raw(&client, &["media"]).await?;
                let usb = raw(&client, &["usb"]).await?;
                let upnp = raw(&client, &["upnp", "redirect"]).await?;
                handle.shutdown().await?;

                assert_media(&media, profile)?;
                let device = usb
                    .pointer("/device/Usb0")
                    .ok_or("a device keyed by id under `device`")?;
                for key in [
                    "DEVICE",
                    "DEVPATH",
                    "port",
                    "power-control",
                    "subsystem",
                    "usb-version",
                ] {
                    assert!(
                        device.get(key).is_some_and(Value::is_string),
                        "{profile:?} {key}"
                    );
                }
                for key in ["id", "connected", "vendor"] {
                    assert!(device.get(key).is_none(), "{profile:?} device has {key}");
                }
                assert_eq!(upnp, json!({}), "{profile:?}");
                checked = checked.saturating_add(1);
            }
        }
        assert_eq!(checked, 7, "every simulator profile");
        Ok(())
    }

    /// Todo 18: `media <name> initialize ext4` empties the medium's partitions while the
    /// router prepares it and shows an ext4 partition from the third `show media` read on.
    #[tokio::test]
    async fn an_initialized_medium_shows_its_ext4_partition_on_the_third_read() -> TestResult {
        let (handle, client) = spawned(Profile::default(), FaultInjection::default()).await?;
        drop(client.parse("media Media0 initialize ext4").await?);
        let mut seen = Vec::new();
        for _read in 0_u8..3 {
            let media = raw(&client, &["media"]).await?;
            seen.push(media.pointer("/Media0/partition").cloned());
        }
        handle.shutdown().await?;

        let [first, second, third] = seen.as_slice() else {
            return Err("three reads".into());
        };
        assert_eq!(first, &Some(json!({})));
        assert_eq!(second, &Some(json!({})));
        let fstype = third
            .as_ref()
            .and_then(|partitions| partitions.pointer("/Partition1/fstype"));
        assert_eq!(fstype, Some(&json!("ext4")));
        Ok(())
    }
}
