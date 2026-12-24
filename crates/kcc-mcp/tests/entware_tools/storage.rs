//! `kcc_storage_write` `eject` and `initialize` of the drive Entware runs from.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance tests assert refusals and the request log"
)]
mod tests {
    use serde_json::{Value, json};

    use crate::{
        helpers::{every, lab_on, lines, refused_quietly},
        lab::{TestResult, admin},
    };

    /// The storage write tool.
    const STORAGE: &str = "kcc_storage_write";

    /// Todo 14: the Entware drive is ejected or initialized only when acknowledged.
    ///
    /// Without `acknowledge_entware_drive` the call is refused with `conflict` and never
    /// sent; with it the router receives the line (the fake router refuses every eject).
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_entware_drive_needs_the_acknowledgement() -> TestResult {
        for (op, line, outcome) in [
            ("initialize", "media Media0 initialize ext4", None),
            ("eject", "system eject Media0", Some("router_rejected")),
        ] {
            let lab = lab_on(every(true), admin()).await?;
            assert!(lab.router("lab-1")?.configure("opkg disk fixture-media:/"));
            let call = json!({"host": "lab-1", "op": op, "name": "Media0", "confirm": true});

            let refused = lab.call(STORAGE, call.clone(), false).await?;
            assert_eq!(refused.error(), Some("conflict"), "{op}: {refused:?}");
            assert!(
                lines(&lab)?.iter().all(|sent| sent != line),
                "{op}: the router heard {line}"
            );

            let mut acknowledged = call;
            if let Some(object) = acknowledged.as_object_mut() {
                drop(object.insert("acknowledge_entware_drive".to_owned(), json!(true)));
            }
            let reply = lab.call(STORAGE, acknowledged, false).await?;
            assert_eq!(reply.error(), outcome, "{op}: {reply:?}");
            assert!(
                lines(&lab)?.iter().any(|sent| sent == line),
                "{op}: {line} was not sent"
            );
            lab.stop().await?;
        }
        Ok(())
    }

    /// Todo 14: `initialize` is destructive: refused without the server switch or without
    /// `confirm`, before the router is contacted.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn initialize_needs_the_server_switch_and_confirmation() -> TestResult {
        let call = json!({"host": "lab-1", "op": "initialize", "name": "Media0"});
        let off = lab_on(every(false), admin()).await?;
        let mut confirmed = call.clone();
        if let Some(object) = confirmed.as_object_mut() {
            drop(object.insert("confirm".to_owned(), json!(true)));
        }
        refused_quietly(&off, (STORAGE, confirmed), "destructive_disabled").await?;
        off.stop().await?;
        let on = lab_on(every(true), admin()).await?;
        refused_quietly(&on, (STORAGE, call), "confirm_required").await?;
        on.stop().await
    }

    /// Todo 18: on the captured storage shapes `kcc_system_read` keeps every key a volume
    /// and a USB device had, and a volume gains the id of its partition.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn storage_reads_keep_their_keys_and_gain_the_partition() -> TestResult {
        let lab = lab_on(every(true), admin()).await?;
        let read = async |op: &str| -> TestResult<Option<Value>> {
            let call = json!({"host": "lab-1", "op": op});
            let reply = lab.call("kcc_system_read", call, false).await?;
            Ok(reply.value()?.pointer("/value/0").cloned())
        };
        let volume = read("storage_media").await?.ok_or("a volume")?;
        let device = read("storage_usb").await?.ok_or("a device")?;
        lab.stop().await?;

        for (key, value) in [
            ("id", json!("Media0")),
            ("label", json!("fixture-media")),
            ("filesystem", json!("ext4")),
            ("size", json!(8_000_000_000_u64)),
            ("free", json!(6_000_000_000_u64)),
            ("uuid", json!("0f1e2d3c-4b5a-4978-8796-a5b4c3d2e1f0")),
            ("initialize-supported", json!(["default", "ext4", "ntfs"])),
            ("partition", json!("Partition1")),
        ] {
            assert_eq!(volume.get(key), Some(&value), "{key}: {volume}");
        }
        for key in ["vendor", "product"] {
            assert!(device.get(key).is_some(), "{key}: {device}");
        }
        assert_eq!(device.get("id"), Some(&json!("Usb0")), "{device}");
        assert_eq!(device.get("connected"), Some(&json!(true)), "{device}");
        Ok(())
    }
}
