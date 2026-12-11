//! What the page of the applications reads: every shape a router may print a list in, a router
//! without an application, the users that may use file sharing and the secrets the read never
//! holds.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::{
    DomainError,
    applications::{self, setting::Setting},
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// A KN-3810 (which has every application) on `firmware` whose `show rc` answers carry `nodes`.
async fn router_with(firmware: Firmware, nodes: &[(&str, Value)]) -> TestResult<Fixture> {
    let faults = nodes
        .iter()
        .fold(FaultInjection::default(), |faults, (pointer, value)| {
            faults.rc_override(*pointer, value.clone())
        });
    let builder = FakeRouter::builder(Profile::new(Model::Kn3810, firmware)?).faults(faults);
    Fixture::spawn_builder(builder, None).await
}

/// A share is a map of rows keyed by label, a list of rows or one row; the description is
/// optional.
#[tokio::test]
async fn the_shares_decode_in_each_shape_a_router_may_print_them() -> TestResult {
    let shapes = [
        json!({"share": {"media": {"mount": "volume-1:/media", "description": "d-1"}, "docs": {"mount": "volume-1:/docs"}}}),
        json!({"share": [{"label": "media", "mount": "volume-1:/media", "description": "d-1"}, {"label": "docs", "mount": "volume-1:/docs"}]}),
    ];
    for firmware in PROFILES {
        for shape in &shapes {
            let fixture = router_with(firmware, &[("/cifs", shape.clone())]).await?;
            let state = applications::read(fixture.context()).await?;

            let mut rows: Vec<(&str, &str, Option<&str>)> = state
                .cifs
                .shares
                .iter()
                .map(|share| {
                    (
                        share.label.as_str(),
                        share.mount.as_str(),
                        share.description.as_deref(),
                    )
                })
                .collect();
            rows.sort_unstable();
            assert_eq!(
                rows,
                [
                    ("docs", "volume-1:/docs", None),
                    ("media", "volume-1:/media", Some("d-1"))
                ],
                "{firmware:?}"
            );
            fixture.shutdown().await?;
        }
        let one = router_with(
            firmware,
            &[(
                "/cifs",
                json!({"share": {"label": "only", "mount": "volume-1:/only"}}),
            )],
        )
        .await?;
        let state = applications::read(one.context()).await?;
        assert_eq!(
            state.cifs.shares.len(),
            1,
            "{firmware:?}: one row is one share"
        );
        one.shutdown().await?;
    }
    Ok(())
}

/// The DLNA directories decode as texts, as rows and as a map keyed by place.
///
/// The torrent client's remote-control port decodes as a number, as text and as an object that
/// says whether it is public; a `null` node as none.
#[tokio::test]
async fn directories_and_the_remote_control_port_decode_in_each_shape() -> TestResult {
    for firmware in PROFILES {
        for directory in [
            json!(["volume-1:/a", "volume-1:/b"]),
            json!([{"directory": "volume-1:/a"}, {"directory": "volume-1:/b"}]),
            json!({"volume-1:/a": {}, "volume-1:/b": {}}),
        ] {
            let fixture = router_with(
                firmware,
                &[("/dlna", json!({"port": "8200", "directory": directory}))],
            )
            .await?;
            let state = applications::read(fixture.context()).await?;
            let mut places = state.dlna.directories.clone();
            places.sort_unstable();
            assert_eq!(places, ["volume-1:/a", "volume-1:/b"], "{firmware:?}");
            assert_eq!(state.dlna.port, Some(8200), "a port printed as text");
            fixture.shutdown().await?;
        }
        for (rpc, port, public) in [
            (json!(8090_u64), Some(8090_u64), false),
            (json!("8090"), Some(8090_u64), false),
            (
                json!({"port": 8090_u64, "public": true}),
                Some(8090_u64),
                true,
            ),
            (json!({"port": "8090"}), Some(8090_u64), false),
            (Value::Null, None, false),
        ] {
            let fixture = router_with(firmware, &[("/torrent", json!({"rpc-port": rpc}))]).await?;
            let state = applications::read(fixture.context()).await?;
            assert_eq!(
                (state.torrent.rpc_port, state.torrent.rpc_public),
                (port, public),
                "{firmware:?}"
            );
            assert_eq!(
                state.value(Setting::TorrentRpcPort).as_deref(),
                match (port, public) {
                    (Some(_), true) => Some("8090 public"),
                    (Some(_), false) => Some("8090"),
                    (None, _) => None,
                }
            );
            fixture.shutdown().await?;
        }
        let nulls =
            router_with(firmware, &[("/dlna", Value::Null), ("/cifs", Value::Null)]).await?;
        let state = applications::read(nulls.context()).await?;
        assert!(state.dlna.directories.is_empty() && state.cifs.shares.is_empty());
        nulls.shutdown().await?;
    }
    Ok(())
}

/// `WebDAV`'s level is the object `{<level>: true}` a KN-1811 on 5.1.10 prints, or text; a node with
/// no level, and a number, are none and a refusal.
#[tokio::test]
async fn a_webdav_level_decodes_as_the_flag_object_or_as_text() -> TestResult {
    for firmware in PROFILES {
        for (node, level) in [
            (json!({"security-level": {"public": true}}), Some("public")),
            (
                json!({"security-level": {"private": true}}),
                Some("private"),
            ),
            (json!({"security-level": "private"}), Some("private")),
            (json!({"security-level": {"public": false}}), None),
            (json!({"enable": true}), None),
        ] {
            let fixture = router_with(firmware, &[("/ip/http/webdav", node)]).await?;
            let state = applications::read(fixture.context()).await?;
            assert_eq!(
                state.webdav.security_level.as_deref(),
                level,
                "{firmware:?}"
            );
            fixture.shutdown().await?;
        }
        let fixture = router_with(
            firmware,
            &[("/ip/http/webdav", json!({"security-level": 7_u8}))],
        )
        .await?;
        assert!(
            matches!(
                applications::read(fixture.context()).await,
                Err(DomainError::UnreadableAnswer(_))
            ),
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A member of a shape no router prints fails the read with its path and never with its value.
#[tokio::test]
async fn a_shape_that_fits_nothing_fails_without_a_value() -> TestResult {
    let marker = format!("marker-{}", 40_u8 + 2);
    for firmware in PROFILES {
        for (pointer, node) in [
            ("/cifs", json!({"automount": {"nested": marker}})),
            ("/dlna", json!({"port": {"nested": marker}})),
            ("/torrent", json!({"rpc-port": [marker]})),
        ] {
            let fixture = router_with(firmware, &[(pointer, node)]).await?;
            let outcome = applications::read(fixture.context()).await;
            let Err(error @ DomainError::UnreadableAnswer(_)) = outcome else {
                return Err(format!("{firmware:?} {pointer}: {outcome:?}").into());
            };
            assert!(!format!("{error:?}{error}").contains(&marker), "{pointer}");
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// The read names the users that may use file sharing (the `cifs` tag, in any letter case) and
/// holds no password: not in the model, not in what the model serialises to.
#[tokio::test]
async fn the_users_of_file_sharing_are_named_and_no_password_is_read() -> TestResult {
    let hash = format!("{:x}", 0x00c0_ffee_u32);
    for firmware in PROFILES {
        let users = json!({
            "user-1": {"tag": ["cifs", "http"], "password": hash},
            "user-2": {"tag": ["http"], "password": hash},
            "user-3": {"tag": ["CIFS"]},
        });
        let fixture = router_with(firmware, &[("/user", users)]).await?;
        let state = applications::read(fixture.context()).await?;

        assert_eq!(state.smb_users, ["user-1", "user-3"], "{firmware:?}");
        assert!(!serde_json::to_string(&state)?.contains(&hash));
        assert!(!format!("{state:?}").contains(&hash));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router answers `show rc` of an application it does not have as "not found": the read
/// reports every application as it has it and the page can say which are missing.
#[tokio::test]
async fn an_application_the_configuration_lacks_reads_as_not_configured() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let state = applications::read(fixture.context()).await?;

        assert!(
            state.cifs.available && state.webdav.available,
            "{firmware:?}"
        );
        assert!(state.cifs.shares.is_empty() && state.dlna.directories.is_empty());
        assert!(!state.cifs.enabled && !state.cifs.permissive);
        assert!(
            state.printers.is_empty(),
            "{firmware:?}: the capture lists no printer"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
