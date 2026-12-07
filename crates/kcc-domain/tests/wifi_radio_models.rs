//! A radio option is planned only on a router whose model has it: the gating holds for the
//! models the catalog lists, and a model it does not list is shown every option.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

mod support;

use alloc::sync::Arc;

use kcc_catalog::{Catalog, ModelMatch};
use kcc_domain::{
    RouterCtx,
    wifi::{RadioSwitch, radio_options::plan_radio_switch},
};
use kcc_rci::{ObjectName, version::FirmwareVersion};
use kcc_testkit::model::Firmware;

use crate::support::{Fixture, PROFILES, TestResult, refused_by_catalog};

/// The router of `fixture` seen through the catalog view of `model` on the firmware line
/// `firmware`.
fn seen_as(fixture: &Fixture, firmware: Firmware, model: &str) -> TestResult<(RouterCtx, Catalog)> {
    let version = if firmware == Firmware::V4_3 {
        "4.3.9"
    } else {
        "5.1.0"
    };
    let catalog =
        Catalog::for_firmware_and_model(version.parse::<FirmwareVersion>()?, Some(model))?;
    let context = RouterCtx::new(Arc::clone(&fixture.context().client), catalog.clone());
    Ok((context, catalog))
}

/// An option a catalog model lacks is refused, and an unlisted model sees every option.
///
/// A KN-2410, a model the catalog lists, lacks beamforming, multi-user MIMO, OFDMA, target
/// wake time and spatial reuse: each is refused with nothing sent, while transmit bursting,
/// which it has, is planned. A KN-1010, which the catalog does not list, is shown the union
/// of every model's commands: every option is planned, and the router itself would refuse one
/// it lacks.
#[tokio::test]
async fn an_option_a_catalog_model_lacks_is_refused_and_an_unlisted_model_sees_every_option()
-> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let radio = ObjectName::try_from("WifiMaster0".to_owned())?;
        let (listed, exact) = seen_as(&fixture, firmware, "KN-2410")?;
        assert!(matches!(exact.model_match(), ModelMatch::Exact(_)));

        for switch in [
            RadioSwitch::BeamformingExplicit,
            RadioSwitch::BeamformingImplicit,
            RadioSwitch::DownlinkMuMimo,
            RadioSwitch::UplinkMuMimo,
            RadioSwitch::DownlinkOfdma,
            RadioSwitch::UplinkOfdma,
            RadioSwitch::TargetWakeTime,
            RadioSwitch::SpatialReuse,
        ] {
            let refused = plan_radio_switch(&listed, &radio, switch, true).await;
            assert!(
                refused_by_catalog(&refused),
                "{firmware:?} {switch:?}: {refused:?}"
            );
        }
        let burst = plan_radio_switch(&listed, &radio, RadioSwitch::TxBurst, true).await;
        assert!(burst.is_ok(), "{firmware:?}: {burst:?}");

        let (unlisted, union) = seen_as(&fixture, firmware, "KN-1010")?;
        assert!(matches!(union.model_match(), ModelMatch::Union));
        for switch in RadioSwitch::ALL {
            let planned = plan_radio_switch(&unlisted, &radio, switch, true).await;
            assert!(planned.is_ok(), "{firmware:?} {switch:?}: {planned:?}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
