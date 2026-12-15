//! The boundary of the IPv6 pinhole addition guard: a listed row hides an addition only when it
//! begins with the addition's WORDS, never with its text.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::nat::pinhole::{
    change,
    model::{Pinhole, Protocol},
};

use crate::support::{Fixture, PROFILES, TestResult};

/// The host's MAC address.
const HOST: &str = "02:00:00:00:00:01";

/// A port that starts the listed port's text is added: `44` beside a listed `443`, and `4430`
/// and a range that begins at it are other rows too.
#[tokio::test]
async fn a_port_that_starts_a_listed_ports_text_is_added() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure(&format!("ipv6 static tcp {HOST} 443"))
        );

        for (first, last) in [(44, None), (4430, None), (443, Some(500))] {
            let pinhole = Pinhole::new(HOST)?
                .with_protocol(Protocol::Tcp)
                .with_ports(first, last)?;

            let planned = change::plan_add(fixture.context(), &pinhole).await;

            assert!(planned.is_ok(), "{first} {last:?}: {planned:?}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
