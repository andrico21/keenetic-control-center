//! A list whose running configuration holds a line kcc cannot place: its rules still read,
//! but the list is not placeable, so no position on it is trusted.

use kcc_domain::firewall::{lists::ListEntry, read};
use kcc_testkit::FaultInjection;

use crate::{
    over,
    support::{PROFILES, TestResult},
};

/// `acl-1` holds a line that is neither a rule, a property line nor `auto-delete`;
/// `acl-2` is in the 5.1.10 lines and `acl-3` in the earlier `rule <index>` form.
const RUNNING: &str = "access-list acl-1
 permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443
 schedule Schedule0
 permit udp 198.51.100.0 255.255.255.0 192.0.2.53 255.255.255.255
 auto-delete
!
access-list acl-2
 permit ip 0.0.0.0 0.0.0.0 192.0.2.0 255.255.255.0
 permit description Rule-4
 auto-delete
!
access-list acl-3
 deny udp 192.0.2.0 255.255.255.0 203.0.113.5 255.255.255.255
 rule 0 disable
!
";

/// Whether a list is placeable, and each rule's position, text and disabled state.
type Shown = (bool, Vec<(usize, String, bool)>);

/// Todo 23 D23r-1: a line kcc cannot place makes its list not placeable and is no rule;
/// the other lists, in either form, stay placeable.
#[tokio::test]
async fn a_line_kcc_cannot_place_makes_its_list_unplaceable() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().config_answers_text("running-config.txt", RUNNING);
        let fixture = over(firmware, |builder| builder.faults(faults)).await?;

        let firewall = read::firewall(fixture.context()).await?;

        let shown = |name: &str| -> TestResult<Shown> {
            let list = firewall.list(name).ok_or("list")?;
            let entries = list
                .entries()
                .iter()
                .map(|entry: &ListEntry| (entry.index(), entry.rule().text(), entry.disabled()))
                .collect();
            Ok((list.placeable(), entries))
        };
        assert_eq!(
            shown("acl-1")?,
            (
                false,
                vec![
                    (
                        0,
                        "permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443"
                            .to_owned(),
                        false
                    ),
                    (
                        1,
                        "permit udp 198.51.100.0 255.255.255.0 192.0.2.53 255.255.255.255"
                            .to_owned(),
                        false
                    ),
                ]
            )
        );
        assert_eq!(
            shown("acl-2")?,
            (
                true,
                vec![(
                    0,
                    "permit ip 0.0.0.0 0.0.0.0 192.0.2.0 255.255.255.0".to_owned(),
                    false
                )]
            )
        );
        assert_eq!(
            shown("acl-3")?,
            (
                true,
                vec![(
                    0,
                    "deny udp 192.0.2.0 255.255.255.0 203.0.113.5 255.255.255.255".to_owned(),
                    true
                )]
            )
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
