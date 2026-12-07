//! Todo 44: the guards of the speed-limit and segment-option commands on the command line.
//!
//! The last client limit is removed and audited as applied, a filter is taken off only by the
//! exact interface name and the profile it names, an interface the router lists in another
//! spelling is refused, and so is a limit for an address no client has, each refusal sending
//! nothing.

use core::error::Error;

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// Todo 44 (B4): the only client limit is removed and the change is audited as applied, not as
/// a failed verification, though the router drops its `traffic-shape` node with the last row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_only_client_limit_is_removed_and_audited_as_applied() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    assert!(
        lab.fake
            .configure("ip traffic-shape host 02:00:00:00:44:01 rate 5000")
    );

    assert_eq!(
        run(
            &lab,
            &[
                "clients",
                "remove-speed-limit",
                "--mac",
                "02:00:00:00:44:01"
            ]
        )?,
        0_i32
    );

    assert_eq!(lines(&lab.fake, "traffic-shape"), Vec::<String>::new());
    let audit = lab.audit_text()?;
    assert!(audit.contains("outcome: \"applied_unsaved\""), "{audit}");
    assert!(!audit.contains("verification_failed"), "{audit}");
    lab.shutdown().await
}

/// Todo 44 (B3): a content filter is taken off by the exact interface name: `Bridge1` and the
/// other letter case of `Bridge10` name no assignment, exit 4 and send nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filter_is_taken_off_only_by_the_exact_interface_name() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    assert!(
        lab.fake
            .configure("dns-proxy filter assign interface profile Bridge10 profile-1")
    );
    let before = written(&lab.fake).len();

    for interface in ["Bridge1", "bridge10"] {
        assert_eq!(
            run(
                &lab,
                &[
                    "dns",
                    "filter-assign",
                    "--interface",
                    interface,
                    "--profile",
                    "profile-1",
                    "--remove"
                ]
            )?,
            4_i32,
            "{interface}"
        );
    }

    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(
        lines(&lab.fake, "filter assign"),
        ["dns-proxy filter assign interface profile Bridge10 profile-1"]
    );
    lab.shutdown().await
}

/// Todo 44 (B3): a filter removal that names another profile than the assigned one exits 4 and
/// sends nothing; the assigned name takes it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filter_removal_naming_another_profile_is_refused() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    assert!(
        lab.fake
            .configure("dns-proxy filter assign interface profile Bridge0 profile-1")
    );
    let removal = |profile: &'static str| {
        [
            "dns",
            "filter-assign",
            "--interface",
            "Bridge0",
            "--profile",
            profile,
            "--remove",
        ]
    };
    let before = written(&lab.fake).len();

    assert_eq!(run(&lab, &removal("profile-2"))?, 4_i32);

    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(run(&lab, &removal("profile-1"))?, 0_i32);
    assert_eq!(lines(&lab.fake, "filter assign"), Vec::<String>::new());
    lab.shutdown().await
}

/// Todo 44 (B3, B4): a limit, a role and a filter name only interfaces the router lists in
/// their own spelling: `bridge0` is refused with exit 4 and nothing is sent, even with `--yes`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interface_in_another_spelling_is_refused_and_nothing_is_sent()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = written(&lab.fake).len();

    for args in [
        vec![
            "--yes",
            "segments",
            "speed-limit",
            "--interface",
            "bridge0",
            "--rate",
            "4000",
        ],
        vec![
            "segments",
            "igmp-role",
            "--interface",
            "bridge0",
            "--role",
            "downstream",
            "on",
        ],
        vec![
            "segments",
            "pppoe-pass",
            "--wan",
            "GigabitEthernet0/1",
            "--lan",
            "bridge0",
        ],
        vec![
            "dns",
            "filter-assign",
            "--interface",
            "bridge0",
            "--profile",
            "profile-1",
        ],
    ] {
        assert_eq!(run(&lab, &args)?, 4_i32, "{args:?}");
    }

    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    lab.shutdown().await
}

/// The address of six octets as a router spells it. The addresses no client has are built at run
/// time: the repository holds no address outside the synthetic range as text.
fn mac_text(octets: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = octets;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}

/// Todo 44 (B4): a limit for a broadcast, multicast or all-zero address is refused with
/// exit 4 and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_for_an_address_no_client_has_is_refused() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = written(&lab.fake).len();

    for octets in [
        [0xff_u8; 6],
        [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
        [0x00_u8; 6],
    ] {
        let mac = mac_text(octets);
        assert_eq!(
            run(
                &lab,
                &["clients", "speed-limit", "--mac", &mac, "--rate", "5000"]
            )?,
            4_i32,
            "{mac}"
        );
    }

    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    lab.shutdown().await
}
