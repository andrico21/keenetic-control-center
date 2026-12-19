//! Argument parsing of `kcc-capture`.

#![expect(
    clippy::missing_panics_doc,
    reason = "test assertions are not rendered API documentation"
)]

use clap::Parser as _;
use kcc_rci::auth_options::Mode;

use super::{Args, connect_options};

/// The arguments every capture needs.
const BASE: [&str; 7] = [
    "kcc-capture",
    "--url",
    "http://203.0.113.9",
    "--password-file",
    "pw",
    "--allow-serial",
    "serial",
];

#[test]
fn the_sign_in_mode_defaults_to_auto_follows_the_flag_and_refuses_other_words() {
    for (extra, mode) in [
        (&[][..], Mode::Auto),
        (&["--auth-mode", "auto"][..], Mode::Auto),
        (&["--auth-mode", "ndw2"][..], Mode::Ndw2),
        (&["--auth-mode", "ndw4"][..], Mode::Ndw4),
    ] {
        let parsed = Args::try_parse_from(BASE.into_iter().chain(extra.iter().copied()))
            .map(|found| connect_options(&found).auth.mode);
        assert_eq!(parsed.ok(), Some(mode), "{extra:?}");
    }
    for word in ["digest", "token", "NDW2", ""] {
        let refused = Args::try_parse_from(BASE.into_iter().chain(["--auth-mode", word]));
        assert!(refused.is_err(), "{word:?}");
    }
}
