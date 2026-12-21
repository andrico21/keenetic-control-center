//! Simulator grammar of the system options: caption, CDN, zRAM, accelerator, conntrack
//! limits, indicators, buttons, USB and the router's named settings.
//!
//! A later line of a setting replaces the earlier one (its identity is every word but the
//! value), and the `no` form removes it.

use super::{engine::Shape, tokens::starts_with};

/// Classifies the system option commands.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    let words = command.len();
    let identity_words = if (starts_with(command, &["system", "caption"]) && words == 3)
        || (starts_with(command, &["system", "zram"]) && matches!(words, 2 | 3))
    {
        2
    } else if starts_with(command, &["cloud", "webui", "cdn"]) && words == 4 {
        3
    } else if starts_with(command, &["ppe"]) && words == 2 {
        2
    } else if starts_with(command, &["ip", "conntrack"]) && (3..=6).contains(&words) {
        let valued = command
            .last()
            .is_some_and(|word| word.chars().all(|digit| digit.is_ascii_digit()));
        if valued {
            words.saturating_sub(1)
        } else {
            words
        }
    } else if starts_with(command, &["system", "led"]) && matches!(words, 4 | 5) {
        4
    } else if starts_with(command, &["system", "button"]) && matches!(words, 5 | 7) {
        5
    } else if starts_with(command, &["system", "set"]) && matches!(words, 3 | 4) {
        3
    } else if starts_with(command, &["system", "usb"]) && words == 5 {
        5
    } else if (starts_with(command, &["ip"])
        && command.get(2).is_some_and(|word| word == "lockout-policy")
        && matches!(words, 3..=6))
        || (starts_with(command, &["vpn-server", "lockout-policy"]) && matches!(words, 2..=5))
    {
        if command.first().is_some_and(|word| word == "ip") {
            3
        } else {
            2
        }
    } else if starts_with(command, &["system", "backup", "password", "set"])
        && matches!(words, 4 | 5)
    {
        4
    } else {
        return None;
    };
    Some(Shape {
        context_words: 0,
        identity_words,
        exact_removal: false,
    })
}

/// The `no` line that a lockout policy's `lockout-policy 0` stands for: the manual defines the
/// 0 as the return to the router's default, which the fake keeps as no policy line (assumed).
pub(super) fn lockout_reset(line: &str) -> Option<String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let policy = match words.as_slice() {
        ["ip", _, "lockout-policy", "0"] | ["vpn-server", "lockout-policy", "0"] => {
            words.get(..words.len().checked_sub(1)?)?
        }
        _ => return None,
    };
    Some(format!("no {}", policy.join(" ")))
}
