//! Simulator grammar of the stateful maintenance and server commands.

use crate::cli_engine::{engine::Shape, tokens::starts_with};

/// Classifies stateful maintenance and server commands.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if starts_with(command, &["mws", "acquire"]) && command.len() == 3 {
        return Some(Shape {
            context_words: 0,
            identity_words: 3,
            exact_removal: true,
        });
    }
    if starts_with(command, &["ntp"]) && matches!(command.len(), 2 | 3) {
        return Some(Shape {
            context_words: 0,
            identity_words: 2,
            exact_removal: false,
        });
    }
    if command.first().is_some_and(|word| {
        matches!(
            word.as_str(),
            "vpn-server" | "sstp-server" | "oc-server" | "wireguard-server"
        )
    }) && command.len() >= 3
    {
        return Some(Shape {
            context_words: 0,
            identity_words: if starts_with(command, &["wireguard-server", "interface"])
                || starts_with(command, &["oc-server", "route"])
            {
                command.len()
            } else {
                2
            },
            exact_removal: false,
        });
    }
    if starts_with(command, &["crypto", "ike", "key"]) && matches!(command.len(), 6..=8) {
        return Some(Shape {
            context_words: 0,
            identity_words: 4,
            exact_removal: false,
        });
    }
    None
}
