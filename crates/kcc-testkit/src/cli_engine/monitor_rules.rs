//! Simulator grammar of the packet capture: `monitor capture interface <name> ...`.
//!
//! A later line of a field replaces the earlier one, `enable`, `promisc-mode` and
//! `rfmon-mode` are one line each, and `reset` drops every line of the interface (the rule,
//! the running capture and its data). The catalog gives these commands no `no` form, so the
//! simulator takes none. Assumed: no hardware capture of the commands was taken.

use kcc_config::config_text::Ast;

use super::{
    engine::Shape,
    tokens::{starts_with, words},
};

/// The words before the interface name.
const FAMILY: [&str; 3] = ["monitor", "capture", "interface"];

/// Classifies the lines that set one field of a capture rule.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if !starts_with(command, &FAMILY) {
        return None;
    }
    let valued = matches!(
        command.get(4).map(String::as_str),
        Some(
            "buffer-size"
                | "capture-size"
                | "direction"
                | "filter"
                | "max-frame-size"
                | "output-directory"
                | "timeout"
        )
    );
    let flag = matches!(
        command.get(4).map(String::as_str),
        Some("enable" | "promisc-mode" | "rfmon-mode")
    );
    ((valued && command.len() == 6) || (flag && command.len() == 5)).then_some(Shape {
        context_words: 0,
        identity_words: 5,
        exact_removal: false,
    })
}

/// Applies `monitor capture interface <name> reset`: every line of the interface goes.
/// Returns whether the line was one.
pub(super) fn reset(ast: &mut Ast, command: &[String], negated: bool) -> bool {
    let [monitor, capture, interface, name, reset] = command else {
        return false;
    };
    if negated
        || monitor != "monitor"
        || capture != "capture"
        || interface != "interface"
        || reset != "reset"
    {
        return false;
    }
    ast.nodes.retain(|node| {
        let node_words = words(&node.tokens);
        !(starts_with(&node_words, &FAMILY) && node_words.get(3) == Some(name))
    });
    true
}

/// `interface <name> cable-diagnostics`: the cable test is an action the simulator accepts and
/// keeps nothing of. Returns whether the line was one.
pub(super) fn cable_test(command: &[String], negated: bool) -> bool {
    matches!(command, [interface, _name, test] if !negated && interface == "interface" && test == "cable-diagnostics")
}

/// `interface <name> wps button <direction>`: the WPS push button is an action the simulator
/// accepts and keeps nothing of. Returns whether the line was one.
pub(super) fn wps_button(command: &[String], negated: bool) -> bool {
    matches!(command, [interface, _name, wps, button, direction]
        if !negated
            && interface == "interface"
            && wps == "wps"
            && button == "button"
            && matches!(direction.as_str(), "receive" | "send"))
}
