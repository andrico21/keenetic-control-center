//! The options of the settings SIP lines share and of the phone ports.

use super::super::{
    arg::Arg,
    scope::{
        Group::{Fxs, FxsPort, SipCommon},
        Scope::{Fxs as FxsScope, FxsPort as PortScope, SipCommon as SipCommonS},
    },
    spec::Spec,
};

/// The widest timer, in the unit the router keeps (seconds or milliseconds by option).
const TIMER: u32 = 3_600_000;

/// The options of the settings SIP lines share and of the phone ports.
pub(super) const SHARED: &[Spec] = &[
    Spec::new(SipCommonS, &["agent"], &[Arg::txt("agent", 64)], SipCommon),
    Spec::new(
        SipCommonS,
        &["outbound-proxy"],
        &[Arg::tok("proxy", 253)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["stun-server"],
        &[Arg::tok("stun", 253)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["tcp-port"],
        &[Arg::num("port", 1, 0xFFFF)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["tls-port"],
        &[Arg::num("port", 1, 0xFFFF)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["udp-port"],
        &[Arg::num("port", 1, 0xFFFF)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["tcp-keepalive"],
        &[Arg::num("interval", 1, 86_400)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["tls-keepalive"],
        &[Arg::num("interval", 1, 86_400)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["td-timeout"],
        &[Arg::num("timeout", 1, 86_400)],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["rtp-port"],
        &[
            Arg::num("port", 1, 0xFFFF),
            Arg::Literal("through"),
            Arg::num("end-port", 1, 0xFFFF),
        ],
        SipCommon,
    ),
    Spec::new(
        SipCommonS,
        &["g726-dynamic-payload"],
        &[Arg::num("payload", 96, 127)],
        SipCommon,
    ),
    Spec::new(SipCommonS, &["100rel"], &[], SipCommon),
    Spec::new(SipCommonS, &["disable-dns-srv"], &[], SipCommon),
    Spec::new(SipCommonS, &["disable-tls-validation"], &[], SipCommon),
    Spec::new(SipCommonS, &["sdp", "rtcp"], &[], SipCommon),
    Spec::new(SipCommonS, &["sdp", "tias"], &[], SipCommon),
    Spec::new(SipCommonS, &["unescape-hash-char"], &[], SipCommon),
    Spec::new(FxsScope, &["country"], &[Arg::word("country")], Fxs),
    Spec::new(FxsScope, &["echo-canc-mode"], &[Arg::word("mode")], Fxs),
    Spec::new(
        FxsScope,
        &["echo-canc-thresholds"],
        &[
            Arg::num("mute_threshold", 0, 100_000),
            Arg::num("unmute_threshold", 0, 100_000),
        ],
        Fxs,
    ),
    Spec::new(FxsScope, &["force-calibration"], &[], Fxs),
    Spec::new(
        FxsScope,
        &["init-timer"],
        &[Arg::num("timer", 0, TIMER)],
        Fxs,
    ),
    Spec::new(
        FxsScope,
        &["led-blinking-timer"],
        &[Arg::num("timer", 0, TIMER)],
        Fxs,
    ),
    Spec::new(FxsScope, &["pulse-dial-mode"], &[Arg::word("mode")], Fxs),
    Spec::new(
        FxsScope,
        &["unmute-timer"],
        &[Arg::num("timer", 0, TIMER)],
        Fxs,
    ),
    Spec::new(
        PortScope,
        &["impedance"],
        &[Arg::tok("impedance", 16)],
        FxsPort,
    ),
    Spec::new(
        PortScope,
        &["int-number"],
        &[Arg::tok("number", 16)],
        FxsPort,
    ),
    Spec::new(PortScope, &["name"], &[Arg::txt("name", 32)], FxsPort),
    Spec::new(PortScope, &["volume-rx"], &[Arg::tok("volume", 8)], FxsPort),
    Spec::new(PortScope, &["volume-tx"], &[Arg::tok("volume", 8)], FxsPort),
    Spec::new(PortScope, &["avoid-20-cid-2"], &[], FxsPort),
    Spec::new(PortScope, &["cid-2-enabled"], &[], FxsPort),
    Spec::new(PortScope, &["disable"], &[], FxsPort),
    Spec::new(PortScope, &["disable-hash-ends-dial"], &[], FxsPort),
    Spec::new(PortScope, &["echo-canc-disable"], &[], FxsPort),
    Spec::new(PortScope, &["interceptable"], &[], FxsPort),
    Spec::new(PortScope, &["pickupable"], &[], FxsPort),
];
