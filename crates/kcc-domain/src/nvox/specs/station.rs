//! The options of the phone station: call history, phone book, parallel calls, timers and
//! dialling, the DECT base and its handsets.

use super::super::{
    arg::Arg,
    scope::{
        Group::{CallHistory, DectBase, Handset, Parallel, Phone, Phonebook, Postdial},
        Scope::{Base, Handset as HandsetScope, Station},
    },
    spec::Spec,
};

/// The widest timer, in the unit the router keeps (seconds or milliseconds by option).
const TIMER: u32 = 3_600_000;

/// The options of the phone station: call history, phone book, parallel calls, timers and
/// dialling, the DECT base and its handsets.
pub(super) const STATION: &[Spec] = &[
    Spec::new(
        Station,
        &["call-history", "length"],
        &[Arg::num("length", 1, 1000)],
        CallHistory,
    ),
    Spec::new(
        Station,
        &["call-history", "directory"],
        &[Arg::tok("directory", 128)],
        CallHistory,
    ),
    Spec::new(Station, &["call-history", "handset-edit"], &[], CallHistory),
    Spec::new(Station, &["phonebook", "handset-edit"], &[], Phonebook),
    Spec::new(Station, &["phonebook", "last-name-first"], &[], Phonebook),
    Spec::new(
        Station,
        &["phonebook", "length"],
        &[Arg::num("length", 1, 10_000)],
        Phonebook,
    ),
    Spec::new(
        Station,
        &["phonebook", "match-length"],
        &[Arg::num("length", 1, 64)],
        Phonebook,
    ),
    Spec::new(Station, &["parallel", "disable"], &[], Parallel),
    Spec::new(
        Station,
        &["parallel", "accept"],
        &[Arg::tok("accept", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "call-external"],
        &[Arg::tok("call-external", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "call-internal"],
        &[Arg::tok("call-internal", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "hold-resume"],
        &[Arg::tok("hold-resume", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "intercept"],
        &[Arg::tok("intercept", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "reject"],
        &[Arg::tok("reject", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "release-active"],
        &[Arg::tok("release-active", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "release-passive"],
        &[Arg::tok("release-passive", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "replace"],
        &[Arg::tok("replace", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "toggle"],
        &[Arg::tok("toggle", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["parallel", "transfer"],
        &[Arg::tok("transfer", 16)],
        Parallel,
    ),
    Spec::new(
        Station,
        &["phone", "dial-digit-timer"],
        &[Arg::num("timer", 0, TIMER)],
        Phone,
    ),
    Spec::new(
        Station,
        &["phone", "offhook-timer"],
        &[Arg::num("timer", 0, TIMER)],
        Phone,
    ),
    Spec::new(
        Station,
        &["phone", "intercom-cadence"],
        &[Arg::num("cadence", 0, 99)],
        Phone,
    ),
    Spec::new(
        Station,
        &["phone", "paging-cadence"],
        &[Arg::num("cadence", 0, 99)],
        Phone,
    ),
    Spec::new(
        Station,
        &["postdial", "key"],
        &[Arg::tok("key", 4)],
        Postdial,
    ),
    Spec::new(
        Station,
        &["postdial", "mid-timer"],
        &[Arg::num("timeout", 0, TIMER)],
        Postdial,
    ),
    Spec::new(
        Station,
        &["postdial", "post-timer"],
        &[Arg::num("timeout", 0, TIMER)],
        Postdial,
    ),
    Spec::new(
        Station,
        &["postdial", "pre-timer"],
        &[Arg::num("timeout", 0, TIMER)],
        Postdial,
    ),
    Spec::new(
        Base,
        &["handset-poll-interval"],
        &[Arg::num("interval", 1, 86_400)],
        DectBase,
    ),
    Spec::new(Base, &["pin"], &[Arg::secret("pin")], DectBase),
    Spec::new(Base, &["encryption"], &[], DectBase),
    Spec::new(Base, &["early-encryption"], &[], DectBase),
    Spec::new(Base, &["repeater"], &[], DectBase),
    Spec::new(HandsetScope, &["deny-interception"], &[], Handset),
    Spec::new(HandsetScope, &["deny-pickup"], &[], Handset),
    Spec::new(HandsetScope, &["disable-continuous-ring"], &[], Handset),
    Spec::new(HandsetScope, &["name"], &[Arg::txt("name", 64)], Handset),
    Spec::new(
        HandsetScope,
        &["profile"],
        &[Arg::tok("profile", 64)],
        Handset,
    ),
];
