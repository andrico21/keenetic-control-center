//! The storage operation inventory.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;

use crate::{OperationDescriptor, descriptor};

/// Storage read inventory. The file manager reads (`ls`, `more` and the permission rows) are
/// not listed: they are not `show` reads, and no capture item reads them (the owner keeps
/// them off a real router).
pub(super) const READS: &[OperationDescriptor] = &[
    descriptor::read("media", "show media"),
    descriptor::read("usb", "show usb"),
];

/// Storage write inventory: `mkdir` and its undo `rmdir`, and the permission rows, change
/// at `Write`; `erase` and `copy` are destructive and confirmed.
pub(super) const WRITES: &[OperationDescriptor] = &[
    descriptor::operation(
        "eject",
        "system eject",
        Risk::Destructive,
        Permission::Destructive,
    ),
    descriptor::operation(
        "initialize",
        "media initialize",
        Risk::Destructive,
        Permission::Destructive,
    ),
    descriptor::write("mkdir", "mkdir"),
    descriptor::write("rmdir", "erase"),
    descriptor::operation("erase", "erase", Risk::Destructive, Permission::Destructive),
    descriptor::operation("copy", "copy", Risk::Destructive, Permission::Destructive),
    descriptor::write("access_set", "access"),
    descriptor::write("access_remove", "access"),
];
