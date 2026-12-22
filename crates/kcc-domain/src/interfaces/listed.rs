//! The interfaces a router lists, and the row a typed name is.
//!
//! A real router keys the rows of its Ethernet ports by number and names them in `id`
//! (`2` for `GigabitEthernet0/2`), and keys the rest by their name. Every planner that
//! names an interface resolves the name to its row and builds its line, its management
//! verdict and its neighbour set from the row's own `id`, so the key spelling of a port never
//! reaches the router and never earns a lower verdict than the port itself.

use alloc::collections::BTreeMap;

use kcc_rci::ObjectName;

use crate::{
    DomainError, Result, RouterCtx,
    interfaces::{self, Interface, dsl},
};

/// The interfaces the router lists, read once.
pub(crate) struct Listing(BTreeMap<String, Interface>);

/// One listed interface as a planner uses it.
pub(crate) struct Row {
    /// The row's own `id`: the name every line of a plan carries.
    pub id: ObjectName,
    /// The type the router gives the interface.
    pub kind: Option<String>,
}

impl Row {
    /// Whether the interface is a bridge, which is a segment.
    pub(crate) fn is_bridge(&self) -> bool {
        self.kind.as_deref() == Some("Bridge")
    }

    /// Whether the interface is a DSL line (`Dsl`, `Adsl` or `Vdsl`, in any letter case).
    pub(crate) fn is_dsl(&self) -> bool {
        self.kind.as_deref().is_some_and(dsl::is_dsl_kind)
    }
}

/// Reads the interfaces the router lists.
///
/// # Errors
///
/// Returns the read's errors ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(crate) async fn read(router: &RouterCtx) -> Result<Listing> {
    Ok(Listing(interfaces::read_interfaces(router).await?))
}

impl Listing {
    /// The row `name` is: the one whose `id` is exactly `name`, else the one keyed by `name`.
    ///
    /// A router may resolve a name in another letter case or by a prefix, so neither is
    /// accepted: the line that names it would reach the listed interface under a verdict
    /// computed for another name.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ItemAbsent`] when no row is `name`, and
    /// [`DomainError::InvalidResponse`] when the row's id is not one object name.
    pub(crate) fn row(&self, name: &str) -> Result<Row> {
        let (key, interface) = self
            .0
            .iter()
            .find(|(_key, interface)| interface.id.as_deref() == Some(name))
            .or_else(|| self.0.get_key_value(name))
            .ok_or(DomainError::ItemAbsent)?;
        let id = interface.id.as_deref().unwrap_or(key);
        Ok(Row {
            id: ObjectName::try_from(id.to_owned())
                .map_err(|_error| DomainError::InvalidResponse)?,
            kind: interface.kind.clone(),
        })
    }
}
