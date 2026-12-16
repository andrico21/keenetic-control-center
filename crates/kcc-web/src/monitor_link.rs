//! The links of the monitoring pages: a label, a target and whether the page shows it now.

/// One link of a row of choices; the one the page shows is marked current.
#[derive(Debug, Clone)]
pub(crate) struct Link {
    /// Where it leads.
    href: String,
    /// What it says.
    label: String,
    /// Whether the page shows it now.
    current: bool,
}

impl Link {
    /// A link to `href` saying `label`.
    pub(crate) const fn new(href: String, label: String, current: bool) -> Self {
        Self {
            href,
            label,
            current,
        }
    }

    /// Where it leads.
    pub(crate) fn href(&self) -> &str {
        &self.href
    }

    /// What it says.
    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    /// Whether the page shows it now.
    pub(crate) const fn current(&self) -> bool {
        self.current
    }
}
