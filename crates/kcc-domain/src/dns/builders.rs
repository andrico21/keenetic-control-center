//! Constructors of the DNS change inputs: an upstream or route with no optional settings,
//! and the setters the front ends use.

use super::{DnsRoute, HttpsUpstream, TlsUpstream};

impl TlsUpstream {
    /// Creates a DNS-over-TLS upstream at `address` with no optional settings.
    #[inline]
    #[must_use]
    pub fn new(address: &str) -> Self {
        Self {
            address: address.to_owned(),
            port: None,
            server_name: None,
            spki_hash: None,
            interface: None,
            domain: None,
        }
    }
}

impl HttpsUpstream {
    /// Creates a DNS-over-HTTPS upstream with no optional routing constraints.
    #[inline]
    #[must_use]
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            format: None,
            hash: None,
            interface: None,
            domain: None,
        }
    }

    /// Sets the resolver response format.
    #[inline]
    #[must_use]
    pub fn with_format(mut self, format: &str) -> Self {
        self.format = Some(format.to_owned());
        self
    }

    /// Restricts the upstream to an interface.
    #[inline]
    #[must_use]
    pub fn on_interface(mut self, interface: &str) -> Self {
        self.interface = Some(interface.to_owned());
        self
    }
}

impl DnsRoute {
    /// Creates a DNS-based route for the FQDN object group `group` with no gateway,
    /// interface, `auto` or `reject`.
    #[inline]
    #[must_use]
    pub fn new(group: &str) -> Self {
        Self {
            group: group.to_owned(),
            gateway: None,
            interface: None,
            auto: false,
            reject: false,
        }
    }
}
