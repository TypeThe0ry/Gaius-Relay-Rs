use super::PortEntry;

/// The policy settings parsed by `node::config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub allowed_origins: Vec<String>,
    pub allowed_hosts: Vec<String>,
    /// `None` when `GAIUS_ALLOWED_PORTS` is unset: every port is allowed.
    pub allowed_ports: Option<Vec<PortEntry>>,
    pub allow_private_targets: bool,
    pub access_token: Option<String>,
    pub allowed_resource_pack_hosts: Vec<String>,
    pub allowed_resource_pack_ports: Option<Vec<PortEntry>>,
}

impl Settings {
    /// The 1008 refusal reason for a destination, or `None` when allowed.
    pub fn destination_refusal(&self, host: &str, port: u16) -> Option<&'static str> {
        if !super::is_host_allowed(host, &self.allowed_hosts) {
            return Some("Destination is not allowed");
        }
        if !super::is_port_allowed(port, self.allowed_ports.as_deref()) {
            return Some("Destination port is not allowed");
        }
        None
    }
}
