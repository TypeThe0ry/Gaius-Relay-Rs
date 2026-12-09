//! Origin, host and port allowlists, private address ranges and the
//! constant-time token compare (`policy.js`).

mod allowlist;
mod host;
mod origin;
mod private_network;
mod settings;
mod token;

pub use allowlist::{PortEntry, is_host_allowed, is_port_allowed};
pub use host::{is_ip, js_trim, normalize_host};
pub use origin::is_origin_allowed;
pub use private_network::{is_private_ip, is_private_network_address};
pub use settings::Settings;
pub use token::token_matches;
