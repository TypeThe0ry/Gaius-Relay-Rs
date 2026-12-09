//! Turns a requested host:port into an open public TCP stream and remembers
//! route affinity (`main.js:551-607, 3065-3359`).

mod address;
mod connect;
mod dial;
mod dns;
mod routes;
mod settings;
mod srv;
#[cfg(feature = "test-hooks")]
mod test_hooks;

pub use address::{is_literal_address, route_key};
pub use connect::{ConnectError, connect_addresses};
pub use dial::{DialError, Dialed, Target, dial, tune_socket};
pub use dns::{DnsError, Resolver};
pub use routes::{RouteGuard, RouteSnapshot, Routes};
pub use settings::Settings;
pub use srv::{SrvRecord, order_srv_records, srv_candidates};
