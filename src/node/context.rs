use std::sync::Arc;
use std::time::Instant;

use super::Config;
use super::proxy::Proxy;
use crate::tunnel;

/// Process-wide state of the node.
#[derive(Debug)]
pub struct Context {
    pub config: Config,
    pub tunnels: Arc<tunnel::Shared>,
    pub proxy: Proxy,
    pub started: Instant,
}
