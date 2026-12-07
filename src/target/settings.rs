/// Target settings parsed by `node::config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub connect_timeout_ms: u64,
    pub dns_retry_attempts: u32,
    pub dns_retry_delay_ms: u64,
    pub target_affinity_ms: u64,
    pub maximum_target_routes: usize,
}
