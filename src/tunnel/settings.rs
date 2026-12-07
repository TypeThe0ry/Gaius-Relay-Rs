/// Tunnel settings parsed by `node::config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub idle_timeout_ms: u64,
    pub maximum_frame_bytes: u32,
    pub proxy_keepalives: bool,
    pub relay_skin_sharing: bool,
}
