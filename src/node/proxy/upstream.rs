//! The upstream HTTP client shared by every proxy kind: target validation,
//! the header allowlist, manual redirects, GET retries and the
//! private-address guard.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use url::{Host, Url};

use crate::policy::{self, is_host_allowed, is_port_allowed, is_private_ip};
use crate::target::{DnsError, Resolver};
use crate::trace_event;

/// undici's header and body-idle timeouts.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    ResourcePack,
    Texture,
    Auth,
    Realms,
}

impl Kind {
    pub fn from_path(path: &str) -> Option<Self> {
        match path {
            "/proxy/resource-pack" => Some(Kind::ResourcePack),
            "/proxy/texture" => Some(Kind::Texture),
            "/proxy/auth" => Some(Kind::Auth),
            "/proxy/realms" => Some(Kind::Realms),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::ResourcePack => "resource-pack",
            Kind::Texture => "texture",
            Kind::Auth => "auth",
            Kind::Realms => "realms",
        }
    }

    /// The response size cap.
    pub fn maximum_response_bytes(self) -> u64 {
        match self {
            Kind::ResourcePack => 250 << 20,
            Kind::Texture | Kind::Realms => 16 << 20,
            Kind::Auth => 4 << 20,
        }
    }

    /// The request body cap.
    pub fn maximum_request_bytes(self) -> u64 {
        if self == Kind::Realms {
            4 << 20
        } else {
            1 << 20
        }
    }

    /// `None` when the method is allowed, else the `allow` header.
    pub fn disallowed(self, method: &str) -> Option<&'static str> {
        match self {
            Kind::ResourcePack | Kind::Texture => (method != "GET").then_some("GET, OPTIONS"),
            Kind::Auth => (!matches!(method, "GET" | "POST")).then_some("GET, POST, OPTIONS"),
            Kind::Realms => (!matches!(method, "GET" | "POST" | "PUT" | "DELETE"))
                .then_some("GET, POST, PUT, DELETE, OPTIONS"),
        }
    }
}

const AUTH_HOSTS: &[&str] = &[
    "api.minecraftservices.com",
    "discovery.minecraftservices.com",
    "api.mojang.com",
    "sessionserver.mojang.com",
];
const TEXTURE_HOSTS: &[&str] = &["skins.minecraft.net", "textures.minecraft.net"];
const REALMS_HOSTS: &[&str] = &[
    "pc.realms.minecraft.net",
    "java.frontendlegacy.realms.minecraft-services.net",
    "pc-stage.realms.minecraft.net",
    "java.frontendlegacy.stage-c2a40e62.realms.minecraft-services.net",
];

/// Failures of a proxied request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    #[error("Proxy client disconnected")]
    ClientDisconnected,
    #[error("Proxy request exceeded size limit")]
    RequestTooLarge,
    #[error("Proxy response exceeded size limit")]
    ResponseTooLarge,
    #[error("Resource-pack body length mismatch: expected {expected} bytes, received {received}")]
    Truncated { expected: u64, received: u64 },
    #[error("{0}")]
    Timeout(&'static str),
    #[error("Proxy target resolves to a private address")]
    PrivateTarget,
    #[error("{0}")]
    InvalidTarget(&'static str),
    #[error("Upstream redirect limit exceeded")]
    RedirectLimit,
    #[error("{0}")]
    Fetch(String),
}

/// `main.js:validateProxyTarget`.
pub fn validate_target(
    target: &Url,
    kind: Kind,
    policy: &policy::Settings,
) -> Result<(), ProxyError> {
    if target.scheme() != "http" && target.scheme() != "https" {
        return Err(ProxyError::InvalidTarget(
            "Only HTTP and HTTPS targets are supported",
        ));
    }
    if !target.username().is_empty() || target.password().is_some() {
        return Err(ProxyError::InvalidTarget(
            "Target URL credentials are not allowed",
        ));
    }
    let host = target.host_str().unwrap_or_default().to_lowercase();
    match kind {
        Kind::Auth if !AUTH_HOSTS.contains(&host.as_str()) => Err(ProxyError::InvalidTarget(
            "Authentication target is not allowed",
        )),
        Kind::Texture if !TEXTURE_HOSTS.contains(&host.as_str()) => {
            Err(ProxyError::InvalidTarget("Texture target is not allowed"))
        }
        Kind::Realms if !REALMS_HOSTS.contains(&host.as_str()) => {
            Err(ProxyError::InvalidTarget("Realms target is not allowed"))
        }
        Kind::ResourcePack if !is_host_allowed(&host, &policy.allowed_resource_pack_hosts) => Err(
            ProxyError::InvalidTarget("Resource-pack target is not allowed"),
        ),
        Kind::ResourcePack => {
            let port = target.port_or_known_default().unwrap_or(80);
            if is_port_allowed(port, policy.allowed_resource_pack_ports.as_deref()) {
                Ok(())
            } else {
                Err(ProxyError::InvalidTarget(
                    "Resource-pack target port is not allowed",
                ))
            }
        }
        _ => Ok(()),
    }
}

/// `main.js:createUpstreamHeaders`.
pub fn upstream_headers(request: &hyper::HeaderMap, kind: Kind) -> HeaderMap {
    let allowed: &[&str] = match kind {
        Kind::Auth => &["authorization", "content-type", "accept"],
        Kind::Realms => &["content-type", "accept", "is-prerelease"],
        Kind::ResourcePack => &[
            "x-minecraft-pack-format",
            "x-minecraft-username",
            "x-minecraft-uuid",
            "x-minecraft-version",
            "x-minecraft-version-id",
            "range",
        ],
        Kind::Texture => &[],
    };
    let mut headers = HeaderMap::new();
    let mut set = |name: &str, value: &str| {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    };
    for name in allowed {
        if let Some(value) = crate::node::http::header(request, name) {
            set(name, &value);
        }
    }
    if kind == Kind::ResourcePack {
        set("accept", "application/octet-stream,*/*");
        set("user-agent", "Gaius-RelayNode/0.3.2");
    }
    if kind == Kind::Realms
        && let Some(cookie) = crate::node::http::header(request, "x-gaius-realms-cookie")
    {
        set("cookie", &cookie);
    }
    if kind != Kind::ResourcePack {
        set("user-agent", "Gaius Minecraft browser bridge");
    }
    set("accept-encoding", "identity");
    headers
}

/// The reqwest DNS adapter over `target::dns`: only public addresses
/// unless private targets are allowed.
#[derive(Debug, Clone)]
struct GuardResolver {
    resolver: Resolver,
    allow_private: bool,
}

impl Resolve for GuardResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.resolver.clone();
        let allow_private = self.allow_private;
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addresses: Vec<IpAddr> = if allow_private {
                resolver.lookup_any(&host).await?
            } else {
                resolver.lookup_public(&host).await?.to_vec()
            };
            let addrs: Addrs = Box::new(addresses.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

fn is_private_target(error: &reqwest::Error) -> bool {
    let mut source: Option<&dyn std::error::Error> = Some(error);
    while let Some(current) = source {
        if current
            .downcast_ref::<DnsError>()
            .is_some_and(DnsError::is_private_target)
        {
            return true;
        }
        source = current.source();
    }
    false
}

/// The upstream client and the policy it enforces.
#[derive(Debug, Clone)]
pub struct Upstream {
    client: reqwest::Client,
    policy: Arc<policy::Settings>,
}

/// One upstream request.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub method: reqwest::Method,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
}

impl Upstream {
    pub fn new(policy: Arc<policy::Settings>, resolver: Resolver) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(UPSTREAM_TIMEOUT)
            .dns_resolver(Arc::new(GuardResolver {
                resolver,
                allow_private: policy.allow_private_targets,
            }))
            .build()
            .expect("the upstream client builds");
        Self { client, policy }
    }

    pub fn policy(&self) -> &policy::Settings {
        &self.policy
    }

    /// The IP-literal half of the private-address guard: the DNS adapter never sees literals.
    fn check_literal(&self, target: &Url) -> Result<(), ProxyError> {
        if self.policy.allow_private_targets {
            return Ok(());
        }
        let private = match target.host() {
            Some(Host::Ipv4(v4)) => is_private_ip(IpAddr::V4(v4)),
            Some(Host::Ipv6(v6)) => is_private_ip(IpAddr::V6(v6)),
            _ => false,
        };
        if private {
            Err(ProxyError::PrivateTarget)
        } else {
            Ok(())
        }
    }

    async fn send_once(
        &self,
        target: &Url,
        request: &Outgoing,
    ) -> Result<reqwest::Response, ProxyError> {
        self.check_literal(target)?;
        let mut builder = self
            .client
            .request(request.method.clone(), target.clone())
            .headers(request.headers.clone());
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }
        match tokio::time::timeout(UPSTREAM_TIMEOUT, builder.send()).await {
            Err(_) => Err(ProxyError::Fetch("Headers Timeout Error".into())),
            Ok(Ok(response)) => Ok(response),
            Ok(Err(error)) if is_private_target(&error) => Err(ProxyError::PrivateTarget),
            Ok(Err(_)) => Err(ProxyError::Fetch("fetch failed".into())),
        }
    }

    /// `main.js:fetchWithValidatedRedirects`.
    pub async fn fetch(
        &self,
        initial: Url,
        mut request: Outgoing,
        kind: Kind,
    ) -> Result<reqwest::Response, ProxyError> {
        let mut target = initial;
        for redirect in 0..=5 {
            let retryable = request.method == reqwest::Method::GET;
            let mut response = None;
            for attempt in 0..3u32 {
                match self.send_once(&target, &request).await {
                    Ok(answer) => {
                        let status = answer.status().as_u16();
                        if !retryable || ![429, 502, 503, 504].contains(&status) || attempt == 2 {
                            response = Some(answer);
                            break;
                        }
                        drop(answer);
                        trace_event!(
                            "retrying {} status={status} attempt={}",
                            kind.name(),
                            attempt + 1
                        );
                    }
                    Err(ProxyError::PrivateTarget) => return Err(ProxyError::PrivateTarget),
                    Err(error) => {
                        if !retryable || attempt == 2 {
                            return Err(error);
                        }
                        trace_event!("retrying {} fetch attempt={}", kind.name(), attempt + 1);
                    }
                }
                tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
            }
            let Some(response) = response else {
                return Err(ProxyError::Fetch(format!(
                    "{} request exhausted all retries",
                    kind.name()
                )));
            };
            let status = response.status().as_u16();
            if ![301, 302, 303, 307, 308].contains(&status) {
                return Ok(response);
            }
            let Some(location) = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
            else {
                return Ok(response);
            };
            if redirect == 5 {
                return Err(ProxyError::RedirectLimit);
            }
            target = target
                .join(location)
                .map_err(|_| ProxyError::Fetch("Invalid URL".into()))?;
            // A refused hop is a plain upstream failure (502), not a 400:
            // `main.js:4637` throws inside the fetch.
            validate_target(&target, kind, &self.policy)
                .map_err(|error| ProxyError::Fetch(error.to_string()))?;
            if status == 303
                || ((status == 301 || status == 302) && request.method == reqwest::Method::POST)
            {
                request.headers.remove("content-type");
                request = Outgoing {
                    method: reqwest::Method::GET,
                    headers: request.headers,
                    body: None,
                };
            }
        }
        Err(ProxyError::RedirectLimit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> policy::Settings {
        policy::Settings {
            allowed_origins: vec![],
            allowed_hosts: vec!["*".into()],
            allowed_ports: None,
            allow_private_targets: false,
            access_token: None,
            allowed_resource_pack_hosts: vec!["packs.example".into()],
            allowed_resource_pack_ports: Some(vec![policy::PortEntry::Range {
                min: 443,
                max: 443,
            }]),
        }
    }

    #[test]
    fn validates_targets_with_the_reference_messages() {
        let p = policy();
        let check = |url: &str, kind| validate_target(&Url::parse(url).unwrap(), kind, &p);
        assert_eq!(
            check("ftp://packs.example/", Kind::ResourcePack),
            Err(ProxyError::InvalidTarget(
                "Only HTTP and HTTPS targets are supported"
            ))
        );
        assert_eq!(
            check("https://u:p@packs.example/", Kind::ResourcePack),
            Err(ProxyError::InvalidTarget(
                "Target URL credentials are not allowed"
            ))
        );
        assert_eq!(
            check("https://packs.example/a.zip", Kind::ResourcePack),
            Ok(())
        );
        assert_eq!(
            check("http://packs.example/a.zip", Kind::ResourcePack),
            Err(ProxyError::InvalidTarget(
                "Resource-pack target port is not allowed"
            ))
        );
        assert_eq!(
            check("https://other.example/", Kind::ResourcePack),
            Err(ProxyError::InvalidTarget(
                "Resource-pack target is not allowed"
            ))
        );
        assert_eq!(
            check("https://evil.example/", Kind::Auth),
            Err(ProxyError::InvalidTarget(
                "Authentication target is not allowed"
            ))
        );
        assert_eq!(
            check("https://textures.minecraft.net/x", Kind::Texture),
            Ok(())
        );
        assert_eq!(
            check("https://x/", Kind::Realms),
            Err(ProxyError::InvalidTarget("Realms target is not allowed"))
        );
    }

    #[test]
    fn forwards_only_allowlisted_headers() {
        let mut request = hyper::HeaderMap::new();
        request.insert("authorization", "Bearer x".parse().unwrap());
        request.insert("cookie", "secret".parse().unwrap());
        request.insert("x-gaius-realms-cookie", "sid=1".parse().unwrap());
        request.insert("range", "bytes=0-1".parse().unwrap());
        let auth = upstream_headers(&request, Kind::Auth);
        assert_eq!(auth.get("authorization").unwrap(), "Bearer x");
        assert!(auth.get("cookie").is_none());
        assert_eq!(
            auth.get("user-agent").unwrap(),
            "Gaius Minecraft browser bridge"
        );
        assert_eq!(auth.get("accept-encoding").unwrap(), "identity");
        let realms = upstream_headers(&request, Kind::Realms);
        assert_eq!(realms.get("cookie").unwrap(), "sid=1");
        let pack = upstream_headers(&request, Kind::ResourcePack);
        assert_eq!(pack.get("user-agent").unwrap(), "Gaius-RelayNode/0.3.2");
        assert_eq!(pack.get("accept").unwrap(), "application/octet-stream,*/*");
        assert_eq!(pack.get("range").unwrap(), "bytes=0-1");
        assert!(pack.get("authorization").is_none());
    }
}
