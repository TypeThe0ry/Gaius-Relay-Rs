//! Startup, the accept loop and shutdown wiring (`main.js:4808-4880`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::listener::{self, ConnectionState, GuardedBody, IdleIo};
use super::proxy::{Proxy, ResourcePacks, Upstream};
use super::{Config, Context, routes, shutdown};
use crate::logging;
use crate::target::Resolver;
use crate::tunnel::{self, timeline};

/// Process resource figures for the runtime snapshot.
#[derive(Debug, Default, Clone, Copy)]
pub struct Resources {
    pub rss_bytes: u64,
    pub heap_used_bytes: u64,
    pub cpu_user_micros: u64,
    pub cpu_system_micros: u64,
}

/// RSS and CPU from `getrusage`, heap from jemalloc (`allocated`).
pub fn resources() -> Resources {
    let _ = tikv_jemalloc_ctl::epoch::advance();
    let heap = tikv_jemalloc_ctl::stats::allocated::read().unwrap_or(0) as u64;
    let resident = tikv_jemalloc_ctl::stats::resident::read().unwrap_or(0) as u64;
    match rusage() {
        None => Resources {
            heap_used_bytes: heap,
            rss_bytes: resident,
            ..Resources::default()
        },
        Some(usage) => Resources {
            rss_bytes: resident.max(max_rss(&usage)),
            heap_used_bytes: heap,
            cpu_user_micros: micros(usage.ru_utime),
            cpu_system_micros: micros(usage.ru_stime),
        },
    }
}

#[allow(unsafe_code)]
fn rusage() -> Option<libc::rusage> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `usage` is a valid, writable `rusage`; getrusage fully
    // initializes it when it returns 0, and a zeroed rusage is valid anyway.
    let status = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    // SAFETY: zero-initialized above, so it is initialized either way.
    (status == 0).then(|| unsafe { usage.assume_init() })
}

fn micros(value: libc::timeval) -> u64 {
    (value.tv_sec as u64) * 1_000_000 + value.tv_usec as u64
}

fn max_rss(usage: &libc::rusage) -> u64 {
    // macOS reports bytes, Linux kibibytes.
    if cfg!(target_os = "macos") {
        usage.ru_maxrss as u64
    } else {
        usage.ru_maxrss as u64 * 1024
    }
}

/// A bound listener and the context serving it.
pub struct Bound {
    pub listener: TcpListener,
    pub local: SocketAddr,
    pub context: Arc<Context>,
    pub terminate: watch::Sender<bool>,
}

/// Builds the context and binds the listener (startup steps up to `listen`).
pub async fn bind(config: Config) -> std::io::Result<Bound> {
    logging::set_trace(config.trace_tunnel);
    timeline::set_enabled(config.frame_timeline);
    let (terminate, shutdown) = watch::channel(false);
    let resolver = Resolver::new(
        config.target.dns_retry_attempts,
        config.target.dns_retry_delay_ms,
    );
    let policy = Arc::new(config.policy.clone());
    let tunnels = Arc::new(tunnel::Shared::new(
        config.tunnel.clone(),
        Arc::clone(&policy),
        config.target.clone(),
        resolver.clone(),
        shutdown,
    ));
    let proxy = Proxy {
        upstream: Upstream::new(Arc::clone(&policy), resolver),
        resource_packs: ResourcePacks::new(config.resource_pack.clone()),
    };
    let listener = listener::bind(&config.listener.host, config.listener.port).await?;
    let local = listener.local_addr()?;
    let context = Arc::new(Context {
        config,
        tunnels,
        proxy,
        started: Instant::now(),
    });
    Ok(Bound {
        listener,
        local,
        context,
        terminate,
    })
}

/// Accepts connections until the future is dropped.
pub async fn serve(listener: TcpListener, context: Arc<Context>) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                // EMFILE and friends: back off instead of spinning; pending
                // connections stay in the backlog until a descriptor frees.
                logging::warn(format_args!("Bridge accept failed: {error}"));
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let keepalive = socket2::TcpKeepalive::new().with_time(listener::TCP_KEEPALIVE_DELAY);
        let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
        let context = Arc::clone(&context);
        tokio::spawn(async move {
            let state = Arc::new(ConnectionState::default());
            let io = IdleIo::new(stream, Arc::clone(&state));
            let service = service_fn(move |request| {
                let context = Arc::clone(&context);
                let state = Arc::clone(&state);
                async move {
                    let in_flight = state.begin();
                    let response = routes::handle(request, context, state.clone()).await;
                    Ok::<_, std::convert::Infallible>(
                        response.map(|body| GuardedBody::new(body, in_flight)),
                    )
                }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(listener::HEADERS_TIMEOUT)
                .keep_alive(true)
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades()
                .await;
        });
    }
}

fn startup_logs(config: &Config, local: SocketAddr) {
    logging::info(format_args!(
        "Gaius translator node listening on http://{}:{}",
        config.listener.host,
        local.port()
    ));
    logging::info(format_args!(
        "Allowed Minecraft hosts: {}",
        config.policy.allowed_hosts.join(", ")
    ));
    if config.policy.access_token.is_none() {
        logging::warn(format_args!(
            "GAIUS_BRIDGE_TOKEN is unset; this is acceptable only for local development."
        ));
    }
    if let Some(warning) = open_relay_warning(&config.policy) {
        logging::warn(format_args!("{warning}"));
    }
}

/// `warnOpenRelaySettings` (`main.js:2921`).
pub fn open_relay_warning(p: &crate::policy::Settings) -> Option<String> {
    use crate::policy::PortEntry;
    let any_origin = p.allowed_origins.iter().any(|origin| origin == "*");
    if !any_origin && p.allowed_ports.is_none() {
        return None;
    }
    let any_host = p.allowed_hosts.iter().any(|host| host == "*");
    let mut open = Vec::new();
    if any_origin {
        open.push(
            "GAIUS_ALLOWED_ORIGINS=* (any page, and clients that send no Origin)".to_string(),
        );
    }
    if any_host {
        open.push("GAIUS_ALLOWED_HOSTS=* (any destination host)".to_string());
    }
    match &p.allowed_ports {
        None => open.push("GAIUS_ALLOWED_PORTS=<unset> (any destination port)".to_string()),
        Some(ports) if ports.contains(&PortEntry::Any) => {
            open.push("GAIUS_ALLOWED_PORTS=* (any destination port)".to_string());
        }
        Some(_) => {}
    }
    if p.allow_private_targets && any_host {
        open.push("GAIUS_ALLOW_PRIVATE_TARGETS (private and loopback destinations)".to_string());
    }
    (!open.is_empty()).then(|| format!("Open relay settings: {}.", open.join("; ")))
}

/// `relay-node-rs node`: runs until a shutdown trigger, then exits.
pub async fn run(config: Config) -> ! {
    let bound = match bind(config).await {
        Ok(bound) => bound,
        Err(error) => {
            logging::warn(format_args!("Error: listen {error}"));
            std::process::exit(1);
        }
    };
    startup_logs(&bound.context.config, bound.local);
    let server = tokio::spawn(serve(bound.listener, Arc::clone(&bound.context)));
    let code = shutdown::wait_for_trigger().await;
    shutdown::shutdown(code, &bound.terminate, move || server.abort());
}
