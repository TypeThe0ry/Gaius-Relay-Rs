//! `main.js:openTcpTunnel`: SRV, the private-target guard and connects.

use std::net::IpAddr;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;

use super::{Resolver, Settings, connect_addresses, is_literal_address, srv_candidates};
use crate::policy::{self, is_private_network_address};

/// A host and port the relay may connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// An open target connection and the candidate that answered.
#[derive(Debug)]
pub struct Dialed {
    pub stream: TcpStream,
    pub candidate: Target,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DialError {
    /// Every SRV target is refused; the first refusal reason (close 1008).
    #[error("{0}")]
    Refused(&'static str),
    /// Any other failure (close 1011).
    #[error("{0}")]
    Failed(String),
}

/// Applies `TCP_NODELAY` and a 30 s keepalive.
pub fn tune_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = SockRef::from(stream)
        .set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(30)));
}

async fn candidates(
    host: &str,
    port: u16,
    policy: &policy::Settings,
    resolver: &Resolver,
) -> Result<Vec<(String, u16)>, DialError> {
    if port != 25565 || is_literal_address(host) {
        return Ok(vec![(host.to_string(), port)]);
    }
    let records = match resolver.srv(&format!("_minecraft._tcp.{host}")).await {
        Ok(records) => records,
        Err(_) => return Ok(vec![(host.to_string(), port)]),
    };
    srv_candidates(host, port, &records, policy, &mut rand::rng()).map_err(DialError::Refused)
}

async fn connect_target(
    host: &str,
    port: u16,
    policy: &policy::Settings,
    settings: &Settings,
    resolver: &Resolver,
) -> Result<TcpStream, String> {
    if !policy.allow_private_targets && is_private_network_address(host) {
        return Err("Private TCP targets are not allowed".into());
    }
    let literal = host.split('%').next().unwrap_or_default().parse::<IpAddr>();
    let addresses: Vec<IpAddr> = match literal {
        Ok(address) => vec![address],
        Err(_) if policy.allow_private_targets => resolver
            .lookup_any(host)
            .await
            .map_err(|error| error.message)?,
        Err(_) => resolver
            .lookup_public(host)
            .await
            .map_err(|error| error.message)?
            .to_vec(),
    };
    connect_addresses(
        &addresses,
        port,
        Duration::from_millis(settings.connect_timeout_ms),
    )
    .await
    .map_err(|error| error.to_string())
}

/// Opens the tunnel's TCP connection.
pub async fn dial(
    host: &str,
    port: u16,
    policy: &policy::Settings,
    settings: &Settings,
    resolver: &Resolver,
) -> Result<Dialed, DialError> {
    let targets = candidates(host, port, policy, resolver).await?;
    let mut last_error = None;
    for (target_host, target_port) in targets {
        match connect_target(&target_host, target_port, policy, settings, resolver).await {
            Ok(stream) => {
                tune_socket(&stream);
                return Ok(Dialed {
                    stream,
                    candidate: Target {
                        host: target_host,
                        port: target_port,
                    },
                });
            }
            Err(message) => {
                crate::logging::warn(format_args!(
                    "TCP target failed for {target_host}:{target_port}: {message}"
                ));
                last_error = Some(message);
            }
        }
    }
    Err(DialError::Failed(last_error.unwrap_or_else(|| {
        "No Minecraft TCP targets were available".into()
    })))
}
