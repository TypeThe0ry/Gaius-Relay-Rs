//! Staggered TCP connects across a candidate's addresses (RFC 8305).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::net::TcpStream;

/// Delay between connection attempts.
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    #[error("TCP connect timeout")]
    Timeout,
    #[error("{0}")]
    Failed(String),
}

fn error_code(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => "ECONNREFUSED",
        io::ErrorKind::ConnectionReset => "ECONNRESET",
        io::ErrorKind::TimedOut => "ETIMEDOUT",
        io::ErrorKind::HostUnreachable => "EHOSTUNREACH",
        io::ErrorKind::NetworkUnreachable => "ENETUNREACH",
        io::ErrorKind::AddrNotAvailable => "EADDRNOTAVAIL",
        io::ErrorKind::PermissionDenied => "EACCES",
        _ => "ECONNREFUSED",
    }
}

/// Interleaves families, starting with the family of the first address.
fn interleave(addresses: &[IpAddr]) -> Vec<IpAddr> {
    let Some(first) = addresses.first() else {
        return Vec::new();
    };
    let (mut same, mut other): (Vec<IpAddr>, Vec<IpAddr>) = addresses
        .iter()
        .partition(|address| address.is_ipv4() == first.is_ipv4());
    same.reverse();
    other.reverse();
    let mut ordered = Vec::with_capacity(addresses.len());
    while !same.is_empty() || !other.is_empty() {
        ordered.extend(same.pop());
        ordered.extend(other.pop());
    }
    ordered
}

/// Connects to the first reachable address; attempts start 250 ms apart,
/// earlier attempts keep running and the first success wins. The whole
/// candidate is bounded by `timeout`.
pub async fn connect_addresses(
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, ConnectError> {
    let ordered = interleave(addresses);
    if ordered.is_empty() {
        return Err(ConnectError::Failed("No addresses to connect to".into()));
    }
    let attempts = async {
        let mut running = FuturesUnordered::new();
        let mut next = 0;
        loop {
            if next < ordered.len() && running.is_empty() {
                running.push(attempt(SocketAddr::new(ordered[next], port)));
                next += 1;
            }
            let stagger = tokio::time::sleep(ATTEMPT_DELAY);
            tokio::select! {
                result = running.next(), if !running.is_empty() => match result {
                    Some(Ok(stream)) => return Ok(stream),
                    Some(Err(error)) if running.is_empty() && next >= ordered.len() => {
                        return Err(ConnectError::Failed(error));
                    }
                    Some(Err(_)) => {}
                    None => {}
                },
                () = stagger, if next < ordered.len() => {
                    running.push(attempt(SocketAddr::new(ordered[next], port)));
                    next += 1;
                }
            }
        }
    };
    match tokio::time::timeout(timeout, attempts).await {
        Ok(result) => result,
        Err(_) => Err(ConnectError::Timeout),
    }
}

async fn attempt(address: SocketAddr) -> Result<TcpStream, String> {
    TcpStream::connect(address).await.map_err(|error| {
        let host = match address.ip() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => v6.to_string(),
        };
        format!("connect {} {host}:{}", error_code(&error), address.port())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaves_families() {
        let v4a: IpAddr = "1.1.1.1".parse().unwrap();
        let v4b: IpAddr = "1.1.1.2".parse().unwrap();
        let v6: IpAddr = "::2".parse().unwrap();
        assert_eq!(interleave(&[v6, v4a, v4b]), vec![v6, v4a, v4b]);
        assert_eq!(interleave(&[v4a, v4b, v6]), vec![v4a, v6, v4b]);
    }

    #[tokio::test]
    async fn black_holed_first_address_falls_through_to_the_next() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // 192.0.2.1 (TEST-NET-1) never answers; the second attempt starts
        // 250 ms later and wins.
        let black_hole: IpAddr = "192.0.2.1".parse().unwrap();
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let started = std::time::Instant::now();
        let stream = connect_addresses(&[black_hole, local], port, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), port);
        assert!(started.elapsed() >= ATTEMPT_DELAY);
    }

    #[tokio::test]
    async fn refused_and_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = connect_addresses(
            &["127.0.0.1".parse().unwrap()],
            port,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            ConnectError::Failed(format!("connect ECONNREFUSED 127.0.0.1:{port}"))
        );
        let error = connect_addresses(
            &["192.0.2.1".parse().unwrap()],
            9,
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "TCP connect timeout");
    }
}
