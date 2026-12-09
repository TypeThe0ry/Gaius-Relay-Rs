//! `NODE_ENV=test` DNS fixtures (`main.js:17-33, 3127-3148, 3302-3315`).
//! Compiled only with the `test-hooks` feature.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use super::dns::DnsError;
use super::srv::SrvRecord;

#[derive(Debug)]
pub struct TestHooks {
    lookup_host: Option<String>,
    lookup_permanent_host: Option<String>,
    lookup_address: String,
    lookup_failures: u64,
    srv_host: Option<String>,
    srv_permanent_host: Option<String>,
    srv_target: String,
    srv_port: u64,
    srv_failures: u64,
    srv_records: Option<Vec<SrvRecord>>,
    lookup_attempts: AtomicU64,
    srv_attempts: AtomicU64,
}

/// `Number.parseInt(value, 10)` clamped like `parseDnsTestInteger`.
fn parse_integer(value: Option<String>) -> u64 {
    let text = value.unwrap_or_default();
    let trimmed = crate::policy::js_trim(&text);
    let digits: String = trimmed.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(0)
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn error(code: &'static str, host: &str) -> DnsError {
    DnsError::new(code, format!("{code} resolving {host}"))
}

impl TestHooks {
    pub fn from_env() -> Option<Self> {
        if var("NODE_ENV").as_deref() != Some("test") {
            return None;
        }
        Some(Self {
            lookup_host: var("GAIUS_DNS_TEST_LOOKUP_HOST"),
            lookup_permanent_host: var("GAIUS_DNS_TEST_LOOKUP_PERMANENT_HOST"),
            lookup_address: var("GAIUS_DNS_TEST_LOOKUP_ADDRESS")
                .unwrap_or_else(|| "127.0.0.1".into()),
            lookup_failures: parse_integer(var("GAIUS_DNS_TEST_LOOKUP_FAILURES")),
            srv_host: var("GAIUS_DNS_TEST_SRV_HOST"),
            srv_permanent_host: var("GAIUS_DNS_TEST_SRV_PERMANENT_HOST"),
            srv_target: var("GAIUS_DNS_TEST_SRV_TARGET").unwrap_or_else(|| "127.0.0.1".into()),
            srv_port: parse_integer(var("GAIUS_DNS_TEST_SRV_PORT")),
            srv_failures: parse_integer(var("GAIUS_DNS_TEST_SRV_FAILURES")),
            srv_records: var("GAIUS_DNS_TEST_SRV_RECORDS")
                .and_then(|text| serde_json::from_str(&text).ok()),
            lookup_attempts: AtomicU64::new(0),
            srv_attempts: AtomicU64::new(0),
        })
    }

    pub fn lookup(&self, host: &str) -> Option<Result<Vec<IpAddr>, DnsError>> {
        if self.lookup_host.as_deref() == Some(host) {
            let attempt = self.lookup_attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt <= self.lookup_failures {
                return Some(Err(error("EAI_AGAIN", host)));
            }
            return Some(
                self.lookup_address
                    .parse()
                    .map(|address| vec![address])
                    .map_err(|_| error("ENOTFOUND", host)),
            );
        }
        if self.lookup_permanent_host.as_deref() == Some(host) {
            return Some(Err(error("ENOTFOUND", host)));
        }
        None
    }

    pub fn srv(&self, name: &str) -> Option<Result<Vec<SrvRecord>, DnsError>> {
        if let Some(host) = &self.srv_host
            && name == format!("_minecraft._tcp.{host}")
        {
            let attempt = self.srv_attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt <= self.srv_failures {
                return Some(Err(error("EAI_AGAIN", name)));
            }
            return Some(Ok(self.srv_records.clone().unwrap_or_else(|| {
                vec![SrvRecord {
                    name: self.srv_target.clone(),
                    port: self.srv_port as u16,
                    priority: 0,
                    weight: 0,
                }]
            })));
        }
        if let Some(host) = &self.srv_permanent_host
            && name == format!("_minecraft._tcp.{host}")
        {
            return Some(Err(error("ENOTFOUND", name)));
        }
        None
    }
}
