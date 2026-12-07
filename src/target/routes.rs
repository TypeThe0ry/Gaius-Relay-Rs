//! Route affinity (`main.js:551-607, 741-758`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::route_key;

#[derive(Debug, Clone, Copy)]
struct Route {
    active: u64,
    total: u64,
    last_connected: Instant,
    last_disconnected: Option<Instant>,
}

/// The per-target snapshot the manifest reports (`target`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteSnapshot {
    pub active_connections: u64,
    pub recently_reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_connections: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success_age_ms: Option<u64>,
}

#[derive(Debug)]
pub struct Routes {
    affinity: Duration,
    maximum: usize,
    map: Mutex<HashMap<String, Route>>,
}

/// Releases a route once (on drop or explicitly).
#[derive(Debug)]
pub struct RouteGuard {
    routes: Arc<Routes>,
    key: Option<String>,
}

impl RouteGuard {
    pub fn release(&mut self) {
        if let Some(key) = self.key.take() {
            self.routes.release(&key);
        }
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.release();
    }
}

impl Routes {
    pub fn new(affinity_ms: u64, maximum: usize) -> Self {
        Self {
            affinity: Duration::from_millis(affinity_ms),
            maximum,
            map: Mutex::new(HashMap::new()),
        }
    }

    fn prune(&self, map: &mut HashMap<String, Route>, now: Instant) {
        map.retain(|_, route| {
            route.active > 0 || now.duration_since(route.last_connected) <= self.affinity
        });
        while map.len() >= self.maximum {
            let oldest = map
                .iter()
                .filter(|(_, route)| route.active == 0)
                .min_by_key(|(_, route)| route.last_connected)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    map.remove(&key);
                }
                None => break,
            }
        }
    }

    /// Records a connected tunnel for `host:port`.
    pub fn acquire(self: &Arc<Self>, host: &str, port: u16) -> RouteGuard {
        let now = Instant::now();
        let key = route_key(host, port);
        let mut map = self.map.lock().expect("routes lock");
        self.prune(&mut map, now);
        let route = map.entry(key.clone()).or_insert(Route {
            active: 0,
            total: 0,
            last_connected: now,
            last_disconnected: None,
        });
        route.active += 1;
        route.total += 1;
        route.last_connected = now;
        RouteGuard {
            routes: Arc::clone(self),
            key: Some(key),
        }
    }

    fn release(&self, key: &str) {
        let now = Instant::now();
        let mut map = self.map.lock().expect("routes lock");
        if let Some(route) = map.get_mut(key) {
            route.active = route.active.saturating_sub(1);
            route.last_disconnected = Some(now);
        }
        self.prune(&mut map, now);
    }

    /// `main.js:targetRouteSnapshot`.
    pub fn snapshot(&self, host: &str, port: u16) -> RouteSnapshot {
        let now = Instant::now();
        let mut map = self.map.lock().expect("routes lock");
        self.prune(&mut map, now);
        match map.get(&route_key(host, port)) {
            None => RouteSnapshot {
                active_connections: 0,
                recently_reachable: false,
                total_connections: None,
                last_success_age_ms: None,
            },
            Some(route) => {
                let age = now.duration_since(route.last_connected);
                RouteSnapshot {
                    active_connections: route.active,
                    recently_reachable: route.active > 0 || age <= self.affinity,
                    total_connections: Some(route.total),
                    last_success_age_ms: Some(age.as_millis() as u64),
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.lock().expect("routes lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_release_and_eviction() {
        let routes = Arc::new(Routes::new(1000, 16));
        let mut guard = routes.acquire("A.example", 1);
        let snapshot = routes.snapshot("a.example", 1);
        assert_eq!(
            (
                snapshot.active_connections,
                snapshot.recently_reachable,
                snapshot.total_connections
            ),
            (1, true, Some(1))
        );
        guard.release();
        guard.release();
        assert_eq!(routes.snapshot("a.example", 1).active_connections, 0);
        let guards: Vec<_> = (0..20).map(|port| routes.acquire("b", port)).collect();
        drop(guards);
        assert!(routes.len() <= 16);
        let missing = routes.snapshot("zzz", 9);
        assert_eq!(missing.total_connections, None);
        assert_eq!(
            serde_json::to_string(&missing).unwrap(),
            r#"{"activeConnections":0,"recentlyReachable":false}"#
        );
    }
}
