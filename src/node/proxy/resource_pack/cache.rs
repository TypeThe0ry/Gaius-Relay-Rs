//! The resource-pack cache: TTL, least-recently-accessed eviction, reader
//! refcounts and deletion at the last reader (`main.js:3987-4085`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::spool::{self, TempFile};
use crate::trace_event;

/// What a cached response replays.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Meta {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_disposition: Option<String>,
    pub retry_after: Option<String>,
    pub content_encoding: Option<String>,
}

#[derive(Debug)]
struct Entry {
    path: PathBuf,
    length: u64,
    meta: Meta,
    last_access: (Instant, u64),
    expires: Instant,
    readers: u32,
    evicted: bool,
}

#[derive(Debug, Default)]
struct State {
    live: HashMap<String, u64>,
    entries: HashMap<u64, Entry>,
    bytes: u64,
    next: u64,
}

#[derive(Debug)]
pub struct Cache {
    ttl: Duration,
    maximum_bytes: u64,
    maximum_entries: u64,
    state: Mutex<State>,
}

/// One reader of a cache entry; released on drop.
#[derive(Debug)]
pub struct Reader {
    cache: Arc<Cache>,
    id: u64,
    pub path: PathBuf,
    pub length: u64,
    pub meta: Meta,
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.cache.release(self.id);
    }
}

/// A completed download after `retainCompletedResourcePack`.
#[derive(Debug)]
pub enum Retained {
    /// Served from (and owned by) the cache.
    Cached(Reader),
    /// Not cacheable: the file is deleted after use.
    Owned {
        file: TempFile,
        length: u64,
        meta: Meta,
    },
}

impl Retained {
    pub fn path(&self) -> PathBuf {
        match self {
            Retained::Cached(reader) => reader.path.clone(),
            Retained::Owned { file, .. } => file.path().to_path_buf(),
        }
    }

    pub fn length(&self) -> u64 {
        match self {
            Retained::Cached(reader) => reader.length,
            Retained::Owned { length, .. } => *length,
        }
    }

    pub fn meta(&self) -> &Meta {
        match self {
            Retained::Cached(reader) => &reader.meta,
            Retained::Owned { meta, .. } => meta,
        }
    }
}

impl Cache {
    pub fn new(ttl_ms: u64, maximum_bytes: u64, maximum_entries: u64) -> Arc<Self> {
        Arc::new(Self {
            ttl: Duration::from_millis(ttl_ms),
            maximum_bytes,
            maximum_entries,
            state: Mutex::new(State::default()),
        })
    }

    /// Enabled iff TTL, bytes and entries are all > 0.
    pub fn enabled(&self) -> bool {
        !self.ttl.is_zero() && self.maximum_bytes > 0 && self.maximum_entries > 0
    }

    fn evict(state: &mut State, id: u64) {
        let Some(entry) = state.entries.get_mut(&id) else {
            return;
        };
        if !entry.evicted {
            entry.evicted = true;
            state.bytes = state.bytes.saturating_sub(entry.length);
            state.live.retain(|_, live| *live != id);
        }
        if entry.readers == 0 {
            let entry = state.entries.remove(&id).expect("present");
            spool::remove(&entry.path);
        }
    }

    fn prune_locked(&self, state: &mut State, now: Instant) {
        let expired: Vec<u64> = state
            .live
            .values()
            .copied()
            .filter(|id| !self.enabled() || now >= state.entries[id].expires)
            .collect();
        for id in expired {
            Self::evict(state, id);
        }
        while state.live.len() as u64 > self.maximum_entries || state.bytes > self.maximum_bytes {
            let oldest = state
                .live
                .values()
                .copied()
                .min_by_key(|id| state.entries[id].last_access);
            match oldest {
                Some(id) => Self::evict(state, id),
                None => break,
            }
        }
    }

    pub fn prune(&self) {
        let mut state = self.state.lock().expect("cache lock");
        self.prune_locked(&mut state, Instant::now());
    }

    /// `(entries, bytes)`.
    pub fn sizes(&self) -> (usize, u64) {
        let state = self.state.lock().expect("cache lock");
        (state.live.len(), state.bytes)
    }

    fn acquire_locked(self: &Arc<Self>, state: &mut State, id: u64, now: Instant) -> Reader {
        state.next += 1;
        let tick = state.next;
        let entry = state.entries.get_mut(&id).expect("live entry");
        entry.readers += 1;
        entry.last_access = (now, tick);
        Reader {
            cache: Arc::clone(self),
            id,
            path: entry.path.clone(),
            length: entry.length,
            meta: entry.meta.clone(),
        }
    }

    /// A valid live entry for `key`, as a new reader.
    pub fn lookup(self: &Arc<Self>, key: &str) -> Option<Reader> {
        let now = Instant::now();
        let mut state = self.state.lock().expect("cache lock");
        self.prune_locked(&mut state, now);
        let id = *state.live.get(key)?;
        let entry = &state.entries[&id];
        if now >= entry.expires || entry.evicted {
            return None;
        }
        Some(self.acquire_locked(&mut state, id, now))
    }

    /// `retainCompletedResourcePack`.
    pub fn retain(
        self: &Arc<Self>,
        key: &str,
        file: TempFile,
        length: u64,
        meta: Meta,
    ) -> Retained {
        let now = Instant::now();
        let mut state = self.state.lock().expect("cache lock");
        self.prune_locked(&mut state, now);
        let cacheable =
            self.enabled() && length > 0 && length <= self.maximum_bytes && meta.status == 200;
        if !cacheable {
            return Retained::Owned { file, length, meta };
        }
        if let Some(&id) = state.live.get(key) {
            let entry = &state.entries[&id];
            if now < entry.expires && !entry.evicted {
                drop(file);
                return Retained::Cached(self.acquire_locked(&mut state, id, now));
            }
        }
        state.next += 1;
        let id = state.next;
        state.entries.insert(
            id,
            Entry {
                path: file.persist(),
                length,
                meta: meta.clone(),
                last_access: (now, id),
                expires: now + self.ttl,
                readers: 1,
                evicted: false,
            },
        );
        state.live.insert(key.to_string(), id);
        state.bytes += length;
        self.prune_locked(&mut state, now);
        trace_event!(
            "resource-pack cache store bytes={length} entries={}",
            state.live.len()
        );
        let path = state
            .entries
            .get(&id)
            .map(|entry| entry.path.clone())
            .unwrap_or_default();
        Retained::Cached(Reader {
            cache: Arc::clone(self),
            id,
            path,
            length,
            meta,
        })
    }

    fn release(&self, id: u64) {
        let mut state = self.state.lock().expect("cache lock");
        if let Some(entry) = state.entries.get_mut(&id) {
            entry.readers = entry.readers.saturating_sub(1);
        }
        self.prune_locked(&mut state, Instant::now());
        if state
            .entries
            .get(&id)
            .is_some_and(|entry| entry.evicted && entry.readers == 0)
        {
            Self::evict(&mut state, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    async fn spooled(bytes: usize) -> TempFile {
        let (file, mut handle) = TempFile::create().await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut handle, &vec![1u8; bytes])
            .await
            .unwrap();
        file
    }

    fn meta(status: u16) -> Meta {
        Meta {
            status,
            ..Meta::default()
        }
    }

    #[tokio::test]
    async fn uncacheable_downloads_are_deleted_after_use() {
        let _serial = spool::TEST_LOCK.lock().await;
        let cache = Cache::new(1000, 100, 2);
        let retained = cache.retain("k", spooled(10).await, 10, meta(404));
        let path = retained.path();
        assert!(matches!(retained, Retained::Owned { .. }));
        drop(retained);
        assert!(!path.exists());
        let disabled = Cache::new(0, 100, 2);
        assert!(matches!(
            disabled.retain("k", spooled(1).await, 1, meta(200)),
            Retained::Owned { .. }
        ));
    }

    #[tokio::test]
    async fn evicted_file_survives_until_its_last_reader() {
        let _serial = spool::TEST_LOCK.lock().await;
        let cache = Cache::new(60_000, 100, 1);
        let first = cache.retain("a", spooled(10).await, 10, meta(200));
        let path = first.path();
        let second = cache.retain("b", spooled(10).await, 10, meta(200));
        assert_eq!(cache.sizes(), (1, 10));
        assert!(path.exists(), "a reader still holds the evicted entry");
        drop(first);
        assert!(!path.exists());
        let hit = cache.lookup("b").unwrap();
        drop(second);
        assert!(hit.path.exists());
        drop(hit);
        assert!(cache.lookup("a").is_none());
    }

    #[derive(Debug, Clone)]
    enum Op {
        Insert(u8, u16),
        Hit(u8),
        Release(usize),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (0u8..6, 1u16..60).prop_map(|(k, n)| Op::Insert(k, n)),
            (0u8..6).prop_map(Op::Hit),
            (0usize..8).prop_map(Op::Release),
        ]
    }

    proptest! {
        /// Limits hold, files are deleted exactly when evicted (or
        /// uncacheable) and unread, and nothing survives cleanup.
        #[test]
        fn cache_invariants(ops in prop::collection::vec(op(), 1..40)) {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let _serial = spool::TEST_LOCK.lock().await;
                let cache = Cache::new(60_000, 100, 3);
                let mut readers: Vec<Retained> = Vec::new();
                let mut created = Vec::new();
                for op in ops {
                    match op {
                        Op::Insert(key, size) => {
                            let file = spooled(usize::from(size)).await;
                            created.push(file.path().to_path_buf());
                            readers.push(cache.retain(&key.to_string(), file, u64::from(size), meta(200)));
                        }
                        Op::Hit(key) => {
                            if let Some(reader) = cache.lookup(&key.to_string()) {
                                readers.push(Retained::Cached(reader));
                            }
                        }
                        Op::Release(index) => {
                            if !readers.is_empty() {
                                let index = index % readers.len();
                                readers.remove(index);
                            }
                        }
                    }
                    let (entries, bytes) = cache.sizes();
                    prop_assert!(entries <= 3 && bytes <= 100);
                    for reader in &readers {
                        prop_assert!(reader.path().exists(), "a held file was deleted");
                    }
                }
                readers.clear();
                // Live entries keep their files; everything else is gone.
                let state = cache.state.lock().unwrap();
                for path in &created {
                    let live = state.entries.values().any(|entry| &entry.path == path && !entry.evicted);
                    prop_assert_eq!(path.exists(), live);
                }
                drop(state);
                spool::cleanup_temporary_files();
                for path in &created {
                    prop_assert!(!path.exists());
                }
                Ok(())
            })?;
        }
    }
}
