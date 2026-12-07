//! A test-only observer that records what it sees.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{ChannelObserver, CustomPayload};

static ENABLED: AtomicBool = AtomicBool::new(false);
static SEEN: Mutex<Vec<(String, Vec<u8>, usize)>> = Mutex::new(Vec::new());

pub struct Recorder;

pub fn set_recording(enabled: bool) {
    ENABLED.store(enabled, Ordering::SeqCst);
}

pub fn recorded() -> Vec<(String, Vec<u8>, usize)> {
    SEEN.lock().unwrap().clone()
}

impl ChannelObserver for Recorder {
    fn enabled(&self) -> bool {
        ENABLED.load(Ordering::SeqCst)
    }

    fn claims(&self, namespace: &str) -> bool {
        namespace == "cobblemon"
    }

    fn observe(&self, payload: &CustomPayload<'_>) {
        SEEN.lock().unwrap().push((
            payload.channel.to_string(),
            payload.prefix.to_vec(),
            payload.payload_len,
        ));
    }
}
