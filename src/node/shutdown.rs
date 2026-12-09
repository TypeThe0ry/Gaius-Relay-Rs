//! SIGINT (130), SIGTERM (143) and stdin `graceful-shutdown` (0).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::watch;

use super::proxy::resource_pack;

static STARTED: AtomicBool = AtomicBool::new(false);

/// Waits for the first trigger and returns its exit code.
pub async fn wait_for_trigger() -> i32 {
    let stdin = async {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim() == "graceful-shutdown" {
                return 0;
            }
        }
        std::future::pending::<i32>().await
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt()).expect("SIGINT handler");
        let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = interrupt.recv() => 130,
            _ = terminate.recv() => 143,
            code = stdin => code,
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => 130,
            code = stdin => code,
        }
    }
}

/// Runs the shutdown sequence once; a second trigger is ignored.
pub fn shutdown(code: i32, terminate: &watch::Sender<bool>, stop_listening: impl FnOnce()) -> ! {
    if STARTED.swap(true, Ordering::SeqCst) {
        loop {
            std::thread::park();
        }
    }
    // 1. Forced exit after 3 s.
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        std::process::exit(code);
    });
    // 2. Terminate every WebSocket without a close handshake.
    let _ = terminate.send(true);
    // 3. Stop listening.
    stop_listening();
    // 4. Delete temp files.
    resource_pack::cleanup_temporary_files();
    // 5. Exit.
    std::process::exit(code);
}
