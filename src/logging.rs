//! stdout/stderr lines matching the reference's `console.*` calls, and the
//! `GAIUS_TRACE_TUNNEL` trace gate.
//!
//! `console.log`/`console.info` go to stdout and `console.warn`/`console.error`
//! to stderr. Trace text is only formatted while the gate is open:
//! [`trace_event!`] checks the gate before it touches its arguments.

use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

static TRACE: AtomicBool = AtomicBool::new(false);

/// Opens or closes the trace gate (read once from `GAIUS_TRACE_TUNNEL`).
pub fn set_trace(enabled: bool) {
    TRACE.store(enabled, Ordering::Relaxed);
}

pub fn trace_enabled() -> bool {
    TRACE.load(Ordering::Relaxed)
}

/// `console.log` / `console.info`.
pub fn info(message: fmt::Arguments<'_>) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{message}");
    let _ = stdout.flush();
}

/// `console.warn` / `console.error`.
pub fn warn(message: fmt::Arguments<'_>) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{message}");
}

/// Writes one trace line; callers go through [`trace_event!`].
pub fn write_trace(message: fmt::Arguments<'_>) {
    info(format_args!("[Gaius tunnel trace] {message}"));
}

/// Logs `[Gaius tunnel trace] <message>` when tracing is enabled. The
/// arguments are not evaluated for formatting when the gate is closed.
#[macro_export]
macro_rules! trace_event {
    ($($arg:tt)*) => {
        if $crate::logging::trace_enabled() {
            $crate::logging::write_trace(format_args!($($arg)*));
        }
    };
}

#[cfg(test)]
mod tests {
    use std::fmt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counting<'a>(&'a AtomicUsize);

    impl fmt::Display for Counting<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fetch_add(1, Ordering::SeqCst);
            f.write_str("counted")
        }
    }

    #[test]
    fn closed_trace_gate_never_formats_its_arguments() {
        let calls = AtomicUsize::new(0);
        super::set_trace(false);
        crate::trace_event!("value={}", Counting(&calls));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
