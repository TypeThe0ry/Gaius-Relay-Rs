//! Saturating counters, gauges and maxima on relaxed atomics.
//!
//! Every value saturates at `Number.MAX_SAFE_INTEGER` (2^53 - 1), the bound the
//! reference relay applies, so a JSON consumer always receives an exact integer.

use std::sync::atomic::{AtomicU64, Ordering};

/// `Number.MAX_SAFE_INTEGER`.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A monotonically increasing counter that saturates instead of wrapping.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn inc(&self) {
        self.add(1);
    }

    pub fn add(&self, amount: u64) {
        if amount == 0 {
            return;
        }
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(amount).min(MAX_SAFE_INTEGER))
            });
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Overwrites the value (used for "last at" timestamps).
    pub fn set(&self, value: u64) {
        self.0.store(value.min(MAX_SAFE_INTEGER), Ordering::Relaxed);
    }
}

/// A gauge that never goes below zero.
#[derive(Debug, Default)]
pub struct Gauge(AtomicU64);

impl Gauge {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn inc(&self) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1).min(MAX_SAFE_INTEGER))
            });
    }

    pub fn dec(&self) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }

    pub fn add(&self, amount: u64) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(amount).min(MAX_SAFE_INTEGER))
            });
    }

    pub fn sub(&self, amount: u64) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(amount))
            });
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Increments only while the gauge is below `limit`; returns whether it did.
    pub fn try_inc_below(&self, limit: u64) -> bool {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                (value < limit).then_some(value + 1)
            })
            .is_ok()
    }
}

/// The largest value observed so far.
#[derive(Debug, Default)]
pub struct Maximum(AtomicU64);

impl Maximum {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn observe(&self, value: u64) {
        self.0
            .fetch_max(value.min(MAX_SAFE_INTEGER), Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_saturates_instead_of_wrapping() {
        let counter = Counter::new();
        counter.add(MAX_SAFE_INTEGER - 1);
        counter.inc();
        counter.inc();
        counter.add(u64::MAX);
        assert_eq!(counter.get(), MAX_SAFE_INTEGER);
    }

    #[test]
    fn gauge_never_underflows() {
        let gauge = Gauge::new();
        gauge.dec();
        assert_eq!(gauge.get(), 0);
        gauge.inc();
        gauge.inc();
        gauge.sub(5);
        assert_eq!(gauge.get(), 0);
        assert!(gauge.try_inc_below(1));
        assert!(!gauge.try_inc_below(1));
    }

    #[test]
    fn maximum_keeps_the_largest_value() {
        let maximum = Maximum::new();
        maximum.observe(3);
        maximum.observe(1);
        assert_eq!(maximum.get(), 3);
    }
}
