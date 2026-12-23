//! Thread-safe global allocating counter wrapping `std::alloc::System`.
//!
//! Install `CountingAllocator` as `#[global_allocator]` in a binary or test crate
//! to measure exact heap allocation counts and bytes during a closure via
//! [`measure_allocs`].

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Snapshot of allocation activity observed during a measured region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocStats {
    pub allocs: usize,
    pub bytes: usize,
}

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Drop-in global allocator that delegates to [`System`] while counting allocations.
pub struct CountingAllocator;

impl CountingAllocator {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for CountingAllocator {
    fn default() -> Self {
        Self::new()
    }
}

unsafe impl GlobalAlloc for CountingAllocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Reset global allocation counters to zero.
#[inline]
pub fn reset_alloc_counters() {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
}

/// Read the current cumulative allocation counters.
#[inline]
pub fn current_alloc_stats() -> AllocStats {
    AllocStats {
        allocs: ALLOC_COUNT.load(Ordering::SeqCst),
        bytes: ALLOC_BYTES.load(Ordering::SeqCst),
    }
}

/// Execute `f` and return `(result, AllocStats)` measuring heap allocations made
/// while `f` ran (best measured on a single thread).
pub fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, AllocStats) {
    let before = current_alloc_stats();
    let result = f();
    let after = current_alloc_stats();
    let stats = AllocStats {
        allocs: after.allocs.saturating_sub(before.allocs),
        bytes: after.bytes.saturating_sub(before.bytes),
    };
    (result, stats)
}
