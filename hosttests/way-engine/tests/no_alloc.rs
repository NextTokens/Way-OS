// SPDX-License-Identifier: GPL-3.0-or-later

//! An inference allocates nothing. This file holds a single test because it
//! replaces the allocator of its test program with one that counts.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use way_engine_host::catalog;
use way_engine_host::infer::{run_rows, Pacer};

struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Defers to the system allocator; only counts the calls.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: Same contract as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: Same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[test]
fn inference_and_validation_do_not_allocate() {
    let mut entries = catalog::scorers();
    entries.extend(catalog::edges());
    entries.extend(catalog::envelope().into_iter().take(2));
    for entry in &entries {
        let bytes = entry.spec.to_bytes();
        let input = entry.inputs.last().unwrap().clone();
        let rows = input.len() / entry.spec.in_dim();
        let mut outputs = vec![0i64; rows * entry.spec.out_dim()];
        let mut a = vec![0i32; 4096];
        let mut b = vec![0i32; 4096];

        let before = ALLOCATIONS.load(Ordering::SeqCst);
        let model = common::validate(&bytes).unwrap();
        let mut pacer = Pacer::new(64, || true);
        let result = run_rows(&model, &input, &mut a, &mut b, &mut outputs, &mut pacer);
        let after = ALLOCATIONS.load(Ordering::SeqCst);

        assert!(result.is_ok(), "{}", entry.name);
        assert_eq!(after - before, 0, "{} allocated", entry.name);
    }
}
