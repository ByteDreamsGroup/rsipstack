//! A `cancel()` from an interrupt must not be lost on the embassy backend's
//! `CancellationToken`. A build with the tokio backend uses tokio-util's token
//! instead, so this file includes the source.
//!
//! The critical section below serves one test on one thread. Keep other tests
//! out of this file.
#![cfg(feature = "platform-embassy")]

extern crate alloc;

#[allow(dead_code)]
#[path = "../src/platform/token.rs"]
mod token;

use futures::FutureExt;
use std::sync::Mutex;
use token::CancellationToken;

/// Cancelled by the "interrupt" that strikes before the next critical section.
static INTERRUPT: Mutex<Option<CancellationToken>> = Mutex::new(None);

struct Host;
critical_section::set_impl!(Host);

// SAFETY: only one thread of this binary enters a critical section.
unsafe impl critical_section::Impl for Host {
    unsafe fn acquire() -> critical_section::RawRestoreState {
        let token = INTERRUPT.lock().unwrap().take();
        if let Some(token) = token {
            token.cancel();
        }
    }

    unsafe fn release(_: critical_section::RawRestoreState) {}
}

/// `cancelled()` has checked the flag and is about to register its waker. The
/// cancel finds no waker to wake, so the same poll must still see the flag.
#[test]
fn cancel_between_check_and_registration_is_not_lost() {
    let token = CancellationToken::new();
    INTERRUPT.lock().unwrap().replace(token.clone());
    assert_eq!(token.cancelled().now_or_never(), Some(()));
    assert!(INTERRUPT.lock().unwrap().is_none(), "the interrupt struck");
}
