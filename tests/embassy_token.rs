//! A `cancel()` from an interrupt must not be lost on the embassy backend's
//! `CancellationToken`. A build with the tokio backend uses tokio-util's token
//! instead, so this file includes the source.
//!
//! Serialize the tests because the simulated interrupt uses a single-threaded
//! critical section.
#![cfg(feature = "platform-embassy")]

extern crate alloc;

#[allow(dead_code)]
#[path = "../src/platform/token.rs"]
mod token;

use futures::FutureExt;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::task::{Context, Wake, Waker};
use token::CancellationToken;

static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Cancelled by the "interrupt" that strikes before the next critical section.
static INTERRUPT: Mutex<Option<CancellationToken>> = Mutex::new(None);

struct Host;
critical_section::set_impl!(Host);

// SAFETY: both tests hold TEST_LOCK while using the token.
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
    let _lock = TEST_LOCK.lock().unwrap();
    let token = CancellationToken::new();
    INTERRUPT.lock().unwrap().replace(token.clone());
    assert_eq!(token.cancelled().now_or_never(), Some(()));
    assert!(INTERRUPT.lock().unwrap().is_none(), "the interrupt struck");
}

#[test]
fn cancelled_releases_wakers_on_the_whole_chain() {
    use std::future::Future;
    use std::pin::Pin;

    #[derive(Default)]
    struct Signal(AtomicBool);
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let _lock = TEST_LOCK.lock().unwrap();
    let parent = CancellationToken::new();
    let child = parent.child_token();
    for _ in 0..100 {
        let waker = Waker::from(Arc::new(Signal::default()));
        let mut wait = child.cancelled();
        assert!(Pin::new(&mut wait)
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
    }
    assert_eq!(child.waker_count(), 0);
    assert_eq!(parent.waker_count(), 0);

    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    let mut first = child.cancelled();
    let mut second = child.cancelled();
    let old = Waker::from(Arc::new(Signal::default()));
    assert!(Pin::new(&mut first)
        .poll(&mut Context::from_waker(&old))
        .is_pending());
    assert!(Pin::new(&mut first).poll(&mut cx).is_pending());
    assert!(Pin::new(&mut second).poll(&mut cx).is_pending());
    assert!(Pin::new(&mut second).poll(&mut cx).is_pending());
    assert_eq!(child.waker_count(), 1);
    assert_eq!(parent.waker_count(), 1);
    drop(first);
    parent.cancel();
    assert!(signal.0.load(Ordering::SeqCst));
    drop(second);
    assert_eq!(child.waker_count(), 0);
    assert_eq!(parent.waker_count(), 0);
}
