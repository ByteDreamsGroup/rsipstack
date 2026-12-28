//! Unbounded async MPSC channel (embassy backend).
//!
//! Matches the tokio unbounded semantics the core uses (`send` never blocks,
//! `recv` waits). Grows on demand (alloc); embedded deployments should keep
//! the queue shallow by construction — the transport loop is the only
//! high-rate producer and the endpoint drains it continuously.
//!
//! Cancel-safety: `recv` is cancel-safe (nothing is lost if the future is
//! dropped before a value is available).

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;

pub mod error {
    //! Error shapes aligned with tokio mpsc.

    #[derive(Debug, PartialEq, Eq)]
    pub struct SendError<T>(pub T);

    #[derive(Debug, PartialEq, Eq)]
    pub enum TrySendError<T> {
        Full(T),
        Closed(T),
    }
}

pub use error::{SendError, TrySendError};

impl<T> core::fmt::Display for SendError<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("channel closed")
    }
}

impl<T> core::fmt::Display for TrySendError<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TrySendError::Full(_) => f.write_str("channel full"),
            TrySendError::Closed(_) => f.write_str("channel closed"),
        }
    }
}

impl<T> From<SendError<T>> for TrySendError<T> {
    fn from(e: SendError<T>) -> Self {
        TrySendError::Closed(e.0)
    }
}

struct Inner<T> {
    queue: critical_section::Mutex<RefCell<VecDeque<T>>>,
    notify: Signal<CriticalSectionRawMutex, ()>,
    closed: AtomicBool,
}

/// Unbounded channel sender.
pub struct Sender<T> {
    inner: Arc<Inner<T>>,
}

/// Unbounded channel receiver.
pub struct Receiver<T> {
    inner: Arc<Inner<T>>,
}

pub type UnboundedSender<T> = Sender<T>;
pub type UnboundedReceiver<T> = Receiver<T>;

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<T: core::fmt::Debug> core::fmt::Debug for Sender<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sender")
    }
}

impl<T> Sender<T> {
    /// Unbounded: never blocks.
    pub fn send(&self, value: T) -> Result<(), error::SendError<T>> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(error::SendError(value));
        }
        critical_section::with(|cs| self.inner.queue.borrow_ref_mut(cs).push_back(value));
        self.inner.notify.signal(());
        Ok(())
    }

    /// Under unbounded semantics this equals `send` (never full).
    pub fn try_send(&self, value: T) -> Result<(), error::TrySendError<T>> {
        self.send(value).map_err(error::SendError::into)
    }
}

impl<T> Receiver<T> {
    /// Waits for the next value; `None` when the channel is closed and drained.
    pub async fn recv(&self) -> Option<T> {
        loop {
            if let Some(v) = self.try_recv_inner() {
                return Some(v);
            }
            if self.inner.closed.load(Ordering::Acquire) {
                return None;
            }
            self.inner.notify.wait().await;
        }
    }

    fn try_recv_inner(&self) -> Option<T> {
        critical_section::with(|cs| self.inner.queue.borrow_ref_mut(cs).pop_front())
    }
}

/// Creates an unbounded channel pair.
pub fn unbounded_channel<T>() -> (Sender<T>, Receiver<T>) {
    let inner = Arc::new(Inner {
        queue: critical_section::Mutex::new(RefCell::new(VecDeque::new())),
        notify: Signal::new(),
        closed: AtomicBool::new(false),
    });
    (
        Sender {
            inner: inner.clone(),
        },
        Receiver { inner },
    )
}

/// Bounded channel (async `send`; matches the tokio `channel(n)` call
/// shape). embassy `Channel` needs a compile-time capacity: fixed at 64
/// (in-tree uses are 4/16 — both covered).
pub mod bounded {
    use super::error;
    use alloc::sync::Arc;
    use core::future::poll_fn;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::Poll;

    use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
    use embassy_sync::channel::Channel;
    use embassy_sync::waitqueue::AtomicWaker;

    const CAPACITY: usize = 64;

    pub(crate) struct Inner<T> {
        pub(crate) channel: Channel<CriticalSectionRawMutex, T, CAPACITY>,
        closed: AtomicBool,
        senders: AtomicUsize,
        receiver: AtomicWaker,
    }

    /// Bounded channel pair (`cap` ignored: embassy `Channel` capacity is
    /// fixed at compile time as CAPACITY).
    pub fn pair<T>() -> (Sender<T>, Receiver<T>) {
        let inner = Arc::new(Inner {
            channel: Channel::new(),
            closed: AtomicBool::new(false),
            senders: AtomicUsize::new(1),
            receiver: AtomicWaker::new(),
        });
        (
            Sender {
                inner: inner.clone(),
            },
            Receiver { inner },
        )
    }

    pub struct Sender<T> {
        inner: Arc<Inner<T>>,
    }

    pub struct Receiver<T> {
        inner: Arc<Inner<T>>,
    }

    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            self.inner.senders.fetch_add(1, Ordering::Relaxed);
            Self {
                inner: self.inner.clone(),
            }
        }
    }

    impl<T: core::fmt::Debug> core::fmt::Debug for Sender<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("bounded::Sender")
        }
    }

    impl<T: core::fmt::Debug> core::fmt::Debug for Receiver<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("bounded::Receiver")
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            if self.inner.senders.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.inner.receiver.wake();
            }
        }
    }

    impl<T> Sender<T> {
        pub fn is_closed(&self) -> bool {
            self.inner.closed.load(Ordering::Acquire)
        }

        pub async fn send(&self, value: T) -> Result<(), error::SendError<T>> {
            let mut value = Some(value);
            poll_fn(|cx| {
                critical_section::with(|_| match self.try_send(value.take().unwrap()) {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(error::TrySendError::Closed(v)) => Poll::Ready(Err(error::SendError(v))),
                    Err(error::TrySendError::Full(v)) => {
                        value = Some(v);
                        let _ = self.inner.channel.poll_ready_to_send(cx);
                        Poll::Pending
                    }
                })
            })
            .await
        }

        pub fn try_send(&self, value: T) -> Result<(), error::TrySendError<T>> {
            critical_section::with(|_| {
                if self.is_closed() {
                    return Err(error::TrySendError::Closed(value));
                }
                self.inner.channel.try_send(value).map_err(|e| match e {
                    embassy_sync::channel::TrySendError::Full(v) => error::TrySendError::Full(v),
                })
            })
        }
    }

    impl<T> Receiver<T> {
        pub async fn recv(&self) -> Option<T> {
            poll_fn(|cx| {
                // Register before checking the count so the last sender
                // cannot disappear between the check and the wait.
                self.inner.receiver.register(cx.waker());
                if self.inner.senders.load(Ordering::Acquire) == 0 {
                    return Poll::Ready(self.inner.channel.try_receive().ok());
                }
                self.inner.channel.poll_receive(cx).map(Some)
            })
            .await
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            // Exclude a concurrent enqueue, then drop queued values outside
            // the critical section even if senders still hold the channel.
            critical_section::with(|_| self.inner.closed.store(true, Ordering::Release));
            while self.inner.channel.try_receive().is_ok() {}
        }
    }
}

pub use bounded::{Receiver as BoundedReceiver, Sender as BoundedSender};

/// Bounded channel pair (embassy backend capacity is always 64; `cap`
/// exists for API parity).
pub fn channel<T>(_capacity: usize) -> (bounded::Sender<T>, bounded::Receiver<T>) {
    bounded::pair()
}

/// Closes the channel (`recv` returns None once drained).
pub fn close<T>(rx: &Receiver<T>) {
    rx.inner.closed.store(true, Ordering::Release);
    rx.inner.notify.signal(());
}

#[cfg(test)]
#[test]
fn bounded_receiver_drains_then_closes_with_the_last_sender() {
    use alloc::task::Wake;
    use core::future::Future;
    use core::task::Context;
    use futures::FutureExt;

    struct Woken(AtomicBool);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let (tx, rx) = channel(1);
    let last = tx.clone();
    drop(tx);
    assert!(rx.recv().now_or_never().is_none());
    last.try_send(42).unwrap();
    drop(last);
    assert_eq!(rx.recv().now_or_never(), Some(Some(42)));
    assert_eq!(rx.recv().now_or_never(), Some(None));

    let (tx, rx) = channel::<()>(1);
    let mut waiting = core::pin::pin!(rx.recv());
    let woken = Arc::new(Woken(AtomicBool::new(false)));
    let waker = woken.clone().into();
    let mut cx = Context::from_waker(&waker);
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    drop(tx);
    assert!(woken.0.load(Ordering::SeqCst));
    assert_eq!(waiting.now_or_never(), Some(None));
}
