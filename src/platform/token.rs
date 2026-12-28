//! Minimal `CancellationToken` for the embassy backend (no_std).
//!
//! Replaces `tokio_util::sync::CancellationToken` (std-only) on the
//! platform-embassy path. Semantics mirror the used API surface:
//!
//! - `cancel()` flips the flag and wakes every registered waiter;
//! - `is_cancelled()` walks the parent chain (a cancelled parent cancels
//!   all descendants);
//! - `cancelled()` polls the chain, registering its waker on every node so
//!   a cancel at any ancestor level wakes it;
//! - `child_token()` creates a linked child (weak parent → no cycles, and
//!   nothing to clean up on drop).
//!
//! Wake storage is a `CriticalSectionRawMutex` mutex: waking from an ISR /
//! critical section is safe and the waiter count per dialog is tiny.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

use core::cell::RefCell;

struct Waiter {
    waker: Waker,
    count: usize,
}

type WakerList = critical_section::Mutex<RefCell<Vec<Waiter>>>;

struct TokenInner {
    flag: AtomicBool,
    parent: Option<Weak<TokenInner>>,
    wakers: WakerList,
}

impl TokenInner {
    /// True when this node or any ancestor is cancelled.
    fn is_cancelled(&self) -> bool {
        if self.flag.load(Ordering::Acquire) {
            return true;
        }
        let mut ancestor = self.parent.as_ref().and_then(Weak::upgrade);
        while let Some(node) = ancestor {
            if node.flag.load(Ordering::Acquire) {
                return true;
            }
            ancestor = node.parent.as_ref().and_then(Weak::upgrade);
        }
        false
    }

    fn register(&self, waker: &Waker) {
        critical_section::with(|cs| {
            let mut list = self.wakers.borrow_ref_mut(cs);
            if let Some(entry) = list.iter_mut().find(|e| e.waker.will_wake(waker)) {
                entry.count += 1;
            } else {
                list.push(Waiter {
                    waker: waker.clone(),
                    count: 1,
                });
            }
        });
    }

    fn unregister(&self, waker: &Waker) {
        let removed = critical_section::with(|cs| {
            let mut list = self.wakers.borrow_ref_mut(cs);
            // cancel() may already have drained this node.
            let index = list.iter().position(|e| e.waker.will_wake(waker))?;
            list[index].count -= 1;
            (list[index].count == 0).then(|| list.swap_remove(index))
        });
        // Dropping a waker can run executor code.
        drop(removed);
    }

    fn wake_all(&self) {
        // Collect under the critical section, wake outside it: waking a
        // task may run arbitrary scheduling code that must not re-enter
        // the critical section.
        let drained =
            critical_section::with(|cs| core::mem::take(&mut *self.wakers.borrow_ref_mut(cs)));
        for entry in drained {
            entry.waker.wake();
        }
    }
}

/// Cooperative cancellation handle (embassy backend).
#[derive(Clone)]
pub struct CancellationToken {
    inner: Arc<TokenInner>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(TokenInner {
                flag: AtomicBool::new(false),
                parent: None,
                wakers: critical_section::Mutex::new(RefCell::new(Vec::new())),
            }),
        }
    }

    /// Cancels this token and every descendant (via the parent-chain check).
    pub fn cancel(&self) {
        self.inner.flag.store(true, Ordering::Release);
        self.inner.wake_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    /// Creates a child linked to this token: cancelling either cancels both.
    pub fn child_token(&self) -> CancellationToken {
        CancellationToken {
            inner: Arc::new(TokenInner {
                flag: AtomicBool::new(false),
                parent: Some(Arc::downgrade(&self.inner)),
                wakers: critical_section::Mutex::new(RefCell::new(Vec::new())),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn waker_count(&self) -> usize {
        critical_section::with(|cs| self.inner.wakers.borrow_ref(cs).len())
    }

    /// Resolves when this token or any ancestor is cancelled.
    pub fn cancelled(&self) -> Cancelled<'_> {
        Cancelled {
            token: self,
            waker: None,
            ancestors: Vec::new(),
        }
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

/// Future returned by [`CancellationToken::cancelled`].
pub struct Cancelled<'a> {
    token: &'a CancellationToken,
    waker: Option<Waker>,
    // A weak parent can disappear before drop. Keep the registered ancestors
    // reachable for cleanup without extending their lifetimes.
    ancestors: Vec<Weak<TokenInner>>,
}

impl Cancelled<'_> {
    fn unregister(&mut self) {
        if let Some(waker) = self.waker.take() {
            self.token.inner.unregister(&waker);
            for ancestor in self.ancestors.drain(..) {
                if let Some(node) = ancestor.upgrade() {
                    node.unregister(&waker);
                }
            }
        }
    }
}

impl Drop for Cancelled<'_> {
    fn drop(&mut self) {
        self.unregister();
    }
}

impl Future for Cancelled<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let inner = &this.token.inner;
        if inner.is_cancelled() {
            this.unregister();
            return Poll::Ready(());
        }
        let waker = cx.waker();
        if this.waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            return Poll::Pending;
        }

        this.unregister();
        this.waker = Some(waker.clone());
        inner.register(waker);
        let mut ancestor = inner.parent.as_ref().and_then(Weak::upgrade);
        while let Some(node) = ancestor {
            node.register(waker);
            this.ancestors.push(Arc::downgrade(&node));
            ancestor = node.parent.as_ref().and_then(Weak::upgrade);
        }

        // cancel() may have drained a node before we registered there.
        if inner.is_cancelled() {
            this.unregister();
            return Poll::Ready(());
        }
        Poll::Pending
    }
}
