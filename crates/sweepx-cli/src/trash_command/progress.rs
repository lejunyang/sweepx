//! One coalesced worker observation, separate from reliable per-target results.
use std::cell::RefCell;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use sweepx_core::CancellationToken;

#[derive(Clone)]
pub(crate) struct Snapshot {
    pub(crate) path: String,
    pub(crate) phase: &'static str,
    pub(crate) completed: usize,
    pub(crate) total: usize,
    pub(crate) system_work: Option<(u64, u64)>,
    pub(crate) started: Instant,
}

pub(crate) type Shared = Arc<Mutex<Snapshot>>;
thread_local! {
    static CURRENT: RefCell<Option<(CancellationToken, Shared)>> = const { RefCell::new(None) };
}

pub(crate) fn run<T>(cancel: CancellationToken, progress: Shared, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<(CancellationToken, Shared)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    // This carries state through the synchronous submit seam. Shell callbacks capture their
    // own thread-safe copy. Restore after panic so later tasks cannot inherit this context.
    let _restore = Restore(CURRENT.with(|slot| slot.replace(Some((cancel, progress)))));
    work()
}

pub(crate) fn phase(phase: &'static str) {
    CURRENT.with(|slot| {
        if let Some((_, shared)) = &*slot.borrow()
            && let Ok(mut value) = shared.lock()
        {
            value.phase = phase;
            value.system_work = None;
        }
    });
}

#[cfg(windows)]
pub(crate) fn context() -> Option<(CancellationToken, Shared)> {
    CURRENT.with(|slot| slot.borrow().clone())
}

#[cfg(windows)]
pub(crate) fn system_work(
    context: &Option<(CancellationToken, Shared)>,
    total: u64,
    completed: u64,
) {
    if let Some((_, shared)) = context
        && let Ok(mut value) = shared.lock()
    {
        value.system_work = (total > 0).then_some((completed.min(total), total));
    }
}

#[cfg(windows)]
pub(crate) fn cancelled() -> bool {
    CURRENT.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|(cancel, _)| cancel.is_cancelled())
    })
}

#[cfg(windows)]
pub(crate) fn deleted_objects(count: u64) {
    CURRENT.with(|slot| {
        if let Some((_, shared)) = &*slot.borrow()
            && let Ok(mut value) = shared.lock()
        {
            value.system_work = Some((count, 0));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invocation_context_is_restored_after_panic_without_leaking_cancellation() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let snapshot = Arc::new(Mutex::new(Snapshot {
            path: "fixture".into(),
            phase: "queued",
            completed: 0,
            total: 1,
            system_work: None,
            started: Instant::now(),
        }));
        let result = std::panic::catch_unwind(|| {
            run(cancel, Arc::clone(&snapshot), || {
                phase("validating");
                panic!("fixture panic");
            })
        });
        assert!(result.is_err());
        assert!(CURRENT.with(|slot| slot.borrow().is_none()));
        assert_eq!(snapshot.lock().unwrap().phase, "validating");
    }
}
