use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::{Arc, atomic};
use tokio::sync::Notify;

struct Parked {
    notifier: Arc<Notify>,
}

/// Wait queue used to implement guest atomic wait and notify operations.
pub struct ParkingSpot {
    map: scc::HashMap<usize, VecDeque<Parked>>,
}

impl ParkingSpot {
    /// Create an empty parking spot table.
    pub fn new() -> Self {
        Self {
            map: scc::HashMap::new(),
        }
    }

    /// Park the current task on `ptr` if `var` still equals `exp`.
    pub async fn park(&self, ptr: usize, var: &atomic::AtomicI32, exp: i32) -> bool {
        tracing::trace!(
            parking_spot = format_args!("{self:p}"),
            pointer = ptr,
            variable = format_args!("{var:p}"),
            expected = exp,
            "entering guest atomic park"
        );
        let notifier = Arc::new(Notify::new());
        let succ = Cell::new(true);
        let atomic_wait = move |parked: &mut VecDeque<_>, succ: &Cell<_>, notifier: Arc<Notify>| {
            if var
                .compare_exchange(exp, exp, atomic::Ordering::SeqCst, atomic::Ordering::SeqCst)
                .is_ok()
            {
                parked.push_back(Parked { notifier });
            } else {
                succ.set(false);
            }
        };

        self.map
            .entry_sync(ptr)
            .and_modify(|parked| {
                atomic_wait(&mut *parked, &succ, notifier.clone());
            })
            .or_insert_with(|| {
                let mut q = VecDeque::new();
                atomic_wait(&mut q, &succ, notifier.clone());
                q
            });

        let output = if succ.get() {
            notifier.notified().await;
            true
        } else {
            tracing::trace!(
                parking_spot = format_args!("{self:p}"),
                pointer = ptr,
                variable = format_args!("{var:p}"),
                expected = exp,
                observed = var.load(atomic::Ordering::SeqCst),
                "guest atomic park value mismatched"
            );
            false
        };
        tracing::trace!(
            parking_spot = format_args!("{self:p}"),
            pointer = ptr,
            variable = format_args!("{var:p}"),
            expected = exp,
            output,
            "leaving guest atomic park"
        );
        output
    }

    /// Wake up to `n` parked tasks waiting on `ptr`.
    pub fn unpark(&self, ptr: usize, n: usize) -> usize {
        let mut woken = 0;
        let _ = self.map.entry_sync(ptr).and_modify(|q| {
            for _ in 0..n {
                match q.pop_front() {
                    Some(parked) => {
                        parked.notifier.notify_one();
                        woken += 1;
                    }
                    None => break,
                }
            }
        });
        woken
    }
}
