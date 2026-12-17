use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use lyquor_api::log::LogClass;
use lyquor_primitives::B256;
use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::oneshot;
use tracing::Instrument as _;

// TODO: Turn this into a trait, so vm crate doesn't have to know all sources's names.
/// Source tag used in scheduler errors and telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RunSource {
    /// External instance function call.
    #[default]
    InstanceCall,
    /// Bartender-hosted service callback.
    Bartender,
    /// Trigger execution.
    Trigger,
    /// UPC prepare step.
    UpcPrepare,
    /// UPC request step.
    UpcRequest,
    /// UPC response step.
    UpcResponse,
    /// Lyquid image update execution.
    ImageUpdate,
    /// Sequencer-driven network call.
    SequencedCall,
    /// Uncategorized scheduler run.
    Other,
}

tokio::task_local! {
    /// Absolute UTC deadline and message ID for the opt-in certification RPC.
    pub static CERTIFICATION_LEASE: (u64, B256);
}

tokio::task_local! {
    pub static VOTE_PROFILE: (String, Instant);
}

pub fn vote_stage(stage: &'static str) {
    let _ = VOTE_PROFILE.try_with(|(id, start)| {
        tracing::info!(id=%id, stage, elapsed_us=start.elapsed().as_micros() as u64, "validator profile");
    });
}

/// Options that control one scheduled VM run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunOptions {
    /// Optional hard timeout for the run task.
    pub timeout: Option<Duration>,
    /// Source tag used for diagnostics and counters.
    pub source: RunSource,
    /// Optional request ID for W1 queue timing.
    pub trace_id: Option<B256>,
}

impl RunOptions {
    /// Create run options for a source without a hard timeout.
    #[inline]
    pub fn new(source: RunSource) -> Self {
        Self {
            source,
            ..Default::default()
        }
    }

    /// Add a hard timeout to the scheduled run.
    #[inline]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

/// Result of requesting exclusive access for an instance-state flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushDecision {
    /// The flush acquired exclusivity and should proceed immediately.
    StartedNow,
    /// The flush was marked waiting because runs are still in flight.
    DeferredBusy { inflight_runs: usize },
    /// Another flush is already active.
    AlreadyActive,
}

/// Errors returned by scheduled VM run execution.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Run timed out after {timeout:?} (source={run_source:?}, run_id={run_id}).")]
    RunTimeout {
        timeout: Duration,
        run_source: RunSource,
        run_id: u64,
    },
    #[error("Run task failed (source={run_source:?}, run_id={run_id}, reason={reason}).")]
    RunDropped {
        run_source: RunSource,
        run_id: u64,
        reason: String,
    },
}

/// Point-in-time scheduler state and telemetry counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct Snapshot {
    /// Number of currently executing runs.
    pub inflight_runs: usize,
    /// Number of runs waiting for an active flush to finish.
    pub pending_runs: usize,
    /// Whether a flush has been requested but has not started yet.
    pub flush_waiting: bool,
    /// Whether a flush currently has exclusive access.
    pub flush_active: bool,
    /// Total submitted run count.
    pub runs_submitted: u64,
    /// Total started run count.
    pub runs_started: u64,
    /// Total finished run count.
    pub runs_finished: u64,
    /// Total runs that hit a hard timeout.
    pub run_timeouts: u64,
    /// Total flush requests.
    pub flush_requested: u64,
    /// Total flushes that started immediately.
    pub flush_started: u64,
    /// Total flushes deferred because runs were active.
    pub flush_deferred: u64,
    /// Total flush requests made while another flush was active.
    pub flush_already_active: u64,
}

#[derive(Default)]
struct State {
    // Guarded by `SchedulerInner::state`. This is the exclusivity gate:
    // flush can start only when this is 0, and runs can start only when
    // `flush_active` is false.
    inflight_runs: usize,
    // Waiters registered while flush is active. We use explicit channels
    // instead of broadcast-style wakeups to avoid missed-wake races.
    pending_runs: Vec<oneshot::Sender<()>>,
    flush_waiting: bool,
    flush_active: bool,
}

#[derive(Default)]
struct Counters {
    runs_submitted: AtomicU64,
    runs_started: AtomicU64,
    runs_finished: AtomicU64,
    run_timeouts: AtomicU64,
    flush_requested: AtomicU64,
    flush_started: AtomicU64,
    flush_deferred: AtomicU64,
    flush_already_active: AtomicU64,
}

struct SchedulerInner {
    state: Mutex<State>,
    // Telemetry only; all counters intentionally use Relaxed ordering.
    counters: Counters,
}

impl Default for SchedulerInner {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::default()),
            counters: Counters::default(),
        }
    }
}

/// Coordinates VM runs with exclusive instance-state flushes.
#[derive(Clone)]
pub struct Scheduler {
    inner: Arc<SchedulerInner>,
    runtime: tokio::runtime::Handle,
}

/// JoinHandle wrapper that aborts the run task if `submit_run` is dropped before completion.
///
/// This keeps cancellation semantics closer to the pre-scheduler direct-await path in main branch:
/// dropping the caller should stop the in-flight run instead of silently detaching it.
struct AbortOnDropJoinHandle<O> {
    handle: tokio::task::JoinHandle<O>,
}

impl<O> AbortOnDropJoinHandle<O> {
    #[inline]
    fn new(handle: tokio::task::JoinHandle<O>) -> Self {
        Self { handle }
    }

    #[inline]
    async fn join(&mut self) -> Result<O, tokio::task::JoinError> {
        (&mut self.handle).await
    }

    #[inline]
    fn abort(&self) {
        self.handle.abort();
    }
}

impl<O> Drop for AbortOnDropJoinHandle<O> {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct RunPermit {
    scheduler: Scheduler,
}

impl Drop for RunPermit {
    fn drop(&mut self) {
        self.scheduler.release_run_permit();
    }
}

impl Scheduler {
    /// Create a scheduler that spawns VM runs on the supplied Tokio runtime.
    #[inline]
    pub fn new(runtime: tokio::runtime::Handle) -> Self {
        Self {
            inner: Arc::new(SchedulerInner::default()),
            runtime,
        }
    }

    /// Request a flush attempt.
    ///
    /// - `flush_waiting` is always set on request.
    /// - A flush starts immediately only when no run is in-flight.
    /// - While busy, flush is deferred without blocking new runs.
    pub fn request_flush(&self) -> FlushDecision {
        self.inner.counters.flush_requested.fetch_add(1, Ordering::Relaxed);
        let mut state = self.inner.state.lock();
        // This lock is the synchronization boundary between run start/finish and
        // flush start. We do not rely on atomics for run-vs-flush visibility.
        state.flush_waiting = true;
        if state.flush_active {
            self.inner.counters.flush_already_active.fetch_add(1, Ordering::Relaxed);
            FlushDecision::AlreadyActive
        } else if state.inflight_runs > 0 {
            self.inner.counters.flush_deferred.fetch_add(1, Ordering::Relaxed);
            FlushDecision::DeferredBusy {
                inflight_runs: state.inflight_runs,
            }
        } else {
            state.flush_waiting = false;
            state.flush_active = true;
            self.inner.counters.flush_started.fetch_add(1, Ordering::Relaxed);
            FlushDecision::StartedNow
        }
    }

    /// Mark the active flush as completed and release all pending runs.
    pub fn finish_flush(&self) {
        let pending = {
            let mut state = self.inner.state.lock();
            if !state.flush_active {
                return;
            }
            state.flush_active = false;
            std::mem::take(&mut state.pending_runs)
        };
        for waiter in pending {
            let _ = waiter.send(());
        }
    }

    /// Capture the current scheduler counters and queue state.
    #[inline]
    pub fn snapshot(&self) -> Snapshot {
        let state = self.inner.state.lock();
        Snapshot {
            inflight_runs: state.inflight_runs,
            pending_runs: state.pending_runs.len(),
            flush_waiting: state.flush_waiting,
            flush_active: state.flush_active,
            runs_submitted: self.inner.counters.runs_submitted.load(Ordering::Relaxed),
            runs_started: self.inner.counters.runs_started.load(Ordering::Relaxed),
            runs_finished: self.inner.counters.runs_finished.load(Ordering::Relaxed),
            run_timeouts: self.inner.counters.run_timeouts.load(Ordering::Relaxed),
            flush_requested: self.inner.counters.flush_requested.load(Ordering::Relaxed),
            flush_started: self.inner.counters.flush_started.load(Ordering::Relaxed),
            flush_deferred: self.inner.counters.flush_deferred.load(Ordering::Relaxed),
            flush_already_active: self.inner.counters.flush_already_active.load(Ordering::Relaxed),
        }
    }

    /// Submit one VM run, waiting for any active flush and then executing it on the runtime.
    pub async fn submit_run<O, F>(&self, options: RunOptions, op: F) -> Result<O, Error>
    where
        O: Send + 'static,
        F: Future<Output = O> + Send + 'static,
    {
        let run_id = self.inner.counters.runs_submitted.fetch_add(1, Ordering::Relaxed) + 1;
        let waiting = options.trace_id.map(|_| Instant::now());
        vote_stage("permit_requested");
        let permit = self.acquire_run_permit().await;
        vote_stage("permit_acquired");
        let vote_profile = VOTE_PROFILE.try_with(Clone::clone).ok();
        let scheduled = waiting.map(|start| (start.elapsed(), Instant::now()));
        let trace_id = options.trace_id;
        let lease = CERTIFICATION_LEASE.try_with(|lease| *lease).ok();
        // `or_current()` keeps the submitter's cause span attached across the spawn even when
        // the debug-level work span itself is disabled by the filter.
        let span = tracing::debug_span!("vm_run", run_id, run_source = ?options.source).or_current();
        let mut task = AbortOnDropJoinHandle::new(
            self.runtime.spawn(
                async move {
                    let _permit = permit;
                    if let Some((trace_id, (permit_wait, spawned))) = trace_id.zip(scheduled) {
                        tracing::debug!(target: "neat_w1", %trace_id, phase = "vm_started",
                            permit_wait_us = permit_wait.as_micros() as u64,
                            runtime_wait_us = spawned.elapsed().as_micros() as u64);
                    }
                    if matches!(options.source, RunSource::UpcResponse)
                        && let Some((message, (permit_wait, spawned))) = trace_id.zip(scheduled) {
                            tracing::info!(%message, run_id, permit_us=permit_wait.as_micros() as u64,
                                dispatch_us=spawned.elapsed().as_micros() as u64, "NEAT vote VM admitted");
                            let started = Instant::now();
                            let output = op.await;
                            tracing::info!(%message, run_id, execution_us=started.elapsed().as_micros() as u64, "NEAT vote VM returned");
                            return output;
                        }
                    if let Some(profile) = vote_profile {
                        return VOTE_PROFILE.scope(profile, async move {
                            vote_stage("vm_started");
                            match lease {
                                Some(lease) => CERTIFICATION_LEASE.scope(lease, op).await,
                                None => op.await,
                            }
                        }).await;
                    }
                    match lease {
                        Some(lease) => CERTIFICATION_LEASE.scope(lease, op).await,
                        None => op.await,
                    }
                }
                .instrument(span),
            ),
        );
        let dropped = |e| {
            let error = Error::RunDropped {
                run_source: options.source,
                run_id,
                reason: join_error_reason(e),
            };
            tracing::warn!(
                run_id,
                run_source = ?options.source,
                class = %LogClass::CoreRuntime,
                error = ?error,
                "VM run task dropped"
            );
            error
        };

        match options.timeout {
            None => task.join().await.map_err(dropped),
            Some(timeout) => match tokio::time::timeout(timeout, task.join()).await {
                Ok(output) => output.map_err(dropped),
                Err(_) => {
                    self.inner.counters.run_timeouts.fetch_add(1, Ordering::Relaxed);
                    // Timeout is always hard-cancel for liveness.
                    task.abort();
                    let _ = task.join().await;
                    let error = Error::RunTimeout {
                        timeout,
                        run_source: options.source,
                        run_id,
                    };
                    tracing::warn!(
                        run_id,
                        run_source = ?options.source,
                        timeout_ms = timeout.as_millis() as u64,
                        class = %LogClass::Guest,
                        error = ?error,
                        "VM run timed out"
                    );
                    Err(error)
                }
            },
        }
    }

    async fn acquire_run_permit(&self) -> RunPermit {
        loop {
            let waiter = {
                let mut state = self.inner.state.lock();
                if state.flush_active {
                    // Register under lock so `finish_flush` cannot miss this waiter.
                    let (tx, rx) = oneshot::channel();
                    state.pending_runs.push(tx);
                    Some(rx)
                } else {
                    state.inflight_runs += 1;
                    self.inner.counters.runs_started.fetch_add(1, Ordering::Relaxed);
                    None
                }
            };

            if let Some(waiter) = waiter {
                let _ = waiter.await;
                continue;
            }

            return RunPermit {
                scheduler: self.clone(),
            };
        }
    }

    fn release_run_permit(&self) {
        let mut state = self.inner.state.lock();
        if state.inflight_runs > 0 {
            state.inflight_runs -= 1;
        }
        drop(state);
        self.inner.counters.runs_finished.fetch_add(1, Ordering::Relaxed);
    }
}

fn join_error_reason(err: tokio::task::JoinError) -> String {
    if err.is_cancelled() {
        return "cancelled".to_string();
    }
    if err.is_panic() {
        if let Ok(payload) = err.try_into_panic() {
            if let Some(msg) = payload.downcast_ref::<&str>() {
                return format!("panic: {msg}");
            }
            if let Some(msg) = payload.downcast_ref::<String>() {
                return format!("panic: {msg}");
            }
            return "panic: non-string payload".to_string();
        }
        return "panic".to_string();
    }
    err.to_string()
}
