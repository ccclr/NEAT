//! Ownership-based lifecycle supervision for long-lived node subsystems.
//!
//! Reusable components expose a dormant configuration whose `spawn` method constructs a
//! [`TaskGroup`](crate::subsys::TaskGroup) and returns a
//! [`SpawnResult`](crate::subsys::SpawnResult) containing the capability handle. After spawning
//! succeeds, the composition root moves the task group into
//! [`Supervisor::register`](crate::subsys::Supervisor::register).
//! [`Supervisor::stop_before`](crate::subsys::Supervisor::stop_before) records lifecycle ordering.
//! Capability flow stays in normal Rust fields and is not coupled to the supervisor graph.
//!
//! Startup remains ordinary imperative code. Register each successfully spawned component
//! immediately, and call [`Supervisor::shutdown`](crate::subsys::Supervisor::shutdown) on a later
//! startup error to unwind everything already registered. Independent startup branches may still
//! be joined explicitly at the composition root, without making subsystem types carry readiness
//! promises.
//!
//! Every graph entry owns one [`TaskGroup`](crate::subsys::TaskGroup), and related workers share
//! clones of it. A task group may create child groups for nested work:
//! parent cancellation propagates to children, while a child may stop independently. At that
//! graph node's turn, its token is cancelled and its whole task-group tree is drained.
//!
//! Shutdown walks the dependency graph in reverse: each node stops after all nodes depending on it
//! have stopped, while independent branches stop concurrently.

use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::SetOnce;
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};

use crate::log::LogClass;

/// Interval at which the supervisor warns about a subsystem that is slow to stop. The supervisor
/// keeps waiting: this is observability, not a deadline.
const SLOW_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Cancellation-and-drain scope for a related task group.
///
/// Clone and share a task group among related workers. Use [`Self::child`] only when a nested group
/// needs an independent shutdown boundary. Use [`Self::spawn_cancellable`] when a leaf worker needs
/// the group's shutdown token, and [`Self::spawn_child`] when one worker needs narrower cancellation
/// while remaining tracked by this group. Runtime state that owns a task group should derive group
/// shutdown from it rather than carrying a parallel group-level cancellation token.
///
/// Dropping the last clone cancels the scope without draining it.
#[derive(Clone)]
pub struct TaskGroup {
    shutdown: CancellationToken,
    tasks: TaskTracker,
    _drop_guard: Arc<DropGuard>,
}

lyquor_primitives::debug_struct_name!(TaskGroup);

impl TaskGroup {
    fn new(shutdown: CancellationToken) -> Self {
        let tasks = TaskTracker::new();
        tasks.spawn(shutdown.clone().cancelled_owned());
        tasks.close();
        let drop_guard = Arc::new(shutdown.clone().drop_guard());
        Self {
            shutdown,
            tasks,
            _drop_guard: drop_guard,
        }
    }

    /// Create a nested task-group scope.
    ///
    /// Parent cancellation reaches the child; child cancellation is local. Parent shutdown waits
    /// for the child to drain.
    pub fn child(&self) -> Self {
        let child = Self::new(self.shutdown.child_token());
        let child_tasks = child.tasks.clone();
        self.tasks.spawn(async move {
            child_tasks.wait().await;
        });
        child
    }

    /// Token cancelled when this task group must stop.
    ///
    /// A child token changes signalling, not task ownership.
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Track one task as part of this group.
    ///
    /// Shutdown waits for all tracked tasks to finish. Worker-owned cleanup should complete inside
    /// the tracked future before it returns.
    ///
    /// Like [`TaskTracker::spawn`], this does not reject inserts after the tracker has been closed.
    /// Runtime request paths that keep a cloned task group should check
    /// [`CancellationToken::is_cancelled`] before spawning new work.
    #[track_caller]
    pub fn spawn<F>(&self, task: F)
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tasks.spawn(task);
    }

    /// Spawn one task that is cancelled with this task group.
    ///
    /// The task receives a clone of this group's shutdown token. Cancelling that token cancels the
    /// entire task group; use [`Self::spawn_child`] when only the spawned task should be cancelled.
    /// The task remains tracked and drained by this group.
    #[track_caller]
    pub fn spawn_cancellable<F, Fut>(&self, run: F)
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        self.spawn(run(self.shutdown.clone()));
    }

    /// Spawn one independently cancellable task owned by this task group.
    ///
    /// The task receives a child token, and the same token is returned to its controller. Cancelling
    /// the child token signals only this task; cancelling the task group also cancels the child token.
    /// The task remains tracked and drained by this group.
    #[must_use = "retain the token to cancel this task independently; use spawn_cancellable otherwise"]
    #[track_caller]
    pub fn spawn_child<F, Fut>(&self, run: F) -> CancellationToken
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let shutdown = self.shutdown.child_token();
        self.spawn(run(shutdown.clone()));
        shutdown
    }

    /// Wait until this task group has been cancelled and all tracked work and children have
    /// drained. This does not request cancellation.
    pub async fn finished(&self) {
        self.tasks.wait().await;
    }

    /// Cancel this task group and wait for all work spawned through it and its children to finish.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        self.finished().await;
    }
}

impl Default for TaskGroup {
    fn default() -> Self {
        Self::new(Default::default())
    }
}

/// Standard result of spawning a reusable component.
///
/// `T` is the component's runtime capability. Components without one use `()`. The default error
/// type is [`anyhow::Error`], while components with a typed error can override `E`. A `spawn`
/// implementation must unwind partial work before returning `Err` because task-group ownership has
/// not yet transferred to [`Supervisor::register`].
pub type SpawnResult<T, E = anyhow::Error> = Result<(T, TaskGroup), E>;

/// Identifier of a subsystem or direct task group in one [`Supervisor`]'s lifecycle graph.
///
/// Ids are plain graph indices scoped to the supervisor that issued them. Mixing ids from separate
/// supervisors is unsupported wiring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubsysId(usize);

struct Entry {
    name: &'static str,
    /// Nodes this entry must stop before.
    deps: Vec<usize>,
    task_group: TaskGroup,
}

/// Owner of the node lifecycle graph.
///
/// Registration retains ownership of each task group until ordered shutdown completes or the
/// supervisor is dropped. [`Self::finished`] observes task-group completion without initiating it.
#[derive(Default)]
pub struct Supervisor {
    entries: Vec<Entry>,
}

lyquor_primitives::debug_struct_name!(Supervisor);

impl Supervisor {
    /// Register one task group in the shutdown graph.
    ///
    /// The component creates the task group and spawns its workers through it. After spawning
    /// succeeds, move the returned task group here. It and all its clones must belong to only one
    /// graph entry.
    pub fn register(&mut self, name: &'static str, task_group: TaskGroup) -> SubsysId {
        let id = SubsysId(self.entries.len());
        self.entries.push(Entry {
            name,
            deps: Vec::new(),
            task_group,
        });
        id
    }

    /// Start and register a composition-local task group.
    ///
    /// `run` is called immediately with the new task group. Its returned future is tracked, receives
    /// the shutdown signal through that group, and is drained during ordered shutdown.
    /// Reusable components should expose a dormant configuration whose `spawn` method returns a
    /// [`SpawnResult`], then use [`Self::register`]. This helper is for composition-local task
    /// groups without a separate capability type.
    pub fn spawn<Fut>(&mut self, name: &'static str, run: impl FnOnce(TaskGroup) -> Fut) -> SubsysId
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        let task_group = TaskGroup::default();
        task_group.spawn(run(task_group.clone()));
        self.register(name, task_group)
    }

    /// Require `first` to stop and drain before `later` begins stopping.
    ///
    /// Use the same primitive for capability dependencies and ordering-only flow constraints. The
    /// graph describes shutdown order only; business handles remain ordinary fields in the
    /// composition root and dormant component configurations.
    ///
    /// # Panics
    /// Panics if either id is out of range for this supervisor or the edge would create a cycle.
    pub fn stop_before(&mut self, first: SubsysId, later: SubsysId) {
        assert!(
            first.0 < self.entries.len() && later.0 < self.entries.len(),
            "stop_before: SubsysId is out of range for this supervisor graph"
        );
        assert_ne!(first, later, "stop_before: a subsystem cannot stop before itself");
        assert!(
            !stops_before(&self.entries, later.0, first.0),
            "stop_before({} before {}) contradicts the existing stop order",
            self.entries[first.0].name,
            self.entries[later.0].name,
        );
        if !self.entries[first.0].deps.contains(&later.0) {
            self.entries[first.0].deps.push(later.0);
        }
    }

    /// Wait until every registered task group has been cancelled and drained.
    ///
    /// This only observes completion; it does not request cancellation or alter shutdown order.
    pub async fn finished(&self) {
        futures::future::join_all(self.entries.iter().map(|entry| entry.task_group.finished())).await;
    }

    /// Stop all entries in reverse dependency layers. Independent branches stop concurrently.
    ///
    /// This consumes the supervisor and is intended to be awaited to completion. It is not a
    /// cancel-safe operation to race in `tokio::select!` and then drop; enforce any process-level
    /// shutdown deadline outside the lifecycle registry.
    pub async fn shutdown(mut self) {
        let started = Instant::now();
        // Empty the supervisor so its Drop safety net does not run after orderly shutdown.
        let entries = std::mem::take(&mut self.entries);

        let mut dependents = vec![Vec::new(); entries.len()];
        for (index, entry) in entries.iter().enumerate() {
            for &dependency in &entry.deps {
                dependents[dependency].push(index);
            }
        }

        let stopped = Arc::new(entries.iter().map(|_| SetOnce::new()).collect::<Vec<_>>());
        let waits = entries.into_iter().enumerate().map(|(index, entry)| {
            let blockers = dependents[index].clone();
            let stopped = stopped.clone();
            async move {
                for blocker in blockers {
                    stopped[blocker].wait().await;
                }
                stop_entry(entry.name, entry.task_group).await;
                let _ = stopped[index].set(());
            }
        });
        futures::future::join_all(waits).await;

        tracing::info!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "all subsystems stopped"
        );
    }
}

/// Safety net for a supervisor dropped without ordered shutdown. Every entry is signalled but not
/// drained; tracked subsystem tasks may continue in the background.
impl Drop for Supervisor {
    fn drop(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        tracing::warn!(
            class = %LogClass::CoreRuntime,
            "supervisor dropped before shutdown completed"
        );
        for entry in &self.entries {
            entry.task_group.shutdown.cancel();
        }
    }
}

async fn stop_entry(name: &'static str, task_group: TaskGroup) {
    let started = Instant::now();
    tracing::debug!(subsystem = name, "stopping subsystem");
    warn_if_slow(name, task_group.shutdown()).await;

    tracing::debug!(
        subsystem = name,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "subsystem stopped"
    );
}

async fn warn_if_slow<T>(name: &'static str, operation: impl Future<Output = T>) -> T {
    let started = Instant::now();
    tokio::pin!(operation);
    loop {
        match tokio::time::timeout(SLOW_WARN_INTERVAL, &mut operation).await {
            Ok(output) => break output,
            Err(_) => tracing::warn!(
                subsystem = name,
                elapsed_ms = started.elapsed().as_millis() as u64,
                class = %LogClass::CoreRuntime,
                "subsystem is taking a long time to stop"
            ),
        }
    }
}

fn stops_before(entries: &[Entry], from: usize, to: usize) -> bool {
    let mut seen = vec![false; entries.len()];
    let mut stack = vec![from];
    while let Some(current) = stack.pop() {
        if current == to {
            return true;
        }
        if std::mem::replace(&mut seen[current], true) {
            continue;
        }
        stack.extend(entries[current].deps.iter().copied());
    }
    false
}
