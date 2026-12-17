use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::lvm::{Instance, Trigger};
use lyquor_api::{call::CallParams, log::LogClass};
use lyquor_primitives::{Address, LyquidNumber, TriggerMode};
use tokio::sync::{SetOnce, mpsc};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use lyquor_api::subsys::TaskGroup;

const CMD_CAPACITY: usize = 64;
const DONE_CAPACITY: usize = 64;

#[derive(Eq, PartialOrd, Ord, Hash, PartialEq, Debug, Clone)]
struct FuncID {
    group: Arc<str>,
    method: Arc<str>,
}

impl fmt::Display for FuncID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "Func(group={}, method={})", self.group, self.method)
    }
}

#[derive(Debug, Clone)]
struct Call {
    group: Arc<str>,
    method: Arc<str>,
    input: Option<Vec<u8>>,
    version: Option<LyquidNumber>,
}

#[derive(Debug, Clone)]
enum TimerSpec {
    Once {
        call: Call,
        at: Instant,
    },
    Recurrent {
        call: Call,
        start: Instant,
        interval: Duration,
    },
}

#[derive(Debug)]
struct TimerEntry {
    cancel: CancellationToken,
    pending: Option<TimerSpec>,
}

#[derive(Debug)]
struct PostCommitMetadata {
    input: Option<Vec<u8>>,
}

#[derive(Debug)]
struct DoneMessage {
    key: FuncID,
}

enum Command {
    ActivatePostCommit { committed_version: LyquidNumber },
    ClearPostCommit,
}

/// Cloneable handle for post-commit trigger control messages.
#[derive(Clone)]
pub struct TriggerHandle {
    cmd_tx: mpsc::Sender<Command>,
}

impl TriggerHandle {
    /// Activate post-commit triggers after a committed Lyquid version.
    pub fn activate_post_commit(&self, committed_version: LyquidNumber) {
        self.try_send(
            Command::ActivatePostCommit { committed_version },
            "post-commit activation",
        );
    }

    /// Clear pending post-commit trigger state.
    pub fn clear_post_commit(&self) {
        self.try_send(Command::ClearPostCommit, "clear-post-commit command");
    }

    fn try_send(&self, cmd: Command, label: &str) {
        match self.cmd_tx.try_send(cmd) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(
                    command = label,
                    class = %LogClass::CoreRuntime,
                    "dropping command because trigger queue is full"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::debug!(command = label, "dropping command because trigger queue is closed");
            }
        }
    }
}

/// Runtime manager for Lyquid-triggered function execution.
pub struct TriggerManager {
    trigger_tx: mpsc::Sender<Trigger>,
    handle: TriggerHandle,
    instance: Arc<SetOnce<Instance>>,
}

impl TriggerManager {
    /// Create an empty trigger manager.
    pub fn new(parent_task_group: &TaskGroup) -> Self {
        let (trigger_tx, trigger_rx) = mpsc::channel(CMD_CAPACITY);
        let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CAPACITY);
        let (done_tx, done_rx) = mpsc::channel(DONE_CAPACITY);
        let instance = Arc::new(SetOnce::new());

        let task_group = parent_task_group.child();

        let worker = TriggerWorker::new(
            trigger_rx,
            cmd_rx,
            done_tx,
            done_rx,
            instance.clone(),
            task_group.clone(),
        );
        task_group.spawn(worker.run());

        Self {
            trigger_tx,
            handle: TriggerHandle { cmd_tx },
            instance,
        }
    }

    /// Return the sender used by VM host APIs to register or stop triggers.
    pub fn trigger_sender(&self) -> mpsc::Sender<Trigger> {
        self.trigger_tx.clone()
    }

    /// Return a cloneable trigger control handle.
    pub fn handle(&self) -> TriggerHandle {
        self.handle.clone()
    }

    /// Bind the VM instance that trigger executions should call.
    pub fn bind_instance(&self, instance: Instance) {
        if self.instance.set(instance).is_err() {
            tracing::error!(
                class = %LogClass::CoreInvariant,
                "trigger instance already bound"
            );
        }
    }
}

struct TriggerWorker {
    trigger_rx: mpsc::Receiver<Trigger>,
    cmd_rx: mpsc::Receiver<Command>,
    done_tx: mpsc::Sender<DoneMessage>,
    done_rx: mpsc::Receiver<DoneMessage>,
    instance: Arc<SetOnce<Instance>>,
    task_group: TaskGroup,

    timers: HashMap<FuncID, TimerEntry>,
    post_commit: HashMap<FuncID, PostCommitMetadata>,
}

impl TriggerWorker {
    fn new(
        trigger_rx: mpsc::Receiver<Trigger>, cmd_rx: mpsc::Receiver<Command>, done_tx: mpsc::Sender<DoneMessage>,
        done_rx: mpsc::Receiver<DoneMessage>, instance: Arc<SetOnce<Instance>>, task_group: TaskGroup,
    ) -> Self {
        Self {
            trigger_rx,
            cmd_rx,
            done_tx,
            done_rx,
            instance,
            task_group,
            timers: HashMap::new(),
            post_commit: HashMap::new(),
        }
    }

    async fn run(mut self) {
        while self.run_once().await {}

        self.shutdown_now();
    }

    async fn run_once(&mut self) -> bool {
        tokio::select! {
            biased;
            _ = self.task_group.shutdown_token().cancelled() => return false,
            Some(msg) = self.trigger_rx.recv() => self.handle_trigger(msg),
            Some(done) = self.done_rx.recv() => self.handle_done(done),
            Some(cmd) = self.cmd_rx.recv() => self.handle_command(cmd),
            else => return false,
        }
        true
    }

    fn shutdown_now(&mut self) {
        self.timers.clear();
        self.post_commit.clear();
        self.task_group.shutdown_token().cancel();
    }

    fn handle_command(&mut self, cmd: Command) {
        while let Ok(msg) = self.trigger_rx.try_recv() {
            self.handle_trigger(msg);
        }
        match cmd {
            Command::ActivatePostCommit { committed_version } => self.activate_post_commit(committed_version),
            Command::ClearPostCommit => self.post_commit.clear(),
        }
    }

    fn handle_trigger(&mut self, msg: Trigger) {
        let key = FuncID {
            group: Arc::from(msg.group.as_str()),
            method: Arc::from(msg.method.as_str()),
        };

        match msg.mode {
            TriggerMode::Stop => self.stop_key(&key),
            TriggerMode::Commit => self.register_commit(key, msg),
            TriggerMode::Once(delay_ms) => {
                let spec = TimerSpec::Once {
                    // execute with the version at trigger registration time.
                    call: call_from_trigger(&key, &msg, Some(msg.version)),
                    at: Instant::now() + Duration::from_millis(delay_ms),
                };
                self.register_timer(key, spec);
            }
            TriggerMode::Recurrent(interval_ms) => {
                if interval_ms == 0 {
                    return;
                }
                let spec = TimerSpec::Recurrent {
                    // execute with the latest version at execution time.
                    call: call_from_trigger(&key, &msg, None),
                    start: Instant::now(),
                    interval: Duration::from_millis(interval_ms),
                };
                self.register_timer(key, spec);
            }
        }
    }

    fn register_timer(&mut self, key: FuncID, spec: TimerSpec) {
        tracing::debug!(group = %key.group, method = %key.method, "registered timer trigger");
        if let Some(entry) = self.timers.get_mut(&key) {
            entry.pending = Some(spec);
            entry.cancel.cancel();
            return;
        }

        self.spawn_timer_task(key, spec);
    }

    fn register_commit(&mut self, key: FuncID, msg: Trigger) {
        tracing::debug!(group = %key.group, method = %key.method, "registered post-commit trigger");
        self.post_commit.insert(
            key,
            PostCommitMetadata {
                input: if msg.input.is_empty() { None } else { Some(msg.input) },
            },
        );
    }

    fn stop_key(&mut self, key: &FuncID) {
        let mut found = self.post_commit.remove(key).is_some();

        if let Some(entry) = self.timers.get_mut(key) {
            entry.pending = None;
            entry.cancel.cancel();
            found = true;
            tracing::debug!(group = %key.group, method = %key.method, "stopping trigger task");
        }

        if !found {
            tracing::info!(
                group = %key.group,
                method = %key.method,
                class = %LogClass::Guest,
                "trigger stop target not found"
            );
        }
    }

    fn spawn_timer_task(&mut self, key: FuncID, spec: TimerSpec) {
        let instance = self
            .instance
            .get()
            .cloned()
            .expect("Trigger instance must be bound before scheduling triggers.");

        let done_tx = self.done_tx.clone();
        let task_key = key.clone();

        let cancel = self.task_group.spawn_child(|task_cancel| async move {
            tracing::debug!(group = %task_key.group, method = %task_key.method, "starting trigger task");
            match spec {
                TimerSpec::Once { call, at } => {
                    run_once_timer_task(task_key.clone(), call, at, instance, task_cancel).await;
                }
                TimerSpec::Recurrent { call, start, interval } => {
                    run_recurrent_timer_task(task_key.clone(), call, start, interval, instance, task_cancel).await;
                }
            }
            tracing::debug!(group = %task_key.group, method = %task_key.method, "trigger task exited");
            let _ = done_tx.send(DoneMessage { key: task_key }).await;
        });

        self.timers.insert(key, TimerEntry { cancel, pending: None });
    }

    fn handle_done(&mut self, done: DoneMessage) {
        let Some(mut entry) = self.timers.remove(&done.key) else {
            return;
        };
        if let Some(spec) = entry.pending.take() {
            self.spawn_timer_task(done.key, spec);
        }
    }

    fn activate_post_commit(&mut self, committed_version: LyquidNumber) {
        let instance = self
            .instance
            .get()
            .cloned()
            .expect("Trigger instance must be bound before activating post-commit triggers.");

        for (key, pending) in std::mem::take(&mut self.post_commit) {
            tracing::debug!(
                version = %committed_version,
                group = %key.group,
                method = %key.method,
                "activating post-commit trigger"
            );
            let call = Call {
                group: key.group.clone(),
                method: key.method.clone(),
                input: pending.input,
                version: Some(committed_version),
            };
            let run_instance = instance.clone();
            self.task_group.spawn(async move {
                let _ = create_func_run(run_instance, &key, &call).await;
            });
        }
    }
}

/// Build the executable call metadata for a queued trigger.
///
/// The `version` parameter controls the network-state snapshot used when the
/// trigger eventually runs:
/// - `Some(number)` executes against that exact Lyquid version. Use this for
///   snapshot-sensitive triggers such as `Commit`, or for delayed work that
///   must observe the state visible when the trigger was registered.
/// - `None` resolves `instance.latest_number()` at execution time. Use this for
///   recurring/background jobs that should observe current state on every run.
fn call_from_trigger(key: &FuncID, msg: &Trigger, version: Option<LyquidNumber>) -> Call {
    Call {
        group: key.group.clone(),
        method: key.method.clone(),
        input: if msg.input.is_empty() {
            None
        } else {
            Some(msg.input.clone())
        },
        version,
    }
}

async fn run_once_timer_task(key: FuncID, call: Call, at: Instant, instance: Instance, cancel: CancellationToken) {
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = tokio::time::sleep_until(at) => {
            create_func_run(instance, &key, &call).await;
        }
    }
}

async fn run_recurrent_timer_task(
    key: FuncID, call: Call, start: Instant, interval: Duration, instance: Instance, cancel: CancellationToken,
) {
    let mut ticker = tokio::time::interval_at(start, interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                create_func_run(instance.clone(), &key, &call).await;
            }
        }
    }
}

fn create_func_run(
    instance: Instance, key: &FuncID, call_info: &Call,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let span = tracing::info_span!("trigger_run", lyquid_id = %instance.id()).or_current();
    let key = key.clone();
    let group = call_info.group.clone();
    let method = call_info.method.clone();
    let version = call_info.version;
    let input = call_info
        .input
        .clone()
        .unwrap_or_else(|| lyquor_primitives::encode_by_fields!());

    async move {
        tracing::debug!(group = %key.group, method = %key.method, "executing trigger");
        let version = match version {
            Some(version) => version,
            None => instance.latest_number().await,
        };
        let call = {
            // NOTE: use `()` here as a trick to prevent postcard from parsing the type inside Ok().
            instance
                .call_instance_func_decoded::<()>(
                    version,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .group(group.to_string())
                        .method(method.to_string())
                        .input(input.into())
                        .build(),
                    lyquor_vm::scheduler::RunOptions::new(lyquor_vm::scheduler::RunSource::Trigger),
                )
                .await
        };
        if let Err(e) = call.await {
            tracing::debug!(group = %key.group, method = %key.method, error = ?e, "trigger execution failed");
        } else {
            tracing::debug!(group = %key.group, method = %key.method, "trigger execution completed");
        }
    }
    .instrument(span)
}
