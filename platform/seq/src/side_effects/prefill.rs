use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use lyquor_api::{anyhow, log::LogClass};
use lyquor_primitives::{ChainPos, LyquidID};
use tokio::sync::{mpsc, oneshot, watch};

use crate::{CallOrderKey, InboundInterCall};

use super::store::{CallEventOutput, InterCallOutputKey, SideEffectStore, SideEffectStoreError};

/// Batch of inbound inter-call records returned by a prefill source.
#[derive(Debug, Default)]
pub struct PrefillInboundBatch {
    pub calls: Vec<InboundInterCall>,
    /// True if source confirms there are no more calls in requested range.
    pub exhausted: bool,
}

/// Source used by selective hosting to prefill inbound calls and resolve remote outputs.
#[async_trait]
pub trait SideEffectPrefillSource: Send + Sync {
    /// Fetch calls whose order keys are at or after `from_inclusive` and whose positions are before
    /// `until_exclusive`.
    async fn fetch_inbound_for_lyquid(
        &self, _lyquid: LyquidID, _from_inclusive: Option<CallOrderKey>, _until_exclusive: ChainPos, _limit: usize,
    ) -> Result<PrefillInboundBatch, anyhow::Error> {
        Ok(PrefillInboundBatch {
            calls: Vec::new(),
            exhausted: true,
        })
    }

    async fn resolve_call_output(&self, key: InterCallOutputKey) -> Result<Option<CallEventOutput>, anyhow::Error>;
}

/// Runtime limits and retry timings for the side-effect prefill worker.
#[derive(Clone, Debug)]
pub struct PrefillWorkerConfig {
    pub fetch_batch_size: usize,
    pub fetch_timeout: Duration,
    pub fetch_retry_delay: Duration,
    pub resolve_timeout: Duration,
}

impl Default for PrefillWorkerConfig {
    fn default() -> Self {
        Self {
            fetch_batch_size: 256,
            fetch_timeout: Duration::from_secs(2),
            fetch_retry_delay: Duration::from_millis(300),
            resolve_timeout: Duration::from_secs(2),
        }
    }
}

/// Snapshot supplied to FCO when prefill has caught up to an advance frontier.
#[derive(Debug)]
pub(crate) struct PrefilledAdvanceSnapshot {
    pub ready_until: ChainPos,
    pub inbound_calls: Vec<crate::InboundInterCall>,
}

/// Subscription that wakes FCO when prefill progress may unblock advance.
pub(crate) struct PrefillAdvanceSubscription {
    rx: watch::Receiver<u64>,
}

impl PrefillAdvanceSubscription {
    /// Wait for the next prefill progress notification.
    pub(crate) async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.rx.changed().await?;
        self.rx.borrow_and_update();
        Ok(())
    }
}

type ResolveWaiter = oneshot::Sender<Result<Option<CallEventOutput>, String>>;

const PREFILL_WORKER_CHANNEL_CAPACITY: usize = 128;

#[derive(Debug)]
enum Command {
    ApplyHostedSet {
        hosted_lyquids: Vec<LyquidID>,
        until_exclusive: ChainPos,
        reply: oneshot::Sender<Result<(), String>>,
    },
    PrepareAdvance {
        hosted_lyquids: Vec<(LyquidID, ChainPos)>,
        until_exclusive: ChainPos,
        reply: oneshot::Sender<Result<PrefilledAdvanceSnapshot, String>>,
    },
    ResolveCallOutput {
        key: InterCallOutputKey,
        reply: ResolveWaiter,
    },
    ResolveCallOutputResult {
        key: InterCallOutputKey,
        result: Result<Option<CallEventOutput>, String>,
    },
    Pump,
    PumpResult {
        inbound_result: Result<PrefillInboundBatch, String>,
        lyquid: LyquidID,
        from_inclusive: Option<CallOrderKey>,
        until: ChainPos,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Command handle for the side-effect prefill worker.
#[derive(Clone)]
pub struct SideEffectPrefillHandle {
    tx: mpsc::Sender<Command>,
    advance_updates: watch::Receiver<u64>,
}

impl SideEffectPrefillHandle {
    /// Spawn a prefill worker backed by the supplied source and durable side-effect store.
    pub fn spawn(
        source: Arc<dyn SideEffectPrefillSource>, side_effect_store: Arc<SideEffectStore>, config: PrefillWorkerConfig,
    ) -> Self {
        let (tx, rx) = mpsc::channel(PREFILL_WORKER_CHANNEL_CAPACITY);
        let (advance_tx, advance_rx) = watch::channel(0);
        let worker = SideEffectPrefillWorker::new(source, side_effect_store, config, advance_tx);
        let worker_tx = tx.downgrade();
        tokio::spawn(async move {
            worker.run(rx, worker_tx).await;
        });
        Self {
            tx,
            advance_updates: advance_rx,
        }
    }

    /// Update the hosted Lyquid set and catch-up frontier.
    pub async fn apply_hosted_set(
        &self, hosted_lyquids: Vec<LyquidID>, until_exclusive: ChainPos,
    ) -> Result<(), anyhow::Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::ApplyHostedSet {
                hosted_lyquids,
                until_exclusive,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("prefill worker is unavailable"))?;
        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(anyhow::anyhow!(err)),
            Err(_) => Err(anyhow::anyhow!("prefill worker dropped apply_hosted_set response")),
        }
    }

    /// Prepare an FCO advance by fetching inbound calls up to the requested frontier.
    pub(crate) async fn prepare_advance(
        &self, hosted_lyquids: Vec<(LyquidID, ChainPos)>, until_exclusive: ChainPos,
    ) -> Result<PrefilledAdvanceSnapshot, anyhow::Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::PrepareAdvance {
                hosted_lyquids,
                until_exclusive,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("prefill worker is unavailable during advance preparation"))?;

        match reply_rx.await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(err)) => Err(anyhow::anyhow!(err)),
            Err(_) => Err(anyhow::anyhow!("prefill worker dropped advance preparation response")),
        }
    }

    /// Subscribe to progress notifications that may unblock FCO advance.
    pub(crate) fn subscribe_advance(&self) -> PrefillAdvanceSubscription {
        PrefillAdvanceSubscription {
            rx: self.advance_updates.clone(),
        }
    }

    /// Resolve an inter-call output through the prefill source.
    pub async fn resolve_call_output(&self, key: InterCallOutputKey) -> Result<Option<CallEventOutput>, anyhow::Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::ResolveCallOutput { key, reply: reply_tx })
            .await
            .map_err(|_| anyhow::anyhow!("prefill worker is unavailable"))?;

        match reply_rx.await {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(err)) => Err(anyhow::anyhow!(err)),
            Err(_) => Err(anyhow::anyhow!("prefill worker dropped resolve response")),
        }
    }

    /// Stop the prefill worker and wait for its shutdown acknowledgement.
    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(Command::Shutdown { reply: reply_tx }).await.is_ok() {
            let _ = reply_rx.await;
        }
    }
}

/// Prefill algorithm, high level:
///   1. Accept current target `(lyquid, until)` frontiers.
///   2. Pump remote source by cursor windows and ingest inbound calls for hosted lyquids.
///   3. Persist accepted inbound calls into the local durable store.
///   4. Advance per-lyquid cursors only over calls that were durably handled, or to the target
///      frontier when the source reports the range as exhausted.
///   5. Serve call-output reads lazily through remote/source resolve with concurrent singleflight;
///      resolved outputs are not batch-prefilled, cached, or written into the local store.
struct SideEffectPrefillWorker {
    /// Upstream source (local/remote/archive) used for fetch and resolve.
    source: Arc<dyn SideEffectPrefillSource>,
    /// Durable side-effect store used as the local ground truth.
    side_effect_store: Arc<SideEffectStore>,
    /// Tunable limits/timeouts for fetch and resolve.
    config: PrefillWorkerConfig,

    /// Requested catch-up targets per lyquid (`until` is exclusive).
    targets: BTreeMap<LyquidID, ChainPos>,
    /// True while one pump fetch is in-flight.
    fetching: bool,

    /// Waiters to coalesce concurrent resolves for the same key.
    resolve_inflight: HashMap<InterCallOutputKey, Vec<ResolveWaiter>>,
    /// Inclusive key of the next inbound call that may not have been stored yet.
    /// An exhausted range ending before `pos` is represented by `(pos, 0)`.
    inbound_cursor_by_lyquid: HashMap<LyquidID, CallOrderKey>,
    /// Monotonic notification counter for prefill progress that may unblock FCO advance.
    advance_updates: watch::Sender<u64>,
}

impl SideEffectPrefillWorker {
    fn new(
        source: Arc<dyn SideEffectPrefillSource>, side_effect_store: Arc<SideEffectStore>, config: PrefillWorkerConfig,
        advance_updates: watch::Sender<u64>,
    ) -> Self {
        Self {
            source,
            side_effect_store,
            config,
            targets: BTreeMap::new(),
            fetching: false,
            resolve_inflight: HashMap::new(),
            inbound_cursor_by_lyquid: HashMap::new(),
            advance_updates,
        }
    }

    async fn run(mut self, mut rx: mpsc::Receiver<Command>, tx: mpsc::WeakSender<Command>) {
        while let Some(command) = rx.recv().await {
            if self.handle_command(command, &tx).await {
                self.close_pending("prefill worker is shutting down");
                return;
            }
        }
        self.close_pending("prefill worker channel closed");
    }

    fn close_pending(&mut self, reason: &str) {
        let reason = reason.to_string();
        for (_key, waiters) in self.resolve_inflight.drain() {
            for waiter in waiters {
                let _ = waiter.send(Err(reason.clone()));
            }
        }
    }

    fn schedule_pump(tx: &mpsc::WeakSender<Command>, delay: Option<Duration>) {
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            if let Some(tx) = tx.upgrade() {
                let _ = tx.send(Command::Pump).await;
            }
        });
    }

    fn next_target_to_fetch(&self) -> Option<(LyquidID, Option<CallOrderKey>, ChainPos)> {
        for (&lyquid, &until) in &self.targets {
            let inbound_cursor = self.inbound_cursor_by_lyquid.get(&lyquid).copied();
            let inbound_done = inbound_cursor.is_some_and(|cursor| cursor.pos >= until);
            if inbound_done {
                continue;
            }

            return Some((lyquid, inbound_cursor, until));
        }
        None
    }

    fn mark_inbound_cursor(&mut self, lyquid: LyquidID, cursor: CallOrderKey) {
        let entry = self.inbound_cursor_by_lyquid.entry(lyquid).or_insert(cursor);
        if *entry < cursor {
            *entry = cursor;
        }
    }

    fn cursor_after(order_key: CallOrderKey) -> Option<CallOrderKey> {
        if let Some(next_seq) = order_key.seq.checked_add(1) {
            return Some(CallOrderKey::new(order_key.pos, next_seq));
        }

        let next_pos = if order_key.pos.block_index() < u32::MAX {
            ChainPos::new(order_key.pos.block(), order_key.pos.block_index() + 1)
        } else {
            ChainPos::new(order_key.pos.block().checked_add(1)?, 0)
        };
        Some(CallOrderKey::new(next_pos, 0))
    }

    async fn apply_inbound_batch(
        &mut self, lyquid: LyquidID, until: ChainPos, from_inclusive: Option<CallOrderKey>, batch: PrefillInboundBatch,
    ) {
        let PrefillInboundBatch { calls, exhausted } = batch;

        let mut max_next_cursor = None;
        let mut last_seen = from_inclusive;
        let mut blocked = false;
        for inbound in calls {
            let record_lyquid = inbound.call.callee;
            if record_lyquid != lyquid {
                continue;
            }
            if inbound.order_key.pos >= until {
                continue;
            }
            if let Some(prev) = last_seen &&
                inbound.order_key < prev
            {
                continue;
            }
            last_seen = Some(inbound.order_key);
            let order_key = inbound.order_key;
            match self
                .side_effect_store
                .append_inbound_inter_calls(std::iter::once(inbound))
                .await
            {
                Ok(()) => {}
                Err(error @ SideEffectStoreError::ConflictingInboundReplay { lyquid, order_key }) => {
                    tracing::error!(
                        lyquid_id = %lyquid,
                        order_key = ?order_key,
                        class = %LogClass::CoreCorruption,
                        error = ?error,
                        "dropping conflicting inbound replay during prefill"
                    );
                }
                Err(e) => {
                    tracing::error!(
                        lyquid_id = %lyquid,
                        class = %LogClass::NodeStorage,
                        error = ?e,
                        "failed to persist inbound inter-call during prefill"
                    );
                    blocked = true;
                    break;
                }
            };
            let Some(next_cursor) = Self::cursor_after(order_key) else {
                tracing::warn!(
                    "Prefill cannot advance inclusive inbound cursor past the maximum call order key: lyquid={lyquid:?} order_key={order_key:?}"
                );
                blocked = true;
                break;
            };
            max_next_cursor = Some(max_next_cursor.map_or(next_cursor, |m| std::cmp::max(m, next_cursor)));
        }

        if let Some(cursor) = max_next_cursor {
            self.mark_inbound_cursor(lyquid, cursor);
        }
        if exhausted && !blocked {
            self.mark_inbound_cursor(lyquid, CallOrderKey::new(until, 0));
        }
    }

    fn ready_until_for_targets(&self, targets: &[(LyquidID, ChainPos)]) -> ChainPos {
        if targets.is_empty() {
            return ChainPos::ZERO;
        }

        targets
            .iter()
            .map(|(lyquid, until)| {
                let inbound_ready = self
                    .inbound_cursor_by_lyquid
                    .get(lyquid)
                    .map_or(ChainPos::ZERO, |cursor| cursor.pos);
                std::cmp::min(*until, inbound_ready)
            })
            .min()
            .unwrap_or(ChainPos::ZERO)
    }

    async fn read_inbound_calls(
        &mut self, hosted_lyquids: Vec<(LyquidID, ChainPos)>, until_exclusive: ChainPos,
    ) -> Result<Vec<InboundInterCall>, String> {
        let mut drained = Vec::new();
        for (lyquid, replay_from) in hosted_lyquids {
            let calls = self
                .side_effect_store
                .read_inbound_inter_calls(lyquid, None, until_exclusive, usize::MAX)
                .await
                .map_err(|e| e.to_string())?;
            drained.extend(calls.into_iter().filter(|call| call.order_key.pos >= replay_from));
        }
        drained.sort_by_key(|call| call.order_key);
        Ok(drained)
    }

    fn notify_advance_ready(&self) {
        let next = (*self.advance_updates.borrow()).wrapping_add(1);
        self.advance_updates.send_replace(next);
    }

    async fn handle_command(&mut self, command: Command, tx: &mpsc::WeakSender<Command>) -> bool {
        match command {
            Command::ApplyHostedSet {
                hosted_lyquids,
                until_exclusive,
                reply,
            } => {
                self.targets = hosted_lyquids
                    .into_iter()
                    .map(|lyquid| (lyquid, until_exclusive))
                    .collect();
                Self::schedule_pump(tx, None);
                self.notify_advance_ready();
                let _ = reply.send(Ok(()));
            }
            Command::PrepareAdvance {
                hosted_lyquids,
                until_exclusive,
                reply,
            } => {
                let targets = hosted_lyquids
                    .iter()
                    .map(|(lyquid, _)| (*lyquid, until_exclusive))
                    .collect::<Vec<_>>();
                self.targets = targets.iter().copied().collect();
                Self::schedule_pump(tx, None);

                let response = async {
                    let ready_until = if hosted_lyquids.is_empty() {
                        until_exclusive
                    } else {
                        std::cmp::min(until_exclusive, self.ready_until_for_targets(&targets))
                    };
                    let inbound_calls = self.read_inbound_calls(hosted_lyquids, ready_until).await?;

                    Ok(PrefilledAdvanceSnapshot {
                        ready_until,
                        inbound_calls,
                    })
                }
                .await;
                let _ = reply.send(response);
            }
            Command::ResolveCallOutput { key, reply } => {
                let waiters = self.resolve_inflight.entry(key).or_default();
                waiters.push(reply);

                if waiters.len() == 1 {
                    let source = self.source.clone();
                    let timeout = self.config.resolve_timeout;
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let result = tokio::time::timeout(timeout, source.resolve_call_output(key))
                            .await
                            .map_err(|_| format!("resolve timeout for key={key:?}"))
                            .and_then(|r| r.map_err(|e| e.to_string()));
                        if let Some(tx) = tx.upgrade() {
                            let _ = tx.send(Command::ResolveCallOutputResult { key, result }).await;
                        }
                    });
                }
            }
            Command::ResolveCallOutputResult { key, result } => {
                if let Some(waiters) = self.resolve_inflight.remove(&key) {
                    for waiter in waiters {
                        let _ = waiter.send(result.clone());
                    }
                }
            }
            Command::Pump => {
                if self.fetching {
                    return false;
                }
                let Some((lyquid, from_inclusive, until)) = self.next_target_to_fetch() else {
                    return false;
                };

                self.fetching = true;
                let source = self.source.clone();
                let limit = self.config.fetch_batch_size;
                let fetch_timeout = self.config.fetch_timeout;
                let tx = tx.clone();
                tokio::spawn(async move {
                    let inbound_result = tokio::time::timeout(
                        fetch_timeout,
                        source.fetch_inbound_for_lyquid(lyquid, from_inclusive, until, limit),
                    )
                    .await
                    .map_err(|_| format!("prefill inbound fetch timed out for lyquid={lyquid:?}"))
                    .and_then(|r| r.map_err(|e| e.to_string()));

                    if let Some(tx) = tx.upgrade() {
                        let _ = tx
                            .send(Command::PumpResult {
                                inbound_result,
                                lyquid,
                                from_inclusive,
                                until,
                            })
                            .await;
                    }
                });
            }
            Command::PumpResult {
                inbound_result,
                lyquid,
                from_inclusive,
                until,
            } => {
                self.fetching = false;
                match inbound_result {
                    Ok(inbound_batch) => {
                        let calls_len = inbound_batch.calls.len();
                        self.apply_inbound_batch(lyquid, until, from_inclusive, inbound_batch)
                            .await;
                        self.notify_advance_ready();
                        if calls_len >= self.config.fetch_batch_size {
                            Self::schedule_pump(tx, None);
                        } else if self
                            .inbound_cursor_by_lyquid
                            .get(&lyquid)
                            .is_none_or(|cursor| cursor.pos < until)
                        {
                            Self::schedule_pump(tx, Some(self.config.fetch_retry_delay));
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            lyquid_id = %lyquid,
                            class = %LogClass::NodeExternal,
                            error = ?e,
                            "prefill fetch failed"
                        );
                        Self::schedule_pump(tx, Some(self.config.fetch_retry_delay));
                    }
                }
            }
            Command::Shutdown { reply } => {
                self.fetching = false;
                let _ = reply.send(());
                return true;
            }
        }

        false
    }
}
