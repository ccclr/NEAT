use std::collections::HashMap;
use std::sync::Arc;

use lyquor_api::{
    log::LogClass,
    store::{KVStore, KVStoreError, Key, ShadowKVStore},
    subkey_builder,
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_primitives::{LyquidID, LyteLog, LyteLogTopic, decode_object, encode_object};
use lyquor_vm::LyquidNumber;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

subkey_builder!(LyquidSubkey(
    ([0x00])-topic(&LyteLogTopic) => TopicSubkey,
    ([0x01])-record(&LyquidNumber) => Key
));

subkey_builder!(TopicSubkey(
    // Numbers of TopicIndexBlock for a topic.
    ([0x00])-counter() => Key,
    // TopicIndexBlock payload.
    ([0x01])-data(&u32) => Key
));

const COMMAND_CHANNEL_CAPACITY: usize = 128;
const SUBSCRIBER_CHANNEL_CAPACITY: usize = 64;
const MAX_BLOCK_SIZE: usize = 256;

/// Errors returned by the hosted Lyquid log worker handle.
#[derive(Debug, Error)]
pub enum LyquidLogHandleError {
    #[error("LyquidLog worker is unavailable")]
    Unavailable,
    #[error("LyquidLog store: {0}")]
    Store(#[from] KVStoreError),
}

#[derive(Clone)]
struct LogStore {
    store: Arc<dyn KVStore>,
}

#[derive(lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
struct TopicIndexBlock {
    numbers: Vec<LyquidNumber>,
}

impl LogStore {
    fn new(store: Arc<dyn KVStore>) -> Self {
        Self { store }
    }

    async fn persist(&self, id: LyquidID, ln: LyquidNumber, logs: &[LyteLog]) -> Result<bool, KVStoreError> {
        if logs.is_empty() {
            return Ok(false);
        }

        let state = ShadowKVStore::new(self.store.clone());
        let lyquid_key = LyquidSubkey::new(Key::from(id.0));
        if Self::record_exists(&state, &lyquid_key, ln).await? {
            tracing::error!(
                lyquid_id = %id,
                version = %ln,
                class = %LogClass::CoreCorruption,
                "refusing to overwrite persisted Lyquid logs"
            );
            return Ok(false);
        }

        Self::stage_record(&state, &lyquid_key, ln, logs)?;

        for record in logs {
            for topic in record.topics.iter().flatten() {
                Self::append_topic_index(&state, &lyquid_key, ln, topic).await?;
            }
        }

        state.flush()?;
        Ok(true)
    }

    async fn record_exists(
        state: &ShadowKVStore<Arc<dyn KVStore>>, lyquid_key: &LyquidSubkey, ln: LyquidNumber,
    ) -> Result<bool, KVStoreError> {
        Ok(state.get(lyquid_key.record(&ln)).await?.is_some())
    }

    fn stage_record(
        state: &ShadowKVStore<Arc<dyn KVStore>>, lyquid_key: &LyquidSubkey, ln: LyquidNumber, logs: &[LyteLog],
    ) -> Result<(), KVStoreError> {
        state.atomic_write(Box::new(std::iter::once((
            lyquid_key.record(&ln),
            Some(encode_object(logs).into()),
        ))))
    }

    async fn append_topic_index(
        state: &ShadowKVStore<Arc<dyn KVStore>>, lyquid_key: &LyquidSubkey, ln: LyquidNumber, topic: &LyteLogTopic,
    ) -> Result<(), KVStoreError> {
        let topic_key = lyquid_key.topic(topic);
        let topic_counter_key = topic_key.counter();
        let topic_counter = Self::topic_counter(state, topic_counter_key.clone()).await?;

        if let Some((mut block, data_key)) = Self::last_open_topic_block(state, &topic_key, topic_counter).await? {
            block.numbers.push(ln);
            Self::stage_topic_block(state, data_key, block)
        } else {
            Self::stage_new_topic_block(state, &topic_key, topic_counter_key, topic_counter, ln)
        }
    }

    async fn topic_counter(state: &ShadowKVStore<Arc<dyn KVStore>>, key: Key) -> Result<u32, KVStoreError> {
        Ok(state.get(key).await?.and_then(|v| decode_object(&v)).unwrap_or(0))
    }

    async fn last_open_topic_block(
        state: &ShadowKVStore<Arc<dyn KVStore>>, topic_key: &TopicSubkey, topic_counter: u32,
    ) -> Result<Option<(TopicIndexBlock, Key)>, KVStoreError> {
        if topic_counter == 0 {
            return Ok(None);
        }

        let data_key = topic_key.data(&(topic_counter - 1));
        let block = state
            .get(data_key.clone())
            .await?
            .and_then(|v| decode_object(&v))
            .unwrap_or_else(|| TopicIndexBlock { numbers: Vec::new() });
        if block.numbers.len() >= MAX_BLOCK_SIZE {
            Ok(None)
        } else {
            Ok(Some((block, data_key)))
        }
    }

    fn stage_topic_block(
        state: &ShadowKVStore<Arc<dyn KVStore>>, data_key: Key, block: TopicIndexBlock,
    ) -> Result<(), KVStoreError> {
        state.atomic_write(Box::new(std::iter::once((
            data_key,
            Some(encode_object(&block).into()),
        ))))
    }

    fn stage_new_topic_block(
        state: &ShadowKVStore<Arc<dyn KVStore>>, topic_key: &TopicSubkey, topic_counter_key: Key, topic_counter: u32,
        ln: LyquidNumber,
    ) -> Result<(), KVStoreError> {
        state.atomic_write(Box::new(
            [
                (
                    topic_key.data(&topic_counter),
                    Some(encode_object(&TopicIndexBlock { numbers: vec![ln] }).into()),
                ),
                (topic_counter_key, Some(encode_object(&(topic_counter + 1)).into())),
            ]
            .into_iter(),
        ))
    }

    async fn get_number_of_records(&self, id: LyquidID, topic: LyteLogTopic) -> usize {
        let counter_key = LyquidSubkey::new(Key::from(id.0)).topic(&topic).counter();
        let counter: u32 = self
            .store
            .get(counter_key)
            .await
            .ok()
            .flatten()
            .and_then(|v| decode_object(&v))
            .unwrap_or(0);
        counter as usize
    }
}

/// Cloneable handle for subscribing to and publishing Lyquid logs.
#[derive(Clone)]
pub struct LyquidLogHandle {
    command_tx: mpsc::Sender<Command>,
    store: LogStore,
}

impl LyquidLogHandle {
    /// Wait for the next log matching a Lyquid and topic.
    pub async fn wait_next(&self, id: LyquidID, topic: LyteLogTopic) -> Option<LyteLog> {
        let (waiter_tx, waiter_rx) = oneshot::channel();
        if self
            .command_tx
            .send(Command::WaitNext {
                id,
                topic,
                waiter: waiter_tx,
            })
            .await
            .is_err()
        {
            return None;
        }
        waiter_rx.await.ok()
    }

    /// Subscribe to future logs matching a Lyquid and topic.
    pub async fn subscribe(
        &self, id: LyquidID, topic: LyteLogTopic,
    ) -> Result<mpsc::Receiver<LyteLog>, LyquidLogHandleError> {
        let (subscriber_tx, subscriber_rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAPACITY);
        self.command_tx
            .send(Command::Subscribe {
                id,
                topic,
                subscriber: subscriber_tx,
            })
            .await
            .map_err(|_| LyquidLogHandleError::Unavailable)?;
        Ok(subscriber_rx)
    }

    /// Persist and publish logs emitted by one committed Lyquid number.
    pub async fn publish_logs(
        &self, id: LyquidID, ln: LyquidNumber, logs: Vec<LyteLog>,
    ) -> Result<(), LyquidLogHandleError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.command_tx
            .send(Command::PublishLogs {
                id,
                ln,
                logs,
                ack: ack_tx,
            })
            .await
            .map_err(|_| LyquidLogHandleError::Unavailable)?;
        ack_rx.await.map_err(|_| LyquidLogHandleError::Unavailable)??;
        Ok(())
    }

    /// Return the number of topic-index blocks recorded for a Lyquid topic.
    pub async fn get_number_of_records(&self, id: LyquidID, topic: LyteLogTopic) -> usize {
        self.store.get_number_of_records(id, topic).await
    }
}

/// Dormant configuration for the hosted Lyquid log worker.
pub struct LyquidLogConfig {
    store: Arc<dyn KVStore>,
}

impl LyquidLogConfig {
    /// Configure a log worker backed by the supplied key-value store.
    pub fn new(store: Arc<dyn KVStore>) -> Self {
        Self { store }
    }

    /// Start the log worker and return its handle and task group.
    pub fn spawn(self) -> SpawnResult<LyquidLogHandle> {
        let store = LogStore::new(self.store);
        let (command_tx, command_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let handle = LyquidLogHandle {
            command_tx,
            store: store.clone(),
        };
        let task_group = TaskGroup::default();
        task_group.spawn_cancellable(|shutdown| LyquidLogWorker::new(store).run(command_rx, shutdown));
        Ok((handle, task_group))
    }
}

lyquor_primitives::debug_struct_name!(LyquidLogConfig);

enum Command {
    WaitNext {
        id: LyquidID,
        topic: LyteLogTopic,
        waiter: oneshot::Sender<LyteLog>,
    },
    Subscribe {
        id: LyquidID,
        topic: LyteLogTopic,
        subscriber: mpsc::Sender<LyteLog>,
    },
    PublishLogs {
        id: LyquidID,
        ln: LyquidNumber,
        logs: Vec<LyteLog>,
        ack: oneshot::Sender<Result<(), KVStoreError>>,
    },
}

struct LyquidLogWorker {
    store: LogStore,
    waiting: HashMap<(LyquidID, LyteLogTopic), oneshot::Sender<LyteLog>>,
    subscribers: HashMap<(LyquidID, LyteLogTopic), mpsc::Sender<LyteLog>>,
}

impl LyquidLogWorker {
    fn new(store: LogStore) -> Self {
        Self {
            store,
            waiting: HashMap::new(),
            subscribers: HashMap::new(),
        }
    }

    async fn run(mut self, mut command_rx: mpsc::Receiver<Command>, cancellation: CancellationToken) {
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => {
                    break;
                }
                maybe_command = command_rx.recv() => {
                    let Some(command) = maybe_command else {
                        break;
                    };
                    self.handle_command(command).await;
                }
            }
        }
    }

    async fn handle_command(&mut self, command: Command) {
        match command {
            Command::WaitNext { id, topic, waiter } => {
                self.waiting.insert((id, topic), waiter);
            }
            Command::Subscribe { id, topic, subscriber } => {
                self.subscribers.insert((id, topic), subscriber);
            }
            Command::PublishLogs { id, ln, logs, ack } => {
                let should_publish = match self.store.persist(id, ln, &logs).await {
                    Ok(should_publish) => {
                        let _ = ack.send(Ok(()));
                        should_publish
                    }
                    Err(err) => {
                        let _ = ack.send(Err(err));
                        false
                    }
                };
                if should_publish {
                    self.publish_logs(id, logs).await;
                }
            }
        }
    }

    async fn publish_logs(&mut self, id: LyquidID, logs: Vec<LyteLog>) {
        for record in logs {
            let Some(topic) = record.topics[0].as_ref() else {
                continue;
            };
            let key = (id, **topic);

            if let Some(waiter) = self.waiting.remove(&key) {
                let _ = waiter.send(record.clone());
            }

            if let Some(subscriber) = self.subscribers.get(&key).cloned() &&
                let Err(e) = subscriber.send(record).await
            {
                tracing::debug!(error = ?e, "runtime log subscriber dropped");
                self.subscribers.remove(&key);
            }
        }
    }
}
