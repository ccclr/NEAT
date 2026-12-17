#![allow(clippy::mutable_key_type)]

use std::collections::HashMap;
use std::sync::Arc;

use super::super::{Bytes, Key, StateFuture, StateR, Value};
use super::{
    VersionIdentifier, VersionedStateFuture, VersionedStateStore, VersionedStateStoreError, VersionedStateStoreR,
};
use lyquor_api::{log::LogClass, store::KVStore};
use lyquor_primitives::blake3;
use lyquor_primitives::bytes::{BufMut, BytesMut};
use lyquor_primitives::{Deserialize, Serialize, encode_object};

/// Decode a stored object or return a versioned-store decode error.
#[inline]
pub fn decode_object<T: for<'a> Deserialize<'a>>(raw: &[u8]) -> Result<T, VersionedStateStoreError> {
    lyquor_primitives::decode_object(raw).ok_or_else(|| {
        let error = VersionedStateStoreError::Decode;
        tracing::error!(
            operation = "decode",
            class = %LogClass::CoreCorruption,
            error = ?error,
            "versioned state-store operation failed"
        );
        error
    })
}

/// Merkle tree node stored by the database-backed versioned state store.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct MerkleNode {
    // Compressed path. The path field in MerkleNode stores compressed prefixes.
    // This avoids unnecessary intermediate nodes, reducing traversal depth. This is None
    // for non-compressed node.
    pub path: Option<Bytes>,

    // Optional value associated with the Node.
    pub value: Option<Bytes>,

    // Keys of child nodes (up to a fixed number of children)
    pub children: Vec<Option<Bytes>>,
}

impl MerkleNode {
    /// Return whether this node has no value and no children.
    pub fn is_empty_leaf(&self) -> bool {
        self.value.is_none() && self.children.iter().all(std::option::Option::is_none)
    }

    /// Return whether this node can be compacted into its only child.
    pub fn needs_absorb_child(&self) -> bool {
        self.value.is_none() && self.children.iter().filter(|child| child.is_some()).count() == 1
    }
}

struct DBVersionedStateStoreWriter<V: VersionIdentifier> {
    // Last version needs a key in db and read from db when bootstrap.
    last_version: Option<V>,

    #[cfg(feature = "benchmark")]
    stats: StateStoreStats,
}

/// Benchmark counters collected by the database-backed versioned store.
#[cfg(feature = "benchmark")]
#[derive(Clone)]
pub struct StateStoreStats {
    pub op_put: u64,
    pub t_put: f64,
    pub t_insert: f64,
    pub t_flush: f64,
    pub num_nodes: u64,
}

#[cfg(feature = "benchmark")]
impl StateStoreStats {
    fn new() -> Self {
        Self {
            op_put: 0,
            t_put: 0.0,
            t_insert: 0.0,
            t_flush: 0.0,
            num_nodes: 0,
        }
    }
}

/// RocksDB backed persistent VersionedStateStore.
pub struct DBVersionedStateStore<V: VersionIdentifier, T: KVStore> {
    store: Arc<T>,
    // Branch factor for the merkle tree. Currently only support branch factor
    // greater than or equal to 2^8.
    branch_factor: usize,
    writer: tokio::sync::Mutex<DBVersionedStateStoreWriter<V>>,
}

impl<V: VersionIdentifier + 'static, T: KVStore + 'static> VersionedStateStoreR<V> for DBVersionedStateStore<V, T> {
    fn debug_iter<'a>(&'a self, _: &V) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        // TODO: implement
        Box::new(std::iter::empty())
    }

    fn get(&self, version_id: &V, key: Key) -> StateFuture<Option<Value>> {
        let store = self.store.clone();
        let version_id = version_id.clone();
        Box::pin(async move { Self::get_from_store(store, &version_id, key).await })
    }

    fn get_all<'a>(&'a self, version_id: &'a V, key_prefix: Key) -> VersionedStateFuture<'a, HashMap<Key, Value>> {
        Box::pin(async move {
            let store = self.store.clone();
            Self::get_all_from_store(store, version_id, key_prefix).await
        })
    }

    fn contains(&self, version_id: &V, key: Key) -> StateFuture<bool> {
        // get uses bytes so the returned value does not introduce extra mem copying
        let get = self.get(version_id, key);
        Box::pin(async move { get.await.is_some() })
    }

    fn latest_version_id(&self) -> VersionedStateFuture<'_, Option<V>> {
        Box::pin(async move { self.writer.lock().await.last_version.clone() })
    }
}

impl<V: VersionIdentifier + 'static, T: KVStore + 'static> VersionedStateStore<V> for DBVersionedStateStore<V, T> {
    // This implementation has the following attributes,
    // 1. Merging the new changes with the existing Merkle tree for the given version_id.
    // 2. Ensuring that only updated or new nodes are written, leveraging RocksDB's
    //    atomicity to perform all updates in a single transaction.
    // 3. Handling compression of nodes, so the tree remains as compact as possible.
    // 4. Inserting all changes while only doing a single traversal of the base version
    //    Merkle tree. If the changes are not sorted, then the cursor may move back to
    //    the root of the tree.
    fn atomic_write<'a>(
        &'a self, base: Option<&'a V>, version_id: &'a V,
        changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + Send + 'a>,
    ) -> VersionedStateFuture<'a, Result<(), VersionedStateStoreError>> {
        Box::pin(async move {
            let mut writer = self.writer.lock().await;
            let store = self.store.clone();
            if store.get(create_root_key(version_id).into()).await?.is_some() {
                return Err(VersionedStateStoreError::VersionExist);
            }

            let mut ctx = WriteContext {
                store,
                branch_factor: self.branch_factor,
                node_id: 0,
            };
            let mut node_buffer: HashMap<Key, Option<Value>> = HashMap::new();

            // Retrieve the root node of the base version or create a new one.
            let mut stack: Vec<Frame> = Vec::new();
            let (root_node_key, root_node) = if let Some(base_version) = base {
                let root_node_key = ctx
                    .store
                    .get(create_root_key(base_version).into())
                    .await?
                    .ok_or(VersionedStateStoreError::VersionNotExist)?;
                let root_serialized = ctx
                    .store
                    .get(root_node_key.clone().into())
                    .await?
                    .ok_or(VersionedStateStoreError::KeyNotExist)?;
                (root_node_key, decode_object(&root_serialized)?)
            } else {
                // No base version, create an empty root node.
                let mut root_node = new_node(None, None, ctx.branch_factor);
                (
                    self.update_node_buffer(&mut node_buffer, &Bytes::new(), &mut root_node, version_id, &mut ctx)
                        .await?,
                    root_node,
                )
            };
            stack.push((root_node_key.clone(), root_node, 0, None));

            #[cfg(feature = "benchmark")]
            let timer0 = std::time::Instant::now();

            #[cfg(feature = "benchmark")]
            let mut op_put = 0;

            // We'll keep track of the last key inserted to determine the
            // longest common prefix of the new key for backtracking.
            let mut prev_key: Option<Key> = None;
            for (key, value) in changes {
                #[cfg(feature = "benchmark")]
                {
                    op_put += 1;
                }

                let consolidated_key = key.consolidated();
                // Pop from the stack until the top of the stack represents a
                // node whose prefix still matches a portion of the new key.
                // This way, we never restart from the root for each new key.
                if let Some(prev) = &prev_key {
                    let common_prefix = shared_prefix_length(prev.consolidated().as_ref(), consolidated_key.as_ref());
                    while let Some((_, _, prefix_len, _)) = stack.last() {
                        if *prefix_len <= common_prefix {
                            break;
                        }
                        stack.pop();
                    }
                }

                // Now descend from the current stack top to insert the new key.
                self.descend_and_insert(
                    consolidated_key,
                    value,
                    version_id,
                    &mut node_buffer,
                    &mut stack,
                    &mut ctx,
                )
                .await?;

                prev_key = Some(key);
            }
            #[cfg(feature = "benchmark")]
            let insert_elapsed = timer0.elapsed().as_secs_f64();

            #[cfg(feature = "benchmark")]
            let timer1 = std::time::Instant::now();

            // Update the final root for the new version.
            let (final_root_key, final_root, _, _) = stack[0].clone();
            node_buffer.insert(final_root_key.clone().into(), Some(encode_object(&final_root).into()));
            node_buffer.insert(create_root_key(version_id).into(), Some(final_root_key));
            node_buffer.insert("last_version".as_bytes().into(), Some(encode_object(version_id).into()));

            ctx.store.atomic_write(Box::new(node_buffer.into_iter()))?;
            writer.last_version = Some(version_id.clone());

            #[cfg(feature = "benchmark")]
            {
                let flush_elapsed = timer1.elapsed().as_secs_f64();
                let put_elapsed = timer0.elapsed().as_secs_f64();
                writer.stats.op_put += op_put;
                writer.stats.num_nodes += ctx.node_id;
                writer.stats.t_insert += insert_elapsed;
                writer.stats.t_flush += flush_elapsed;
                writer.stats.t_put += put_elapsed;
            }

            Ok(())
        })
    }
}

// We'll store: (node_key, node, prefix_len, parent_ctx)
// parent_ctx = Some((parent_key, parent_idx)).
//   parent_key => parent's RocksDB key
//   parent_idx => parent's children[] index for this node
type Frame = (Bytes, MerkleNode, usize, Option<(Bytes, usize)>);

struct WriteContext<T: KVStore> {
    store: Arc<T>,
    branch_factor: usize,
    node_id: u64,
}

impl<V: VersionIdentifier, T: KVStore> DBVersionedStateStore<V, T> {
    /// Open a database-backed versioned state store with the given Merkle branch factor.
    pub async fn new(store: T, branch_factor: usize) -> Result<Self, VersionedStateStoreError> {
        let store = Arc::new(store);
        let last_version = match store.get("last_version".as_bytes().into()).await? {
            Some(version) => Some(decode_object(&version)?),
            None => None,
        };
        Ok(Self {
            store,
            branch_factor,
            writer: tokio::sync::Mutex::new(DBVersionedStateStoreWriter {
                last_version,
                #[cfg(feature = "benchmark")]
                stats: StateStoreStats::new(),
            }),
        })
    }

    /// Return and reset benchmark counters.
    #[cfg(feature = "benchmark")]
    pub async fn take_stats(&self) -> StateStoreStats {
        let mut writer = self.writer.lock().await;
        let stats = writer.stats.clone();
        writer.stats = StateStoreStats::new();
        stats
    }

    async fn get_all_from_store(store: Arc<T>, version_id: &V, key_prefix: Key) -> HashMap<Key, Value> {
        let mut version = HashMap::new();
        let root_key = create_root_key(version_id);
        let Ok(Some(mut current_node_key)) = store.get(root_key.into()).await else {
            return version;
        };

        let prefix = key_prefix.consolidated();
        let mut consumed = 0;

        while let Ok(Some(serialized_node)) = store.get(current_node_key.clone().into()).await {
            let node: MerkleNode = match decode_object(&serialized_node) {
                Ok(node) => node,
                Err(_) => return version,
            };
            let node_path = node.path.clone().unwrap_or_default();

            if !prefix[consumed..].starts_with(&node_path[..]) {
                break;
            }
            consumed += node_path.len();

            if consumed == prefix.len() {
                break;
            }

            let idx = prefix[consumed] as usize;
            if let Some(child_key_wrapper) = &node.children[idx] {
                current_node_key = child_key_wrapper.clone();
                consumed += 1;
            } else {
                return version;
            }
        }

        match Self::traverse_and_collect(store, current_node_key, &prefix, &mut version).await {
            Ok(()) => version,
            Err(_) => HashMap::new(),
        }
    }

    async fn get_from_store(store: Arc<T>, version_id: &V, key: Key) -> Option<Value> {
        let root_key = create_root_key(version_id);
        // If no root exists for this version, key definitely doesn't exist
        let Ok(Some(root_node_key)) = store.get(root_key.into()).await else {
            return None;
        };
        let mut current_node_key = root_node_key;
        let target_key = key.consolidated();
        let mut consumed = 0;

        while let Ok(Some(serialized_node)) = store.get(current_node_key.into()).await {
            let node: MerkleNode = decode_object(&serialized_node).ok()?;
            let node_path = node.path.clone().unwrap_or_default();

            // Check if the remaining path contains the node path.
            if !target_key[consumed..].starts_with(&node_path[..]) {
                return None;
            }
            consumed += node_path.len();

            // If consumed the entire key, return the node's value.
            if consumed == target_key.len() {
                return node.value;
            }

            // Determine the next child index to traverse
            let idx = target_key[consumed] as usize;

            // Move to the next child node if it exists
            if let Some(child_key_wrapper) = &node.children[idx] {
                current_node_key = child_key_wrapper.clone();
                consumed += 1;
            } else {
                // No child => key does not exist
                return None;
            }
        }

        None
    }

    fn traverse_and_collect<'a>(
        store: Arc<T>, node_key: Bytes, path_prefix: &'a Bytes, results: &'a mut HashMap<Key, Value>,
    ) -> VersionedStateFuture<'a, Result<(), VersionedStateStoreError>>
    where
        T: 'a,
    {
        Box::pin(async move {
            let serialized_node = store
                .get(node_key.into())
                .await?
                .ok_or(VersionedStateStoreError::KeyNotExist)?;
            let node: MerkleNode = decode_object(&serialized_node)?;

            let node_path = node.path.as_ref().cloned().unwrap_or(Bytes::new());

            let mut full_path = BytesMut::with_capacity(path_prefix.len() + node_path.len());
            full_path.put(path_prefix.clone());
            full_path.put(node_path);
            let path = full_path.freeze();

            if let Some(value_wrapper) = &node.value {
                results.insert(path.clone().into(), value_wrapper.clone());
            }

            for (idx, child_opt) in node.children.iter().enumerate() {
                if let Some(child_key_wrapper) = child_opt {
                    let mut idx_bytes = BytesMut::from(&idx.to_le_bytes()[..]);
                    while idx_bytes.len() > 1 && idx_bytes.last() == Some(&0) {
                        idx_bytes.truncate(idx_bytes.len() - 1);
                    }

                    let mut child_path = BytesMut::with_capacity(path.len() + idx_bytes.len());
                    child_path.put(path.clone());
                    child_path.put(idx_bytes);
                    let path = child_path.freeze();
                    Self::traverse_and_collect(store.clone(), child_key_wrapper.clone(), &path, results).await?;
                }
            }

            Ok(())
        })
    }

    // Get the node key for the given old key and version id.
    // If the old key starts with the prefix of the version id, use the old key as the node key.
    // Otherwise, generate a new node key and update the node id.
    fn get_node_key(&self, old_key: &Bytes, version_id: &V, ctx: &mut WriteContext<T>) -> Bytes {
        // Typically, node_key "encoded({version_id}):{unique_id}".
        // We can parse out the prefix to check if it starts with `encoded({version_id}:)`.
        let mut prefix = encode_object(&version_id);
        prefix.push(b':');
        if old_key.starts_with(&prefix) {
            old_key.clone()
        } else {
            ctx.node_id += 1;
            let id = ctx.node_id;
            let new_key = create_node_key(version_id, id.to_le_bytes().as_ref());
            new_key.into()
        }
    }

    // Update the node buffer with the given old key and node.
    async fn update_node_buffer(
        &self, buffer: &mut HashMap<Key, Option<Value>>, old_key: &Bytes, node: &mut MerkleNode, version_id: &V,
        ctx: &mut WriteContext<T>,
    ) -> Result<Bytes, VersionedStateStoreError> {
        if node.needs_absorb_child() {
            // Find the only child
            let idx = node.children.iter().position(std::option::Option::is_some).unwrap();
            let child_key = node.children[idx].take().unwrap();

            // get the child node
            let encoded = match buffer.remove(&child_key.clone().into()) {
                Some(v) => v,
                None => ctx.store.get(child_key.clone().into()).await?,
            };
            let child_node: MerkleNode = decode_object(&encoded.ok_or(VersionedStateStoreError::KeyNotExist)?)?;

            // merge the child path and the current path
            let current_path = node.path.clone().unwrap_or_default();
            let child_path = child_node.path.clone().unwrap_or_default();
            let mut idx_bytes = BytesMut::from(&idx.to_le_bytes()[..]);
            while idx_bytes.len() > 1 && idx_bytes.last() == Some(&0) {
                idx_bytes.truncate(idx_bytes.len() - 1);
            }
            let mut new_path = BytesMut::with_capacity(current_path.len() + child_path.len() + idx_bytes.len());
            new_path.put(current_path);
            new_path.put(idx_bytes);
            new_path.put(child_path);
            node.path = Some(new_path.freeze());

            // merge the child value and the current value
            node.value = child_node.value;
            node.children = child_node.children;
        }

        let node_key = self.get_node_key(old_key, version_id, ctx);
        if node.is_empty_leaf() {
            // remove the node from the buffer
            buffer.remove(&node_key.into());
            Ok(Bytes::new())
        } else {
            // insert the node into the buffer
            buffer.insert(node_key.clone().into(), Some(encode_object(node).into()));
            Ok(node_key)
        }
    }

    // Bubble up the change to the parent node.
    #[allow(clippy::too_many_arguments)]
    fn bubble_up<'a>(
        &'a self, buffer: &'a mut HashMap<Key, Option<Value>>, old_key: &'a Bytes, node: &'a mut MerkleNode,
        version_id: &'a V, stack: &'a mut Vec<Frame>, idx: Option<usize>, ctx: &'a mut WriteContext<T>,
    ) -> VersionedStateFuture<'a, Result<Bytes, VersionedStateStoreError>> {
        Box::pin(async move {
            let new_key = self.update_node_buffer(buffer, old_key, node, version_id, ctx).await?;

            if new_key == old_key || stack.is_empty() {
                return Ok(new_key);
            }

            let (current_key, mut current_node, prefix_len, parent_ctx) =
                stack.pop().ok_or(VersionedStateStoreError::KeyNotExist)?;
            current_node.children[idx.expect("node should have parent")] = if !new_key.is_empty() {
                Some(new_key.clone())
            } else {
                None
            };

            let updated_key = self
                .bubble_up(
                    buffer,
                    &current_key,
                    &mut current_node,
                    version_id,
                    stack,
                    parent_ctx.clone().map(|data| data.1),
                    ctx,
                )
                .await?;
            stack.push((updated_key, current_node, prefix_len, parent_ctx));

            Ok(new_key)
        })
    }

    // Split the current node: create a new parent node and
    // and attach the current node to the new parent node.
    async fn split_node(
        &self, current_node: &mut MerkleNode, shared_len: usize, version_id: &V,
        node_buffer: &mut HashMap<Key, Option<Value>>, ctx: &mut WriteContext<T>,
    ) -> Result<MerkleNode, VersionedStateStoreError> {
        let node_path = current_node.path.as_ref().cloned().unwrap_or(Bytes::new());
        let common_prefix = &node_path[..shared_len];
        let mut parent_node = new_node(
            (!common_prefix.is_empty()).then(|| Bytes::copy_from_slice(common_prefix)),
            None,
            ctx.branch_factor,
        );
        let existing_suffix = &node_path[shared_len + 1..];
        current_node.path = (!existing_suffix.is_empty()).then(|| Bytes::copy_from_slice(existing_suffix));
        // Determine child indexes from the first byte
        let existing_idx = node_path[shared_len] as usize;
        parent_node.children[existing_idx] = Some(
            self.update_node_buffer(node_buffer, &Bytes::new(), current_node, version_id, ctx)
                .await?,
        );
        Ok(parent_node)
    }

    // Descend the tree and insert the new key.
    async fn descend_and_insert(
        &self, consolidated_key: Bytes, value: Option<Value>, version_id: &V,
        node_buffer: &mut HashMap<Key, Option<Value>>, stack: &mut Vec<Frame>, ctx: &mut WriteContext<T>,
    ) -> Result<(), VersionedStateStoreError> {
        loop {
            let (current_node_key, mut current_node, prefix_len, parent_ctx) =
                stack.pop().ok_or(VersionedStateStoreError::KeyNotExist)?;

            let parent_idx = parent_ctx.clone().map(|data| data.1);
            let node_path = current_node.path.as_ref().cloned().unwrap_or(Bytes::new());

            // Determine how this node relates to the new key
            let shared_len = shared_prefix_length(&node_path, &consolidated_key[prefix_len..]);

            if shared_len == node_path.len() {
                // node path is a prefix of the consolidated key, no need to split the current node

                let matched_len = prefix_len + node_path.len();
                if matched_len == consolidated_key.len() {
                    // Case 1: key is fully matched, current node is the target leaf node.
                    // Update the value of the current node and bubble up the change.
                    current_node.value = value;
                    let updated_key = self
                        .bubble_up(
                            node_buffer,
                            &current_node_key,
                            &mut current_node,
                            version_id,
                            stack,
                            parent_idx,
                            ctx,
                        )
                        .await?;
                    stack.push((updated_key, current_node, prefix_len, parent_ctx));
                    break;
                }
                // Case 2: there is a suffix of the key, need to descend to the child node.
                let idx = consolidated_key[matched_len] as usize;
                if let Some(child_key) = &current_node.children[idx].clone() {
                    // the child node exists, push it to the stack and continue descending.
                    let encoded = match node_buffer.get(&child_key.clone().into()).cloned() {
                        Some(v) => v,
                        None => ctx.store.get(child_key.clone().into()).await?,
                    };

                    let child_node: MerkleNode = decode_object(&encoded.ok_or(VersionedStateStoreError::KeyNotExist)?)?;

                    stack.push((current_node_key.clone(), current_node, prefix_len, parent_ctx));
                    stack.push((
                        child_key.clone(),
                        child_node,
                        matched_len + 1,
                        Some((current_node_key, idx)),
                    ));
                    continue;
                }
                // the child node does not exist, create a new child node if the value is not None.
                let updated_key = if value.is_some() {
                    let child_suffix = &consolidated_key[matched_len + 1..];
                    let path = (!child_suffix.is_empty()).then(|| Bytes::copy_from_slice(child_suffix));
                    let mut child_node = new_node(path, value.clone(), ctx.branch_factor);
                    let child_key = self
                        .update_node_buffer(node_buffer, &Bytes::new(), &mut child_node, version_id, ctx)
                        .await?;
                    current_node.children[idx] = Some(child_key.clone());
                    self.bubble_up(
                        node_buffer,
                        &current_node_key,
                        &mut current_node,
                        version_id,
                        stack,
                        parent_idx,
                        ctx,
                    )
                    .await?
                } else {
                    current_node_key.clone()
                };

                stack.push((updated_key, current_node, prefix_len, parent_ctx));
                break;
            }

            if value.is_none() {
                // if the value is None, no need to split the current node. Stop descending.
                stack.push((current_node_key, current_node, prefix_len, parent_ctx));
                break;
            }

            // Split the current node: create a new parent node and
            // and attach the current node to the new parent node.
            let mut parent_node = self
                .split_node(&mut current_node, shared_len, version_id, node_buffer, ctx)
                .await?;

            let key_suffix = &consolidated_key[prefix_len + shared_len..];
            if key_suffix.is_empty() {
                // Case 3: the key is a prefix of the current node.
                // Update the value of the new parent node.
                parent_node.value = value.clone();
            } else {
                // Case 4: the key is not a prefix of the current node.
                // Create a new child node to the new parrent.
                let child_suffix = &key_suffix[1..];
                let mut new_child = new_node(
                    (!child_suffix.is_empty()).then(|| Bytes::copy_from_slice(child_suffix)),
                    value,
                    ctx.branch_factor,
                );
                let child_idx = key_suffix[0] as usize;
                parent_node.children[child_idx] = Some(
                    self.update_node_buffer(node_buffer, &Bytes::new(), &mut new_child, version_id, ctx)
                        .await?,
                );
            }

            // Bubble up the change.
            let updated_key = self
                .bubble_up(
                    node_buffer,
                    &current_node_key,
                    &mut parent_node,
                    version_id,
                    stack,
                    parent_idx,
                    ctx,
                )
                .await?;
            stack.push((updated_key, parent_node, prefix_len, parent_ctx));
            break;
        }
        Ok(())
    }

    /// Calculate the Merkle hash of the current node.
    pub fn calc_node_hash<'a>(
        current_node: &'a MerkleNode, store: Arc<T>,
    ) -> VersionedStateFuture<'a, Result<blake3::Hash, VersionedStateStoreError>>
    where
        T: 'a,
    {
        Box::pin(async move {
            if current_node.is_empty_leaf() || current_node.needs_absorb_child() {
                return Err(VersionedStateStoreError::InvalidMerkleTree);
            }
            let mut hasher = blake3::Hasher::new();
            match &current_node.path {
                Some(v) => hasher.update(v.as_ref()),
                None => hasher.update(b""),
            };
            match &current_node.value {
                Some(v) => hasher.update(v.as_ref()),
                None => hasher.update(b""),
            };
            for c in &current_node.children {
                if let Some(child_key) = c {
                    let encoded = store
                        .get(child_key.clone().into())
                        .await?
                        .ok_or(VersionedStateStoreError::KeyNotExist)?;

                    let child_node: MerkleNode = decode_object(&encoded)?;
                    hasher.update(Self::calc_node_hash(&child_node, store.clone()).await?.as_bytes());
                } else {
                    hasher.update(b"");
                }
            }

            Ok(hasher.finalize())
        })
    }

    /// Calculate the Merkle root hash for `version_id`.
    pub async fn merkle_hash(&self, version_id: &V) -> Result<blake3::Hash, VersionedStateStoreError> {
        let store = self.store.clone();
        let root_node_key = store.get(create_root_key(version_id).into()).await?.unwrap();
        let root_serialized = store.get(root_node_key.clone().into()).await?.unwrap();
        let root_node: MerkleNode = decode_object(&root_serialized)?;
        if root_node.is_empty_leaf() {
            return Ok(blake3::Hash::from_bytes([0; 32]));
        }
        Self::calc_node_hash(&root_node, store).await
    }

    /// Return whether `version_id` points at an empty root node.
    pub async fn is_empty_root(&self, version_id: &V) -> Result<bool, VersionedStateStoreError> {
        let store = self.store.clone();
        let root_node_key = store.get(create_root_key(version_id).into()).await?.unwrap();
        let root_serialized = store.get(root_node_key.clone().into()).await?.unwrap();
        let root_node: MerkleNode = decode_object(&root_serialized)?;
        Ok(root_node.is_empty_leaf())
    }
}

fn shared_prefix_length(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn new_node(path: Option<Bytes>, value: Option<Bytes>, branch_factor: usize) -> MerkleNode {
    MerkleNode {
        path,
        value,
        children: vec![None; branch_factor],
    }
}

fn create_root_key<V: VersionIdentifier>(version: &V) -> Vec<u8> {
    create_node_key(version, b"root")
}

fn create_node_key<V: VersionIdentifier>(version: &V, id: &[u8]) -> Vec<u8> {
    let mut version_bytes = encode_object(version);

    version_bytes.push(b':');
    version_bytes.extend_from_slice(id);

    version_bytes
}

/// Read-only state at the given version from a [VersionedStateStore].
pub struct ReadableStateAtVersion<S: VersionedStateStoreR<V> + ?Sized, V: VersionIdentifier> {
    store: std::sync::Arc<S>,
    version: V,
    // Each view owns its cache. Committing or opening another version creates a new view.
    small_values: Arc<std::sync::Mutex<HashMap<Key, Value>>>,
}

impl<S: VersionedStateStoreR<V> + ?Sized, V: VersionIdentifier> ReadableStateAtVersion<S, V> {
    /// Create a read-only state view fixed at `version`.
    pub fn new(store: std::sync::Arc<S>, version: V) -> Self {
        Self {
            store,
            version,
            small_values: Arc::default(),
        }
    }
}

impl<S: VersionedStateStoreR<V> + ?Sized, V: VersionIdentifier> StateR for ReadableStateAtVersion<S, V>
where
    V: VersionIdentifier,
{
    fn debug_iter<'a>(&'a self) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        Box::new(self.store.debug_iter(&self.version).collect::<Vec<_>>().into_iter())
    }

    fn contains(&self, key: Key) -> StateFuture<bool> {
        self.store.contains(&self.version, key)
    }

    fn get(&self, key: Key) -> StateFuture<Option<Value>> {
        if key.consolidated().len() > 256 {
            return self.store.get(&self.version, key);
        }
        if let Some(value) = self.small_values.lock().unwrap().get(&key).cloned() {
            return Box::pin(std::future::ready(Some(value)));
        }
        let read = self.store.get(&self.version, key.clone());
        let values = self.small_values.clone();
        Box::pin(async move {
            let result = read.await;
            if let Some(value) = result.as_ref().filter(|value| value.len() <= 4096) {
                let mut cache = values.lock().unwrap();
                if cache.len() < 128 {
                    cache.insert(key, value.clone());
                }
            }
            result
        })
    }
}
