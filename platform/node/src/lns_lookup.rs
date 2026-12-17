//! Shared LNS (Lyquid Name Service, issue #1453/#1553) lookup helpers.
//!
//! LNS is a normal, user-deployed Lyquid: any node hosting it can resolve names by calling its
//! instance functions directly, with no separate log-subscription cache. The one thing a node
//! cannot derive on its own is *which* hosted Lyquid is the network's LNS registry; that fact is
//! recorded in bartender's `lns_id` network state (set once via `set_lns_id` when LNS is deployed)
//! and read from there per request via [`lookup_lns_id`], since every node always hosts bartender.
//!
//! Both the per-request Lyquid-site vhost resolver (`http::lyquid_site`) and the node-name
//! adoption worker (`node_name_adoption`) need this two-hop query, so it lives here instead of
//! being duplicated.

use lyquor_api::call::CallParams;
use lyquor_hosting::ProcessManagerHandle;
use lyquor_primitives::{Address, Bytes, LyquidID, NodeID, encode_by_fields};
use lyquor_vm::scheduler::{RunOptions, RunSource};
use serde::Deserialize;

/// Mirrors `ldk/lns/src/contract.rs::NodeNameRecord`. `platform/` cannot depend on the `ldk/`
/// guest crate (see `NNS-DESIGN.md` §7), hence this local copy of the wire shape.
#[derive(Deserialize, Clone, Debug)]
pub(crate) struct NodeNameRecord {
    pub(crate) target: NodeID,
    /// Owner address - preserved for wire format compatibility
    #[allow(dead_code)]
    pub(crate) owner: Address,
}

/// Read bartender's `lns_id` network state to discover which hosted Lyquid is the network's
/// LNS registry. Every node always hosts bartender, so this is a plain per-request instance-
/// function call with no extra caching or config plumbing.
pub(crate) async fn lookup_lns_id(process_manager: &ProcessManagerHandle) -> Option<LyquidID> {
    let bartender = match process_manager.get_bartender().await {
        Ok(bartender) => bartender,
        Err(error) => {
            tracing::warn!(?error, "failed to resolve hosted bartender Lyquid for LNS lookup");
            return None;
        }
    };
    let ln = bartender.latest_number().await;
    let call = bartender
        .call_instance_func_decoded::<Option<LyquidID>>(
            ln,
            CallParams::builder()
                .caller(Address::ZERO)
                .method("get_lns_id".into())
                .input(Bytes::new())
                .build(),
            RunOptions::new(RunSource::InstanceCall),
        )
        .await;
    match call.await {
        Ok(lns_id) => lns_id,
        Err(error) => {
            tracing::warn!(?error, "bartender get_lns_id call failed");
            None
        }
    }
}

/// Look up the NNS record (target `NodeID` + owner `Address`) for `name` via LNS's
/// `get_node_name_record` instance function.
pub(crate) async fn lookup_node_name_record(
    process_manager: &ProcessManagerHandle, lns_id: LyquidID, name: &str,
) -> Option<NodeNameRecord> {
    let lns = match process_manager.get_lyquid(lns_id).await {
        Ok(Some(lns)) => lns,
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(%lns_id, ?error, "LNS Lyquid is not hosted on this node");
            return None;
        }
    };
    let ln = lns.latest_number().await;
    let call = lns
        .call_instance_func_decoded::<Option<NodeNameRecord>>(
            ln,
            CallParams::builder()
                .caller(Address::ZERO)
                .method("get_node_name_record".into())
                .input(encode_by_fields!(name: String = name.to_owned()).into())
                .build(),
            RunOptions::new(RunSource::InstanceCall),
        )
        .await;
    match call.await {
        Ok(record) => record,
        Err(error) => {
            tracing::warn!(%lns_id, %name, ?error, "LNS get_node_name_record call failed");
            None
        }
    }
}
