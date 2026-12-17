//! LNS data model, validation rules, and the full contract method surface. `lib.rs` only carries
//! the `state!` macro invocation because it expands to `pub mod __lyquid` in whatever module it's
//! invoked in, and the `#[method::*]` macros' generated code references that module via the
//! absolute path `crate::__lyquid` — so `state!` itself must sit at the crate root, but everything
//! that only *consumes* `crate::__lyquid` through the absolute path (i.e. every method fn) is free
//! to live here instead.

use lyquid::prelude::*;
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub(crate) struct NameRecord {
    pub(crate) target: LyquidID,
    pub(crate) owner: Address,
}

/// Node Name Record (NNS, issue #1553) — maps human-readable node names to NodeIDs.
#[derive(Serialize, Clone, Debug)]
pub(crate) struct NodeNameRecord {
    pub(crate) target: NodeID,
    pub(crate) owner: Address,
}

#[derive(Serialize)]
pub(crate) struct NameClaimedEvent {
    pub(crate) name: String,
    pub(crate) target: LyquidID,
    pub(crate) owner: Address,
}
#[derive(Serialize)]
pub(crate) struct NameReboundEvent {
    pub(crate) name: String,
    pub(crate) target: LyquidID,
}
#[derive(Serialize)]
pub(crate) struct NameReleasedEvent {
    pub(crate) name: String,
}
#[derive(Serialize)]
pub(crate) struct NameTransferredEvent {
    pub(crate) name: String,
    pub(crate) to: Address,
}

/// Node Name events (NNS, issue #1553).
#[derive(Serialize)]
pub(crate) struct NodeNameClaimedEvent {
    pub(crate) name: String,
    pub(crate) target: NodeID,
    pub(crate) owner: Address,
}
#[derive(Serialize)]
pub(crate) struct NodeNameReboundEvent {
    pub(crate) name: String,
    pub(crate) target: NodeID,
}
#[derive(Serialize)]
pub(crate) struct NodeNameReleasedEvent {
    pub(crate) name: String,
}
#[derive(Serialize)]
pub(crate) struct NodeNameTransferredEvent {
    pub(crate) name: String,
    pub(crate) to: Address,
}

// Reserved names, baked in from day one (LNS-DESIGN.md §3).
pub(crate) const RESERVED: &[&str] = &["www", "api", "lyquor", "bartender", "node", "lns"];

/// Charset `[a-z0-9-]`, no leading/trailing `-`, 3..=32 chars, not reserved.
pub(crate) fn validate_name(name: &str) -> LyquidResult<()> {
    if name.len() < 3 || name.len() > 32 {
        return Err(LyquidError::LyquidRuntime("name length must be 3..=32".into()));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(LyquidError::LyquidRuntime("name cannot start/end with '-'".into()));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(LyquidError::LyquidRuntime("name must match [a-z0-9-]".into()));
    }
    if RESERVED.contains(&name) {
        return Err(LyquidError::LyquidRuntime("name is reserved".into()));
    }
    Ok(())
}

// LNS registers its own canonical "lns" name for itself at deploy time. This is the one
// exemption from the RESERVED check above: "lns" is reserved precisely so nobody else can
// claim it, but LNS itself must be exempt by identity, the same way bartender exempts its own
// deployments from its own admission gate (see ldk/bartender/src/lib.rs's
// `deployment_status_for_registration`). Without this, LNS has no `constructor` and is only
// ever reachable by its raw LyquidID vhost, never by name.
#[method::network(export = eth)]
fn constructor(ctx: &mut _) {
    let name = "lns".to_string();
    let target = ctx.lyquid_id;
    let owner = ctx.origin;
    ctx.network.names.insert(name.clone(), NameRecord { target, owner });
    lyquid::log!(NameClaimed, &NameClaimedEvent { name, target, owner });
}

// Claim `name` first-come-first-served for `target`. `ctx.origin` becomes the owner; the target
// LyquidID's ownership in bartender is never checked (see crate module docs).
#[method::network(export = eth)]
fn claim_name(ctx: &mut _, name: String, target: LyquidID) -> LyquidResult<bool> {
    validate_name(&name)?;
    if ctx.network.names.contains_key(&name) {
        return Ok(false);
    }
    let owner = ctx.origin;
    ctx.network.names.insert(name.clone(), NameRecord { target, owner });
    lyquid::log!(NameClaimed, &NameClaimedEvent { name, target, owner });
    Ok(true)
}

// Repoint an owned name at a new target, like editing an A record.
#[method::network(export = eth)]
fn rebind_name(ctx: &mut _, name: String, target: LyquidID) -> LyquidResult<bool> {
    let Some(record) = ctx.network.names.get_mut(&name) else {
        return Err(LyquidError::LyquidRuntime("name not found".into()));
    };
    if record.owner != ctx.origin {
        return Err(LyquidError::LyquidRuntime("not the owner".into()));
    }
    record.target = target;
    lyquid::log!(NameRebound, &NameReboundEvent { name, target });
    Ok(true)
}

// Release an owned name, freeing it for the next claimant.
#[method::network(export = eth)]
fn release_name(ctx: &mut _, name: String) -> LyquidResult<bool> {
    let Some(record) = ctx.network.names.get(&name) else {
        return Err(LyquidError::LyquidRuntime("name not found".into()));
    };
    if record.owner != ctx.origin {
        return Err(LyquidError::LyquidRuntime("not the owner".into()));
    }
    ctx.network.names.remove(&name);
    lyquid::log!(NameReleased, &NameReleasedEvent { name });
    Ok(true)
}

// Transfer ownership of a name to another address.
#[method::network(export = eth)]
fn transfer_name(ctx: &mut _, name: String, to: Address) -> LyquidResult<bool> {
    let Some(record) = ctx.network.names.get_mut(&name) else {
        return Err(LyquidError::LyquidRuntime("name not found".into()));
    };
    if record.owner != ctx.origin {
        return Err(LyquidError::LyquidRuntime("not the owner".into()));
    }
    record.owner = to;
    lyquid::log!(NameTransferred, &NameTransferredEvent { name, to });
    Ok(true)
}

// Resolve a name to its target LyquidID, if claimed.
#[method::instance]
fn resolve_name(ctx: &_, name: String) -> LyquidResult<Option<LyquidID>> {
    Ok(ctx.network.names.get(&name).map(|r| r.target))
}

// Return the full record (target + owner) for a name, if claimed.
#[method::instance]
fn get_name_record(ctx: &_, name: String) -> LyquidResult<Option<NameRecord>> {
    Ok(ctx.network.names.get(&name).cloned())
}

// Enumerate every claimed name. Unpaginated in v1; fine for tooling at devnet scale.
#[method::instance]
fn list_names(ctx: &_) -> LyquidResult<Vec<(String, NameRecord)>> {
    Ok(ctx
        .network
        .names
        .iter()
        .map(|(name, r)| (name.clone(), r.clone()))
        .collect())
}

/// Helper to build plain-text HTTP responses.
fn text_response(status: u16, body: &str) -> http::Response {
    http::Response {
        status,
        headers: vec![http::Header {
            name: "content-type".into(),
            value: b"text/plain".to_vec(),
        }],
        body: body.as_bytes().to_vec(),
    }
}

// ================================================================================================
// Node Name Service (NNS) — issue #1553
// ================================================================================================

/// Extract the name segment from a `/node/<name>` path.
fn parse_node_name_from_path(url: &str) -> Option<String> {
    let after_prefix = url.split("/node/").nth(1)?;
    let name = after_prefix.split(['?', '#']).next().unwrap_or("");
    if name.is_empty() { None } else { Some(name.to_string()) }
}

// Claim a node name (NNS) for a NodeID. Same FCFS + ownership model as lyquid names.
#[method::network(export = eth)]
fn claim_node_name(ctx: &mut _, name: String, target: NodeID) -> LyquidResult<bool> {
    validate_name(&name)?;
    if ctx.network.node_names.contains_key(&name) {
        return Ok(false);
    }
    let owner = ctx.origin;
    ctx.network
        .node_names
        .insert(name.clone(), NodeNameRecord { target, owner });
    lyquid::log!(NodeNameClaimed, &NodeNameClaimedEvent { name, target, owner });
    Ok(true)
}

// Rebind a node name to a different NodeID (owner-only).
#[method::network(export = eth)]
fn rebind_node_name(ctx: &mut _, name: String, target: NodeID) -> LyquidResult<bool> {
    let Some(record) = ctx.network.node_names.get_mut(&name) else {
        return Err(LyquidError::LyquidRuntime("node name not found".into()));
    };
    if record.owner != ctx.origin {
        return Err(LyquidError::LyquidRuntime("not the owner".into()));
    }
    record.target = target;
    lyquid::log!(NodeNameRebound, &NodeNameReboundEvent { name, target });
    Ok(true)
}

// Release a node name (owner-only).
#[method::network(export = eth)]
fn release_node_name(ctx: &mut _, name: String) -> LyquidResult<bool> {
    let Some(record) = ctx.network.node_names.get(&name) else {
        return Err(LyquidError::LyquidRuntime("node name not found".into()));
    };
    if record.owner != ctx.origin {
        return Err(LyquidError::LyquidRuntime("not the owner".into()));
    }
    ctx.network.node_names.remove(&name);
    lyquid::log!(NodeNameReleased, &NodeNameReleasedEvent { name });
    Ok(true)
}

// Transfer ownership of a node name (owner-only).
#[method::network(export = eth)]
fn transfer_node_name(ctx: &mut _, name: String, to: Address) -> LyquidResult<bool> {
    let Some(record) = ctx.network.node_names.get_mut(&name) else {
        return Err(LyquidError::LyquidRuntime("node name not found".into()));
    };
    if record.owner != ctx.origin {
        return Err(LyquidError::LyquidRuntime("not the owner".into()));
    }
    record.owner = to;
    lyquid::log!(NodeNameTransferred, &NodeNameTransferredEvent { name, to });
    Ok(true)
}

// Barstrainer read-side: resolve a node name to its target NodeID over HTTP (issue #1553).
// Returns the NodeID's DNS label (as_dns_label(), NOT to_string() which adds "Node-" prefix).
#[method::instance(export = http, method = "GET", path_prefix = "/node/")]
fn resolve_node_name(ctx: &_, req: http::Request) -> LyquidResult<http::Response> {
    let Some(name) = parse_node_name_from_path(&req.url) else {
        return Ok(text_response(400, "missing name"));
    };
    match ctx.network.node_names.get(&name) {
        Some(record) => Ok(text_response(200, &record.target.as_dns_label())),
        None => Ok(text_response(404, "not found")),
    }
}

#[method::instance]
fn get_node_name_record(ctx: &_, name: String) -> LyquidResult<Option<NodeNameRecord>> {
    Ok(ctx.network.node_names.get(&name).cloned())
}

#[method::instance]
fn list_node_names(ctx: &_) -> LyquidResult<Vec<(String, NodeNameRecord)>> {
    Ok(ctx
        .network
        .node_names
        .iter()
        .map(|(name, r)| (name.clone(), r.clone()))
        .collect())
}
