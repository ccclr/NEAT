//! Shared logging vocabulary for platform crates.
//!
//! Tracing macros require literal field names. Shared values keep call sites consistent.

use std::fmt;

/// Closed vocabulary for the `class` log field.
///
/// A class names **who must act** on the failure — the requester ([`Client`](Self::Client)),
/// the Lyquid developer ([`Guest`](Self::Guest)), the node operator (`Node*`), or Lyquor
/// itself (`Core*`) — and, where one actor has more than one playbook, the failure mode.
/// Only the node and core classes subdivide by failure mode. The
/// wire form is hierarchical (`node/storage`), so filtering on the `node/` prefix isolates
/// everything the operator must act on and `core/` everything worth a bug report.
///
/// Classification happens at the boundary that emits the event, not inside error types: error
/// enums mix actors, and the same variant can classify differently depending on the operation.
/// Keep the mapping function next to the event and make it a total `match` over the error
/// variants so a new variant forces an explicit classification decision. When the actor is
/// ambiguous, classify triage-first: pick who should look first and note the ambiguity at the
/// mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogClass {
    /// The request was refused and the requester fixes it: invalid input, bad params, auth
    /// failure, unknown reference, endpoint missing or busy, an explicit state-machine/domain
    /// rejection. The response carries the detail.
    Client,
    /// Guest code failed: a Lyquid function returned an error, reverted, trapped, ran past its
    /// time budget, or passed invalid data across the ABI. The node is healthy; the detail
    /// belongs in the guest's own output.
    Guest,
    /// The node cannot establish its configured environment: invalid key or certificate,
    /// invalid config, missing identity, an image this node version cannot run. The operator
    /// fixes the configuration or upgrades the node.
    NodeConfig,
    /// Durable storage is failing: write or flush failure, database open failure, disk full or
    /// resource exhaustion. The node halts progress rather than corrupt state; the operator
    /// checks disk and infrastructure.
    NodeStorage,
    /// A remote dependency is misbehaving: chain RPC, remote image pull, ACME/DNS, provider
    /// fetch. The node retries with bounded backoff; a sustained stream means the operator
    /// checks their providers and network.
    NodeExternal,
    /// The execution machinery failed: dropped run, host-side fault surfacing through guest
    /// execution, route table inconsistent with the instance, engine setup failure, unexpected
    /// teardown of a worker or channel. A bug to report to Lyquor.
    CoreRuntime,
    /// Durable data exists but cannot be trusted: decode failure, digest mismatch, or a replay
    /// conflict rewriting a deterministic key with a different value. A bug to report to
    /// Lyquor unless a boundary can prove failing hardware.
    CoreCorruption,
    /// An internal impossibility that indicates a bug, not a runtime condition. A bug to
    /// report to Lyquor.
    CoreInvariant,
}

impl LogClass {
    /// Every class, for tests and documentation tooling.
    pub const ALL: [Self; 8] = [
        Self::Client,
        Self::Guest,
        Self::NodeConfig,
        Self::NodeStorage,
        Self::NodeExternal,
        Self::CoreRuntime,
        Self::CoreCorruption,
        Self::CoreInvariant,
    ];

    /// The wire form recorded in the `class` log field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Guest => "guest",
            Self::NodeConfig => "node/config",
            Self::NodeStorage => "node/storage",
            Self::NodeExternal => "node/external",
            Self::CoreRuntime => "core/runtime",
            Self::CoreCorruption => "core/corruption",
            Self::CoreInvariant => "core/invariant",
        }
    }
}

impl fmt::Display for LogClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
