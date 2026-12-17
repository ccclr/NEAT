#![doc(html_no_source)] // remove it upon open-source

//! Shared foundation for the Lyquor platform crates.
//!
//! `lyquor-api` is what the platform crates agree on without depending on each other's
//! implementations: sequenced call envelopes, service request types passed between hosting and
//! sequencing, key-value store traits used by state, VM, and artifact persistence, and the
//! subsystem lifecycle registry ([`subsys`]) available to node composition. Higher-level crates
//! such as `lyquor-node`, `lyquor-hosting`, and `lyquor-seq` build on these.

use lyquor_primitives::{Address, ChainPos, LyquidID, NodeID};

pub use anyhow;
pub use parking_lot;

/// Sequencer call envelopes and inter-call response channels.
pub mod call;
/// Service traits that connect sequencing backends to node and hosting components.
pub mod interface;
/// Shared logging vocabulary (structured-field values) for platform crates.
pub mod log;
/// Key-value store traits and state-store adapters shared by storage crates.
pub mod store;
/// Ownership-based lifecycle and shutdown dependency tracking for long-lived node subsystems.
pub mod subsys;
