#![doc(html_no_source)] // remove it upon open-source

//! Lyquor node application assembly.
//!
//! The node crate composes lower-level crates into the long-running process: configuration and
//! profile loading, TLS and ACME setup, peer networking, discovery through the registry Lyquid,
//! HTTP/JSON-RPC/OCI routes, DNS publishing, persistent stores, hosting, and sequencing backends.
//! Most business logic remains in subsystem crates; this crate owns their startup order and shared
//! runtime wiring.

/// ACME certificate acquisition and renewal.
pub mod acme;
/// Deployment image-availability certification worker.
pub mod availability;
/// Periodic flushing of FCO and key-value store state to disk.
pub mod db;
/// Lyquid discovery and hosting subscription logic.
pub mod discovery;
/// Publishing of node base and wildcard DNS records via barstrainer.
pub mod dns_updater;
/// Public HTTP, JSON-RPC, OCI, and Lyquid-site routes.
pub mod http;
mod image_discovery;
/// LNS lookup helpers for node-name adoption and vhost routing.
mod lns_lookup;
/// Node component composition and lifecycle ownership.
pub mod node;
/// NNS node-name adoption worker (issue #1553).
mod node_name_adoption;
/// Reciprocal peer discovery and advertisement.
pub mod peer_discovery;
/// Side-effect runtime assembly for hosted Lyquids.
pub mod side_effects;
