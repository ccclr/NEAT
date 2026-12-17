#![doc(html_no_source)] // remove it upon open-source

//! Node configuration and network profiles shared across the Lyquor workspace.
//!
//! `lyquor-config` holds the configuration surface that both the node runtime and the developer
//! toolchain must agree on: node, storage, networking, and runtime configuration types, plus
//! network profile metadata and domain-name validation helpers.

/// Node, storage, networking, and runtime configuration types.
pub mod config;
/// Network profile metadata and domain-name validation helpers.
pub mod profile;

pub use profile::{LyquorProfile, NetworkType, ProfileConfig, validate_domain_name};
