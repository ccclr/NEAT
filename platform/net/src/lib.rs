#![doc(html_no_source)] // remove it upon open-source

//! Authenticated node-to-node transport for Lyquor services.
//!
//! `lyquor-net` owns the peer transport boundary: listeners verify TLS identity, inbound services
//! receive the authenticated peer identity on each request, outbound pools route requests by
//! `NodeID`, and the `Hub` facade coordinates peer addition, removal, and service lookup. UPC,
//! hosting, and node services build on this layer instead of opening their own peer connections.

/// Peer-facing facade that combines inbound serving and outbound routing.
pub mod hub;
/// Inbound HTTP/2 request and response adaptation.
pub mod inbound;
mod listener;
/// Outbound connection pooling.
pub mod outbound;
mod peer;
mod peermanager;

pub use hub::{Hub, HubConfig};
pub use peer::PeerHandle;
pub use peermanager::PeerObserver;
