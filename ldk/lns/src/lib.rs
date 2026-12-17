//! Lyquid Name Service (LNS) — reference registry contract for issue #1453.
//!
//! `contract.rs` holds the entire contract surface (state, methods, data types, validation); this
//! file only carries the `state!` macro invocation, which must live at the crate root (see
//! `contract.rs` module docs for why).

use lyquid::prelude::*;

mod contract;

state! {
    network names: HashMap<String, contract::NameRecord> = new_hashmap();
    network node_names: HashMap<String, contract::NodeNameRecord> = new_hashmap();
}
