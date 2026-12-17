#![doc(html_no_source)] // remove it upon open-source

//! Runtime host for Lyquids inside a Lyquor node.
//!
//! Hosting is the layer that turns registry and sequencer events into live VM instances. It resolves
//! Lyquid images, starts and supervises per-Lyquid processes, wires host APIs into `lyquor-vm`,
//! manages triggers, logs, console output, and static assets, and exposes handles that node HTTP and
//! sequencing code use to call hosted Lyquids. Sequencing decides order; hosting owns execution
//! lifecycle and per-node services around that execution.

mod console;
mod egress;
mod http_routes;
/// Lyquid image resolution from local storage and remote OCI repositories.
pub mod image;
/// Persistence and subscription delivery of Lyquid event logs ([`lyquor_primitives::LyteLog`]).
pub mod log;
mod lvm;
mod manager;
mod process;
mod registry;
mod trigger;

pub use console::{ConsoleBuffer, ConsoleUpdate, GetConsoleBufferResult};
pub use egress::{EgressConfig, EgressConfigError};
pub use http_routes::HttpExportResponse;
pub use image::{ImageArtifactSource, ImageResolver};
pub use log::{LyquidLogConfig, LyquidLogHandle, LyquidLogHandleError};
pub use lvm::{
    Bartender, ConsoleOutput, Instance, ProcessStoreFactory, ProcessStores, Sequencer, Trigger, TriggerService,
    VmRuntime, VmRuntimeError,
};
pub use manager::{ProcessFactory, ProcessFactoryDeps, ProcessManagerConfig, ProcessManagerHandle};
pub use process::{Error, Lyquid, LyquidConfig, LyquidNumber, LyquidNumberMap, LyquidNumberMapFactory, LyquidStatus};
pub use registry::{DeployInfo, LyquidRegistry};
