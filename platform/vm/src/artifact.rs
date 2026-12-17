use std::sync::Arc;

use lyquor_api::{
    anyhow,
    log::LogClass,
    store::{KVStore, KVStoreError, Key},
};
use lyquor_primitives::{B256, Bytes, decode_object, encode_object};
use lyquor_wasm::{LdkDescriptor, LyquidFunc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wasmtime::Engine;

use crate::LVMWasmtimeConfig;

const ARTIFACT_VERSION: u32 = 1;

/// Errors raised while compiling, serializing, or loading VM artifacts.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Fail to process WASM: {0}")]
    InvalidWASM(String),
    #[error("Fail to initialize Wasmtime Engine.")]
    BadWasmtimeEngine(#[source] wasmtime::Error),
    #[error("Compiled artifact cache miss.")]
    CacheMiss(#[source] anyhow::Error),
    #[error("Artifact cache storage: {0}")]
    Store(#[from] KVStoreError),
    #[error("Fail to serialize artifact.")]
    SerializationFailure(String),
    #[error("Fail to decode artifact from storage.")]
    DecodeFailure,
    #[error("LDK version {image} is not compatible with this node (supports {node}): {hint}")]
    IncompatibleLdk { image: String, node: String, hint: String },
}

/// Serialized executable artifact derived from a Lyquid WASM image.
#[derive(Serialize, Deserialize)]
pub struct Artifact {
    preprocessed_wasm: Vec<u8>,
    module: Vec<u8>,
    funcs: Vec<LyquidFunc>,
    metadata: ArtifactMetadata,
}

/// Metadata used to decide whether a cached artifact matches the current VM runtime.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMetadata {
    pub artifact_version: u32,
    pub preprocess_pipeline_version: u32,
    pub source_wasm_digest: B256,
    pub host_architecture: String,
    pub wasmtime_compat_version: String,
    pub engine_config: LVMWasmtimeConfig,
}

impl Artifact {
    /// Compile a source WASM image into a serialized Wasmtime module plus Lyquid metadata.
    pub fn compile_from_wasm(
        wasm: &[u8], digest: B256, compilation_engine: Engine, engine_config: LVMWasmtimeConfig,
    ) -> Result<Self, Error> {
        //TODO: change for proper 64bits support
        let is_64bits = false;

        let preprocessed_wasm =
            lyquor_wasm::process_binary(wasm, is_64bits).map_err(|e| Error::InvalidWASM(e.to_string()))?;

        let module = wasmtime::Module::from_binary(&compilation_engine, &preprocessed_wasm)
            .map_err(|e| Error::InvalidWASM(e.to_string()))?;
        let serialized_module = module
            .serialize()
            .map_err(|e| Error::SerializationFailure(e.to_string()))?;

        let funcs = lyquor_wasm::extract_lyquid_functions_from_wasm(&preprocessed_wasm)
            .map_err(|e| Error::InvalidWASM(format!("Cannot extract functions from the image: {e}")))?;

        Ok(Self {
            preprocessed_wasm,
            module: serialized_module,
            funcs,
            metadata: ArtifactMetadata {
                preprocess_pipeline_version: preprocess_pipeline_version(),
                artifact_version: artifact_version(),
                source_wasm_digest: digest,
                host_architecture: host_architecture().to_owned(),
                wasmtime_compat_version: wasmtime_compat_version().to_owned(),
                engine_config,
            },
        })
    }

    /// Decode an artifact value previously persisted by [ArtifactCache].
    pub fn from_serialized(serialized: Bytes) -> Result<Self, Error> {
        let artifact: Self = decode_object(&serialized).ok_or(Error::DecodeFailure)?;
        Ok(artifact)
    }

    /// Return the serialized Wasmtime module bytes.
    pub fn module(&self) -> &[u8] {
        &self.module
    }

    /// Return the Lyquid entry points discovered during preprocessing.
    pub fn funcs(&self) -> &[LyquidFunc] {
        &self.funcs
    }
}

/// Persistent cache for compiled VM artifacts keyed by source image digest.
pub struct ArtifactCache {
    backend: Arc<dyn KVStore>,
    compilation_engine: Engine,
    engine_config: LVMWasmtimeConfig,
}

impl ArtifactCache {
    /// Create an artifact cache backed by the given key-value store.
    pub fn new(engine: Engine, engine_config: LVMWasmtimeConfig, backend: Arc<dyn KVStore>) -> Self {
        Self {
            backend,
            compilation_engine: engine,
            engine_config,
        }
    }

    /// Load a valid cached artifact or compile and persist one from the supplied WASM bytes.
    pub async fn get_or_build(&self, wasm: Bytes, digest: B256, force_rebuild: bool) -> Result<Artifact, Error> {
        check_ldk_compatibility(wasm.as_ref())?;
        match self.get(digest).await {
            Ok(artifact) if !force_rebuild && Self::validate_metadata(&artifact.metadata, &self.engine_config) => {
                return Ok(artifact);
            }
            Ok(_) | Err(Error::CacheMiss(_) | Error::DecodeFailure) => {}
            Err(err) => return Err(err),
        }

        let artifact = Artifact::compile_from_wasm(
            wasm.as_ref(),
            digest,
            self.compilation_engine.clone(),
            self.engine_config.clone(),
        )?;
        self.backend.atomic_write(Box::new(std::iter::once((
            self.storage_key(digest),
            Some(encode_object(&artifact).into()),
        ))))?;
        Ok(artifact)
    }

    /// Load an artifact from persistent cache without attempting to rebuild it.
    pub async fn get(&self, digest: B256) -> Result<Artifact, Error> {
        // TODO: Cold reload only has the image digest, so a missing compiled
        // artifact still cannot be rebuilt without a hosting-owned source loader.
        let raw = self
            .backend
            .get(self.storage_key(digest))
            .await?
            .ok_or(Error::CacheMiss(anyhow::anyhow!("artifact {digest:?} is not cached")))?;

        Artifact::from_serialized(raw)
    }

    #[inline]
    fn validate_metadata(metadata: &ArtifactMetadata, current_engine_cfg: &LVMWasmtimeConfig) -> bool {
        metadata.artifact_version == artifact_version() &&
            metadata.preprocess_pipeline_version == preprocess_pipeline_version() &&
            metadata.host_architecture == host_architecture() &&
            is_wasmtime_compatible(&metadata.wasmtime_compat_version) &&
            metadata.engine_config == *current_engine_cfg
    }

    #[inline]
    fn storage_key(&self, digest: B256) -> Key {
        digest.to_vec().into()
    }
}

fn artifact_version() -> u32 {
    ARTIFACT_VERSION
}

fn wasmtime_compat_version() -> &'static str {
    wasmtime::ModuleVersionStrategy::WasmtimeVersion.as_str()
}

fn is_wasmtime_compatible(version: &str) -> bool {
    let current_version = wasmtime_compat_version();
    //TODO: add proper checks
    current_version == version
}

fn host_architecture() -> &'static str {
    std::env::consts::ARCH
}

fn preprocess_pipeline_version() -> u32 {
    // Bump when the WASM preprocessing in lyquor-wasm (e.g. the atomics lowering) changes shape.
    0
}

/// Reject Lyquid images built against an LDK that this node cannot run.
///
/// The node's own LDK version is the `lyquid` crate it was compiled with. Pre-1.0, a minor bump
/// signals a breaking change, so the image must match the node's `major.minor`; from 1.0 on, the
/// node only has to be at least as new (same major, node minor >= image minor). Images without a
/// descriptor predate this scheme and are let through with a warning.
fn check_ldk_compatibility(wasm: &[u8]) -> Result<(), Error> {
    let node = lyquid::consts::LDK_VERSION;
    let image = match lyquor_wasm::read_ldk_descriptor(wasm) {
        LdkDescriptor::Absent => {
            tracing::warn!(
                class = %LogClass::NodeConfig,
                "Lyquid image lacks LDK version; assuming compatibility"
            );
            return Ok(());
        }
        LdkDescriptor::Unrecognized => {
            return Err(Error::IncompatibleLdk {
                image: "unrecognized".into(),
                node: node.into(),
                hint: "the image's LDK descriptor is newer than this node can decode; upgrade the node".into(),
            });
        }
        LdkDescriptor::Version(image) => image,
    };
    let incompatible = |hint: &str| Error::IncompatibleLdk {
        image: image.clone(),
        node: node.into(),
        hint: hint.into(),
    };
    let image_version = semver::Version::parse(&image)
        .map_err(|e| incompatible(&format!("cannot parse the image's LDK version: {e}")))?;
    let node_version = semver::Version::parse(node).expect("the node's own LDK version must be valid SemVer");

    if lyquor_wasm::ldk_versions_compatible(&image_version, &node_version) {
        tracing::debug!(ldk_version = %image, "LDK version accepted");
        Ok(())
    } else {
        Err(incompatible(&format!(
            "rebuild the Lyquid against lyquid {node} or upgrade the node"
        )))
    }
}
