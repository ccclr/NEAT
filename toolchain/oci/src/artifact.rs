use bytes::Bytes;
use oci_client::manifest::OciImageManifest;
use thiserror::Error;

use crate::pack::{LyquidPackDigest, sha256_digest};

/// Errors returned while validating or materializing an OCI artifact.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Invalid OCI manifest.\nDetail: {0}")]
    InvalidManifest(String),
    #[error("OCI artifact layer count mismatch.\nExpected: {expected}\nActual: {actual}")]
    LayerCountMismatch { expected: usize, actual: usize },
    #[error("OCI blob digest mismatch.\nExpected: {expected}\nActual: {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("OCI blob size mismatch.\nExpected: {expected}\nActual: {actual}")]
    SizeMismatch { expected: i64, actual: i64 },
    #[error("Invalid Lyquid pack.\nDetail: {0}")]
    InvalidLyquidPack(String),
}

/// Exact bytes of a complete, content-addressed OCI image.
///
/// Direct artifact storage and transfer preserve these bytes. Converting through
/// [`crate::pack::LyquidPack`] preserves semantic content, but may produce a different canonical
/// byte representation and therefore a different digest when converted back.
#[derive(Clone, Debug)]
pub struct OciArtifact {
    digest: LyquidPackDigest,
    manifest: OciImageManifest,
    manifest_bytes: Bytes,
    config_bytes: Bytes,
    layer_bytes: Vec<Bytes>,
}

impl OciArtifact {
    /// Validate exact OCI bytes against the requested manifest digest and its descriptors.
    pub fn from_parts(
        digest: LyquidPackDigest, manifest_bytes: Bytes, config_bytes: Bytes, layer_bytes: Vec<Bytes>,
    ) -> Result<Self, Error> {
        verify_digest(&digest.to_oci_digest(), &manifest_bytes)?;
        let manifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|error| Error::InvalidManifest(format!("Cannot decode image manifest: {error}")))?;
        Self::from_parsed_parts(digest, manifest, manifest_bytes, config_bytes, layer_bytes)
    }

    pub(crate) fn from_parsed_parts(
        digest: LyquidPackDigest, manifest: OciImageManifest, manifest_bytes: Bytes, config_bytes: Bytes,
        layer_bytes: Vec<Bytes>,
    ) -> Result<Self, Error> {
        if manifest.layers.len() != layer_bytes.len() {
            return Err(Error::LayerCountMismatch {
                expected: manifest.layers.len(),
                actual: layer_bytes.len(),
            });
        }

        verify_descriptor(&manifest.config.digest, manifest.config.size, &config_bytes)?;
        for (descriptor, bytes) in manifest.layers.iter().zip(&layer_bytes) {
            verify_descriptor(&descriptor.digest, descriptor.size, bytes)?;
        }

        Ok(Self {
            digest,
            manifest,
            manifest_bytes,
            config_bytes,
            layer_bytes,
        })
    }

    /// Return the digest of the exact manifest bytes.
    pub fn digest(&self) -> &LyquidPackDigest {
        &self.digest
    }

    /// Return the parsed OCI image manifest.
    pub fn manifest(&self) -> &OciImageManifest {
        &self.manifest
    }

    /// Return the exact OCI manifest bytes.
    pub fn manifest_bytes(&self) -> &Bytes {
        &self.manifest_bytes
    }

    /// Return the exact OCI config bytes.
    pub fn config_bytes(&self) -> &Bytes {
        &self.config_bytes
    }

    /// Return the exact OCI layer bytes in manifest order.
    pub fn layer_bytes(&self) -> &[Bytes] {
        &self.layer_bytes
    }

    pub(crate) fn into_parts(self) -> (LyquidPackDigest, OciImageManifest, Bytes, Vec<Bytes>) {
        (self.digest, self.manifest, self.config_bytes, self.layer_bytes)
    }
}

fn verify_descriptor(digest: &str, size: i64, bytes: &[u8]) -> Result<(), Error> {
    verify_digest(digest, bytes)?;
    let actual = i64::try_from(bytes.len()).map_err(|_| Error::SizeMismatch {
        expected: size,
        actual: i64::MAX,
    })?;
    if size != actual {
        return Err(Error::SizeMismatch { expected: size, actual });
    }
    Ok(())
}

fn verify_digest(expected: &str, bytes: &[u8]) -> Result<(), Error> {
    let actual = sha256_digest(bytes);
    if expected != actual {
        return Err(Error::DigestMismatch {
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}
