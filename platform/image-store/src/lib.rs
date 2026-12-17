#![doc(html_no_source)] // remove it upon open-source

//! Filesystem repository for Lyquid image packs.
//!
//! `lyquor-image-store` stores pack blobs, manifests, tags, and upload state using the OCI
//! distribution layout expected by node and tooling code. It delegates pack encoding and digest
//! calculation to `lyquor-oci`, while this crate owns path layout, atomic blob writes, tag
//! registration, and repository-scoped lookup semantics.

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Context;
use async_trait::async_trait;
use lyquor_api::log::LogClass;
use lyquor_oci::pack::{
    LazyError as LazyPackError, LazyLyquidPack, LyquidPack, LyquidPackDigest, OciImageManifest, PackBlobReader,
    sha256_digest,
};
use lyquor_oci::{ArtifactError, OciArtifact};
use lyquor_primitives::{B256, Bytes, hex};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod oci;

pub use oci::{DirectoryOciStore, OciBlobUploadSession, OciDistributionStore, StoredBlob, StoredManifest};

/// Root directory for content-addressed OCI blobs.
pub(crate) const DISTRIBUTION_BLOBS_DIR: &str = "blobs";
/// Root directory for per-repository OCI metadata.
pub(crate) const DISTRIBUTION_REPOSITORIES_DIR: &str = "repositories";
/// Digest algorithm directory used by this store.
pub(crate) const BLOB_ALGORITHM_DIR: &str = "sha256";
/// File name that stores a blob's verified payload bytes.
pub(crate) const BLOB_DATA_FILE: &str = "data";
/// Root directory for temporary blob and upload files.
pub(crate) const TEMP_BLOBS_DIR: &str = "tmp";

/// Error type returned by directory-backed Lyquid image and OCI distribution operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Image not found.")]
    ImageNotFound,
    #[error("Blob `{0}` not found.")]
    BlobNotFound(String),
    #[error("Manifest `{reference}` not found in repository `{repository}`.")]
    ManifestNotFound { repository: String, reference: String },
    #[error("Blob upload `{0}` not found.")]
    UploadNotFound(String),
    #[error("Blob upload repository mismatch.\nExpected: {expected}\nActual: {actual}")]
    UploadRepositoryMismatch { expected: String, actual: String },
    #[error("Invalid repository `{0}`.")]
    InvalidRepository(String),
    #[error("Invalid OCI reference `{0}`.")]
    InvalidReference(String),
    #[error("Digest mismatch.\nExpected: {expected}\nActual: {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("Invalid image data in repository.\nDetail: {0}")]
    InvalidImage(String),
    #[error("Invalid OCI artifact.\nDetail: {0}")]
    InvalidArtifact(#[from] ArtifactError),
    #[error("Provider: {0}")]
    Provider(#[from] anyhow::Error),
}

/// Readable content-addressed repository for Lyquid image packs and OCI artifacts.
#[async_trait]
pub trait LyquidImageRepo: Send + Sync {
    /// Retrieves a lazy pack by image digest.
    async fn retrieve(&self, image_digest: B256) -> Result<LazyLyquidPack, Error>;
    /// Fetches a complete artifact while preserving its exact OCI bytes.
    async fn fetch_artifact(&self, image_digest: B256) -> Result<OciArtifact, Error>;
    /// Returns whether a pack exists for the given digest.
    async fn contains(&self, image_digest: B256) -> Result<bool, Error>;
}

/// Writable extension for Lyquid image repositories.
#[async_trait]
pub trait LyquidImageStore: LyquidImageRepo {
    /// Stores an artifact without changing its content-addressed bytes.
    async fn put_artifact(&self, artifact: OciArtifact) -> Result<(), anyhow::Error>;

    /// Converts a materialized pack into its canonical artifact and stores it.
    async fn put_pack(&self, pack: LyquidPack) -> Result<(), anyhow::Error> {
        self.put_artifact(OciArtifact::try_from(pack)?).await
    }
}

/// A local filesystem-backed content addressed image store.
///
/// The on-disk structure follows CNCF Distribution-style layout without the global prefix:
/// - `blobs/sha256/<2-char prefix>/<hex digest>/data`
/// - `repositories/` for registry metadata managed by `DirectoryOciStore`
pub struct DirectoryRepo {
    root: PathBuf,
}

struct DirectoryBlobReader {
    root: PathBuf,
}

impl DirectoryRepo {
    /// Opens or creates a directory-backed image repository at `root`.
    pub async fn new(root: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = root.as_ref().to_path_buf();
        if let Err(error) = Self::ensure_layout(&root).await {
            tracing::error!(
                path = %root.display(),
                operation = "open",
                class = %LogClass::NodeStorage,
                error = ?error,
                "image store operation failed"
            );
            return Err(error);
        }
        tracing::info!(path = %root.display(), "image store opened");
        Ok(Self { root })
    }

    async fn ensure_layout(root: &Path) -> anyhow::Result<()> {
        tokio::fs::create_dir_all(root.join(DISTRIBUTION_BLOBS_DIR).join(BLOB_ALGORITHM_DIR))
            .await
            .with_context(|| format!("Failed to create image blob directory at {}.", root.display()))?;
        tokio::fs::create_dir_all(root.join(DISTRIBUTION_REPOSITORIES_DIR))
            .await
            .with_context(|| format!("Failed to create image repository directory at {}.", root.display()))?;
        tokio::fs::create_dir_all(root.join(TEMP_BLOBS_DIR))
            .await
            .with_context(|| format!("Failed to create image temp directory at {}.", root.display()))?;
        Ok(())
    }

    /// Returns the repository root path.
    pub(crate) fn root_path(&self) -> &Path {
        &self.root
    }

    /// Returns the temp directory used for atomic blob writes and uploads.
    pub(crate) fn temp_blobs_dir(&self) -> PathBuf {
        self.root.join(TEMP_BLOBS_DIR)
    }

    /// Returns the canonical blob data path for `digest` under `root`.
    pub(crate) fn blob_data_path_under(root: &Path, digest: B256) -> PathBuf {
        let digest_hex = hex::encode(digest);
        let prefix = &digest_hex[..2];
        root.join(DISTRIBUTION_BLOBS_DIR)
            .join(BLOB_ALGORITHM_DIR)
            .join(prefix)
            .join(digest_hex)
            .join(BLOB_DATA_FILE)
    }

    /// Returns the canonical blob data path for `digest` in this repository.
    pub(crate) fn blob_data_path(&self, digest: B256) -> PathBuf {
        Self::blob_data_path_under(&self.root, digest)
    }

    /// Parses a `sha256:` OCI digest into the repository digest type.
    pub(crate) fn parse_oci_digest(digest: &str) -> Result<B256, Error> {
        LyquidPackDigest::from_oci_digest(digest)
            .map(|d| *d.digest())
            .map_err(|e| Error::InvalidReference(format!("Invalid OCI digest `{digest}`: {e}")))
    }

    /// Verifies that `data` hashes to `expected_digest`.
    pub(crate) fn verify_expected_digest(expected_digest: B256, data: &[u8]) -> Result<(), Error> {
        let actual = sha256_digest(data);
        let expected = format!("sha256:{}", hex::encode(expected_digest));
        if actual != expected {
            return Err(Error::DigestMismatch { expected, actual });
        }
        Ok(())
    }

    /// Builds a process-scoped temporary path for one write operation.
    pub(crate) fn temp_path(temp_root: &Path, kind: &str, suffix: &str) -> PathBuf {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        temp_root.join(format!(".tmp-{kind}-{}-{ts}-{suffix}", std::process::id()))
    }

    /// Writes a verified blob when it is not already present.
    pub(crate) async fn write_blob_if_absent(&self, digest: B256, data: &[u8]) -> anyhow::Result<()> {
        Self::verify_expected_digest(digest, data).map_err(anyhow::Error::from)?;
        let blob_path = self.blob_data_path(digest);
        if tokio::fs::try_exists(&blob_path)
            .await
            .with_context(|| format!("Failed to query blob path at {}.", blob_path.display()))?
        {
            return Ok(());
        }

        let parent = blob_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Invalid blob path (missing parent): {}", blob_path.display()))?;
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("Failed to create blob directory at {}.", parent.display()))?;
        let temp_root = self.temp_blobs_dir();
        tokio::fs::create_dir_all(&temp_root)
            .await
            .with_context(|| format!("Failed to create temp directory at {}.", temp_root.display()))?;

        let mut opened: Option<(PathBuf, tokio::fs::File)> = None;
        for _ in 0..8 {
            let candidate = Self::temp_path(&temp_root, "blob", &hex::encode(digest));
            match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
                .await
            {
                Ok(file) => {
                    opened = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    tokio::task::yield_now().await;
                }
                Err(e) => {
                    return Err(anyhow::Error::from(e))
                        .with_context(|| format!("Failed to create temporary blob file under {}.", parent.display()));
                }
            }
        }
        let (temp_path, mut temp_file) = opened.ok_or_else(|| {
            anyhow::anyhow!(
                "Failed to allocate unique temporary blob path under {}.",
                parent.display()
            )
        })?;

        temp_file
            .write_all(data)
            .await
            .with_context(|| format!("Failed to write temporary blob file under {}.", parent.display()))?;
        temp_file
            .sync_all()
            .await
            .with_context(|| format!("Failed to sync temporary blob file under {}.", parent.display()))?;
        drop(temp_file);

        match tokio::fs::rename(&temp_path, &blob_path).await {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let _ = tokio::fs::remove_file(&temp_path).await;
                Ok(())
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&temp_path).await;
                Err(anyhow::Error::from(e))
                    .with_context(|| format!("Failed to move blob into place at {}.", blob_path.display()))
            }
        }
    }

    /// Verifies a temporary upload file and moves it to the canonical blob path.
    pub(crate) async fn move_verified_blob_into_place(&self, temp_path: &Path, digest: B256) -> Result<(), Error> {
        let expected = format!("sha256:{}", hex::encode(digest));
        let mut file = tokio::fs::File::open(temp_path)
            .await
            .map_err(|e| Error::Provider(e.into()))?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer).await.map_err(|e| Error::Provider(e.into()))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
        if expected != actual {
            return Err(Error::DigestMismatch { expected, actual });
        }

        let blob_path = self.blob_data_path(digest);
        if tokio::fs::try_exists(&blob_path)
            .await
            .map_err(|e| Error::Provider(e.into()))?
        {
            return Ok(());
        }

        let parent = blob_path
            .parent()
            .ok_or_else(|| Error::Provider(anyhow::anyhow!("Invalid blob path: {}", blob_path.display())))?;
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| Error::Provider(e.into()))?;

        match tokio::fs::rename(temp_path, &blob_path).await {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(Error::Provider(e.into())),
        }
    }

    async fn write_blob_by_oci_digest(&self, digest: &str, data: &[u8]) -> Result<(), Error> {
        let digest = Self::parse_oci_digest(digest)?;
        self.write_blob_if_absent(digest, data).await.map_err(Error::from)
    }

    /// Reads and verifies the exact bytes stored under a repository digest.
    pub async fn read_blob_by_digest(&self, digest: B256) -> Result<Bytes, Error> {
        let blob_path = self.blob_data_path(digest);
        let data = tokio::fs::read(&blob_path).await.map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::BlobNotFound(format!("sha256:{}", hex::encode(digest))),
            _ => Error::Provider(e.into()),
        })?;
        Self::verify_expected_digest(digest, &data)?;
        Ok(Bytes::from(data))
    }

    async fn read_blob_by_oci_digest(&self, digest: &str, name: &str) -> Result<Vec<u8>, Error> {
        let digest = Self::parse_oci_digest(digest)?;
        let data = self.read_blob_by_digest(digest).await.map_err(|e| match e {
            Error::BlobNotFound(_) => Error::InvalidImage(format!(
                "Missing {name} blob at {}.",
                self.blob_data_path(digest).display()
            )),
            other => other,
        })?;
        Ok(data.to_vec())
    }

    async fn read_image_manifest(&self, image_digest: B256) -> Result<(Bytes, OciImageManifest), Error> {
        let manifest_bytes = match self.read_blob_by_digest(image_digest).await {
            Ok(bytes) => bytes,
            Err(Error::BlobNotFound(_)) => return Err(Error::ImageNotFound),
            Err(error) => return Err(error),
        };
        let manifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| Error::InvalidImage(format!("Cannot decode image manifest: {e}")))?;
        Ok((manifest_bytes, manifest))
    }

    /// Returns whether a blob exists for a `sha256:` OCI digest.
    pub(crate) async fn blob_exists_by_oci_digest(&self, digest: &str) -> Result<bool, Error> {
        let digest = Self::parse_oci_digest(digest)?;
        tokio::fs::try_exists(self.blob_data_path(digest))
            .await
            .map_err(|e| Error::Provider(e.into()))
    }
}

impl DirectoryBlobReader {
    fn new(root: PathBuf) -> Self {
        Self { root }
    }
}

#[async_trait]
impl PackBlobReader for DirectoryBlobReader {
    async fn read_blob(&self, digest: &str) -> Result<Bytes, LazyPackError> {
        let digest = LyquidPackDigest::from_oci_digest(digest)
            .map(|d| *d.digest())
            .map_err(|e| LazyPackError::BlobRead {
                digest: digest.to_owned(),
                detail: e.to_string(),
            })?;

        let blob_path = DirectoryRepo::blob_data_path_under(&self.root, digest);
        let data = tokio::fs::read(&blob_path).await.map_err(|e| LazyPackError::BlobRead {
            digest: format!("sha256:{}", hex::encode(digest)),
            detail: match e.kind() {
                ErrorKind::NotFound => format!("Blob not found at {}.", blob_path.display()),
                _ => e.to_string(),
            },
        })?;
        Ok(Bytes::from(data))
    }
}

#[async_trait]
impl LyquidImageRepo for DirectoryRepo {
    async fn retrieve(&self, image_digest: B256) -> Result<LazyLyquidPack, Error> {
        let (_, manifest) = self.read_image_manifest(image_digest).await.map_err(|e| match e {
            Error::DigestMismatch { .. } => Error::InvalidImage(format!(
                "Corrupted image manifest at {}: {e}",
                self.blob_data_path(image_digest).display()
            )),
            other => other,
        })?;
        let metadata_bytes = self.read_blob_by_oci_digest(&manifest.config.digest, "config").await?;

        let digest = LyquidPackDigest::new(image_digest);
        let reader = Arc::new(DirectoryBlobReader::new(self.root.clone()));

        LazyLyquidPack::from_manifest_and_config(manifest, &metadata_bytes, digest, reader)
            .map_err(|e| Error::InvalidImage(format!("Cannot assemble lazy image: {e}")))
    }

    async fn fetch_artifact(&self, image_digest: B256) -> Result<OciArtifact, Error> {
        let (manifest_bytes, manifest) = self.read_image_manifest(image_digest).await?;
        let config_bytes = Bytes::from(self.read_blob_by_oci_digest(&manifest.config.digest, "config").await?);
        let mut layer_bytes = Vec::with_capacity(manifest.layers.len());
        for (index, layer) in manifest.layers.iter().enumerate() {
            layer_bytes.push(Bytes::from(
                self.read_blob_by_oci_digest(&layer.digest, &format!("layer #{index}"))
                    .await?,
            ));
        }

        OciArtifact::from_parts(
            LyquidPackDigest::new(image_digest),
            manifest_bytes,
            config_bytes,
            layer_bytes,
        )
        .map_err(Into::into)
    }

    async fn contains(&self, image_digest: B256) -> Result<bool, Error> {
        tokio::fs::try_exists(self.blob_data_path(image_digest))
            .await
            .map_err(|e| Error::Provider(e.into()))
    }
}

#[async_trait]
impl LyquidImageStore for DirectoryRepo {
    async fn put_artifact(&self, artifact: OciArtifact) -> Result<(), anyhow::Error> {
        let image_digest = *artifact.digest().digest();
        let manifest = artifact.manifest();

        self.write_blob_by_oci_digest(&manifest.config.digest, artifact.config_bytes())
            .await
            .context("Cannot write config blob for image.")?;

        for (index, (descriptor, bytes)) in manifest.layers.iter().zip(artifact.layer_bytes()).enumerate() {
            self.write_blob_by_oci_digest(&descriptor.digest, bytes)
                .await
                .with_context(|| format!("Cannot write layer #{index} blob."))?;
        }

        // Write manifest last so its presence implies referenced blobs are already materialized.
        self.write_blob_if_absent(image_digest, artifact.manifest_bytes())
            .await?;
        Ok(())
    }
}
