use std::{
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use anyhow::Context;
use async_trait::async_trait;
use lyquor_oci::pack::{OciImageManifest, sha256_digest};
use lyquor_primitives::{B256, Bytes, hex};
use tokio::io::AsyncWriteExt;

use crate::{BLOB_ALGORITHM_DIR, DISTRIBUTION_REPOSITORIES_DIR, DirectoryRepo, Error};

const DEFAULT_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const UPLOAD_ID_VERSION: &str = "v1";
const UPLOAD_FILE_PREFIX: &str = ".tmp-upload-";
const MAX_TAG_LENGTH: usize = 128;

/// Repository directory that contains OCI manifest metadata.
pub const MANIFESTS_DIR: &str = "_manifests";
/// Repository directory that contains digest-addressed manifest revisions.
pub const MANIFEST_REVISIONS_DIR: &str = "revisions";
/// Repository directory that contains tag metadata.
pub const MANIFEST_TAGS_DIR: &str = "tags";
/// Directory name used for the currently selected tag target.
pub const CURRENT_DIR: &str = "current";
/// File name that stores a link target digest.
pub const LINK_FILE: &str = "link";

/// In-progress OCI blob upload tracked by the directory-backed store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciBlobUploadSession {
    pub id: String,
    pub repository: String,
    pub size: u64,
}

/// Manifest bytes and metadata loaded from an OCI repository.
#[derive(Debug, Clone)]
pub struct StoredManifest {
    pub digest: B256,
    pub media_type: String,
    pub bytes: Bytes,
}

/// Blob metadata loaded from the content-addressed store.
#[derive(Debug, Clone)]
pub struct StoredBlob {
    pub digest: B256,
    pub path: PathBuf,
    pub size: u64,
}

/// Minimal OCI Distribution storage contract implemented by the local directory store.
#[async_trait]
pub trait OciDistributionStore: Send + Sync {
    /// Loads blob metadata by OCI digest.
    async fn get_blob(&self, digest: &str) -> Result<StoredBlob, Error>;
    /// Loads a manifest by repository and digest or tag reference.
    async fn get_manifest(&self, repository: &str, reference: &str) -> Result<StoredManifest, Error>;
    /// Stores a manifest and attaches it to the supplied repository reference.
    async fn put_manifest(
        &self, repository: &str, reference: &str, manifest_bytes: &[u8],
    ) -> Result<StoredManifest, Error>;
    /// Starts a resumable blob upload for a repository.
    async fn start_blob_upload(&self, repository: &str) -> Result<OciBlobUploadSession, Error>;
    /// Appends one chunk to an existing blob upload.
    async fn append_blob_upload(
        &self, repository: &str, upload_id: &str, chunk: &[u8],
    ) -> Result<OciBlobUploadSession, Error>;
    /// Finalizes a blob upload, verifies its digest, and installs the blob.
    async fn finalize_blob_upload(
        &self, repository: &str, upload_id: &str, digest: &str, final_chunk: Option<&[u8]>,
    ) -> Result<B256, Error>;
}

/// OCI Distribution adapter backed by a `DirectoryRepo`.
#[derive(Clone)]
pub struct DirectoryOciStore {
    repo: Arc<DirectoryRepo>,
}

struct UploadState {
    repository: String,
    id: String,
    temp_path: PathBuf,
    size: u64,
}

impl DirectoryOciStore {
    /// Creates an OCI store view over a directory repository.
    pub fn new(repo: Arc<DirectoryRepo>) -> Self {
        Self { repo }
    }

    fn repository_root(&self, repository: &str) -> Result<PathBuf, Error> {
        let repository = repository.trim_matches('/');
        if repository.is_empty() {
            return Err(Error::InvalidRepository(repository.to_owned()));
        }

        let mut path = self.repo.root_path().join(DISTRIBUTION_REPOSITORIES_DIR);
        for component in Path::new(repository).components() {
            match component {
                Component::Normal(seg) => {
                    let seg = seg
                        .to_str()
                        .ok_or_else(|| Error::InvalidRepository(repository.to_owned()))?;
                    if seg.is_empty() || seg == "." || seg == ".." {
                        return Err(Error::InvalidRepository(repository.to_owned()));
                    }
                    path.push(seg);
                }
                _ => return Err(Error::InvalidRepository(repository.to_owned())),
            }
        }
        Ok(path)
    }

    fn validate_tag(reference: &str) -> Result<&str, Error> {
        if reference.is_empty() || reference.len() > MAX_TAG_LENGTH {
            return Err(Error::InvalidReference(reference.to_owned()));
        }

        let mut chars = reference.chars();
        let Some(first) = chars.next() else {
            return Err(Error::InvalidReference(reference.to_owned()));
        };
        if !matches!(first, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_') {
            return Err(Error::InvalidReference(reference.to_owned()));
        }
        if chars.any(|c| !matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | '.' | '-')) {
            return Err(Error::InvalidReference(reference.to_owned()));
        }
        Ok(reference)
    }

    fn revision_link_path(&self, repository: &str, digest: B256) -> Result<PathBuf, Error> {
        Ok(self
            .repository_root(repository)?
            .join(MANIFESTS_DIR)
            .join(MANIFEST_REVISIONS_DIR)
            .join(BLOB_ALGORITHM_DIR)
            .join(hex::encode(digest))
            .join(LINK_FILE))
    }

    fn tag_link_path(&self, repository: &str, tag: &str) -> Result<PathBuf, Error> {
        let tag = Self::validate_tag(tag)?;
        Ok(self
            .repository_root(repository)?
            .join(MANIFESTS_DIR)
            .join(MANIFEST_TAGS_DIR)
            .join(tag)
            .join(CURRENT_DIR)
            .join(LINK_FILE))
    }

    async fn write_link(&self, link_path: &Path, target: &str) -> anyhow::Result<()> {
        let parent = link_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Invalid link path (missing parent): {}", link_path.display()))?;
        tokio::fs::create_dir_all(parent).await.with_context(|| {
            format!(
                "Failed to create repository metadata directory at {}.",
                parent.display()
            )
        })?;

        let temp_root = self.repo.temp_blobs_dir();
        tokio::fs::create_dir_all(&temp_root)
            .await
            .with_context(|| format!("Failed to create temp directory at {}.", temp_root.display()))?;
        let temp_path = DirectoryRepo::temp_path(&temp_root, "link", "manifest");

        tokio::fs::write(&temp_path, target.as_bytes())
            .await
            .with_context(|| format!("Failed to write temporary repository link at {}.", temp_path.display()))?;
        tokio::fs::rename(&temp_path, link_path)
            .await
            .with_context(|| format!("Failed to move repository link into place at {}.", link_path.display()))?;

        Ok(())
    }

    async fn read_link(&self, link_path: &Path) -> Result<String, Error> {
        let data = tokio::fs::read(link_path).await.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::ManifestNotFound {
                repository: String::new(),
                reference: link_path.display().to_string(),
            },
            _ => Error::Provider(e.into()),
        })?;
        let link = String::from_utf8(data)
            .map_err(|e| Error::InvalidImage(format!("Invalid repository metadata at {}: {e}", link_path.display())))?;
        Ok(link.trim().to_owned())
    }

    fn manifest_media_type(manifest: &OciImageManifest) -> String {
        manifest
            .media_type
            .clone()
            .unwrap_or_else(|| DEFAULT_MANIFEST_MEDIA_TYPE.to_owned())
    }

    async fn load_manifest_by_digest_with_context(
        &self, repository: &str, reference: &str, digest: B256,
    ) -> Result<StoredManifest, Error> {
        let bytes = self.repo.read_blob_by_digest(digest).await.map_err(|e| match e {
            Error::BlobNotFound(_) => Error::ManifestNotFound {
                repository: repository.to_owned(),
                reference: reference.to_owned(),
            },
            other => other,
        })?;
        let manifest: OciImageManifest = serde_json::from_slice(bytes.as_ref()).map_err(|e| {
            Error::InvalidImage(format!(
                "Manifest blob sha256:{} is not a valid OCI image manifest: {e}",
                hex::encode(digest)
            ))
        })?;
        Ok(StoredManifest {
            digest,
            media_type: Self::manifest_media_type(&manifest),
            bytes,
        })
    }

    async fn resolve_manifest_digest(&self, repository: &str, reference: &str) -> Result<B256, Error> {
        if let Ok(digest) = DirectoryRepo::parse_oci_digest(reference) {
            self.repository_root(repository)?;
            return Ok(digest);
        }

        let tag_link = self.tag_link_path(repository, reference)?;
        let link = self.read_link(&tag_link).await.map_err(|e| match e {
            Error::ManifestNotFound { .. } => Error::ManifestNotFound {
                repository: repository.to_owned(),
                reference: reference.to_owned(),
            },
            other => other,
        })?;
        DirectoryRepo::parse_oci_digest(&link)
    }

    async fn verify_manifest_blobs_exist(&self, manifest: &OciImageManifest) -> Result<(), Error> {
        if !self.repo.blob_exists_by_oci_digest(&manifest.config.digest).await? {
            return Err(Error::InvalidImage(format!(
                "Manifest references missing config blob {}.",
                manifest.config.digest
            )));
        }

        for layer in &manifest.layers {
            if !self.repo.blob_exists_by_oci_digest(&layer.digest).await? {
                return Err(Error::InvalidImage(format!(
                    "Manifest references missing layer blob {}.",
                    layer.digest
                )));
            }
        }

        Ok(())
    }

    fn encode_upload_id(repository: &str, file_name: &str) -> String {
        format!(
            "{UPLOAD_ID_VERSION}.{}.{}",
            hex::encode(repository.as_bytes()),
            hex::encode(file_name.as_bytes())
        )
    }

    fn decode_upload_id(upload_id: &str) -> Result<(String, String), Error> {
        let mut parts = upload_id.split('.');
        let version = parts.next();
        let repository_hex = parts.next();
        let file_name_hex = parts.next();
        if version != Some(UPLOAD_ID_VERSION) ||
            repository_hex.is_none() ||
            file_name_hex.is_none() ||
            parts.next().is_some()
        {
            return Err(Error::UploadNotFound(upload_id.to_owned()));
        }

        let repository_bytes = hex::decode(repository_hex.expect("checked above"))
            .map_err(|_| Error::UploadNotFound(upload_id.to_owned()))?;
        let file_name_bytes = hex::decode(file_name_hex.expect("checked above"))
            .map_err(|_| Error::UploadNotFound(upload_id.to_owned()))?;
        let repository =
            String::from_utf8(repository_bytes).map_err(|_| Error::UploadNotFound(upload_id.to_owned()))?;
        let file_name = String::from_utf8(file_name_bytes).map_err(|_| Error::UploadNotFound(upload_id.to_owned()))?;
        Ok((repository, file_name))
    }

    fn upload_temp_path(&self, file_name: &str) -> Result<PathBuf, Error> {
        // Upload IDs are client-visible and self-describing. Only accept a single
        // basename with the dedicated upload prefix before joining under temp_blobs_dir.
        if !file_name.starts_with(UPLOAD_FILE_PREFIX) {
            return Err(Error::UploadNotFound(file_name.to_owned()));
        }
        match Path::new(file_name).components().next() {
            Some(Component::Normal(_)) => {}
            _ => return Err(Error::UploadNotFound(file_name.to_owned())),
        }
        if Path::new(file_name).components().count() != 1 {
            return Err(Error::UploadNotFound(file_name.to_owned()));
        }
        Ok(self.repo.temp_blobs_dir().join(file_name))
    }

    async fn load_upload(&self, repository: &str, upload_id: &str) -> Result<UploadState, Error> {
        let (expected_repository, file_name) = Self::decode_upload_id(upload_id)?;
        if expected_repository != repository {
            return Err(Error::UploadRepositoryMismatch {
                expected: expected_repository,
                actual: repository.to_owned(),
            });
        }

        let temp_path = self.upload_temp_path(&file_name)?;
        let metadata = tokio::fs::metadata(&temp_path).await.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::UploadNotFound(upload_id.to_owned()),
            _ => Error::Provider(e.into()),
        })?;

        Ok(UploadState {
            repository: repository.to_owned(),
            id: upload_id.to_owned(),
            temp_path,
            size: metadata.len(),
        })
    }

    async fn create_upload_file(&self, repository: &str) -> Result<UploadState, Error> {
        self.repository_root(repository)?;
        let temp_root = self.repo.temp_blobs_dir();
        tokio::fs::create_dir_all(&temp_root)
            .await
            .map_err(|e| Error::Provider(e.into()))?;

        for _ in 0..8 {
            let candidate = DirectoryRepo::temp_path(&temp_root, "upload", "blob");
            let Some(file_name) = candidate.file_name().and_then(|name| name.to_str()) else {
                return Err(Error::Provider(anyhow::anyhow!(
                    "Failed to derive upload file name from {}.",
                    candidate.display()
                )));
            };

            match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
                .await
            {
                Ok(file) => {
                    file.sync_all().await.map_err(|e| Error::Provider(e.into()))?;
                    return Ok(UploadState {
                        repository: repository.to_owned(),
                        id: Self::encode_upload_id(repository, file_name),
                        temp_path: candidate,
                        size: 0,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    tokio::task::yield_now().await;
                }
                Err(e) => return Err(Error::Provider(e.into())),
            }
        }

        Err(Error::Provider(anyhow::anyhow!(
            "Failed to allocate a unique upload file under {}.",
            temp_root.display()
        )))
    }
}

#[async_trait]
impl OciDistributionStore for DirectoryOciStore {
    async fn get_blob(&self, digest: &str) -> Result<StoredBlob, Error> {
        let digest = DirectoryRepo::parse_oci_digest(digest)?;
        let path = self.repo.blob_data_path(digest);
        let metadata = tokio::fs::metadata(&path).await.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::BlobNotFound(format!("sha256:{}", hex::encode(digest))),
            _ => Error::Provider(e.into()),
        })?;
        Ok(StoredBlob {
            digest,
            path,
            size: metadata.len(),
        })
    }

    async fn get_manifest(&self, repository: &str, reference: &str) -> Result<StoredManifest, Error> {
        let digest = self.resolve_manifest_digest(repository, reference).await?;
        self.load_manifest_by_digest_with_context(repository, reference, digest)
            .await
    }

    async fn put_manifest(
        &self, repository: &str, reference: &str, manifest_bytes: &[u8],
    ) -> Result<StoredManifest, Error> {
        let manifest: OciImageManifest = serde_json::from_slice(manifest_bytes)
            .map_err(|e| Error::InvalidImage(format!("Cannot decode OCI image manifest: {e}")))?;
        self.verify_manifest_blobs_exist(&manifest).await?;

        let digest_str = sha256_digest(manifest_bytes);
        let digest = DirectoryRepo::parse_oci_digest(&digest_str)?;
        if let Ok(expected_digest) = DirectoryRepo::parse_oci_digest(reference) {
            if expected_digest != digest {
                return Err(Error::DigestMismatch {
                    expected: format!("sha256:{}", hex::encode(expected_digest)),
                    actual: digest_str,
                });
            }
        } else {
            Self::validate_tag(reference)?;
        }

        self.repo
            .write_blob_if_absent(digest, manifest_bytes)
            .await
            .map_err(Error::from)?;
        let revision_link = self.revision_link_path(repository, digest)?;
        self.write_link(&revision_link, &format!("sha256:{}", hex::encode(digest)))
            .await
            .map_err(Error::from)?;

        if DirectoryRepo::parse_oci_digest(reference).is_err() {
            let tag_link = self.tag_link_path(repository, reference)?;
            self.write_link(&tag_link, &format!("sha256:{}", hex::encode(digest)))
                .await
                .map_err(Error::from)?;
        }

        Ok(StoredManifest {
            digest,
            media_type: Self::manifest_media_type(&manifest),
            bytes: Bytes::from(manifest_bytes.to_vec()),
        })
    }

    async fn start_blob_upload(&self, repository: &str) -> Result<OciBlobUploadSession, Error> {
        let upload = self.create_upload_file(repository).await?;

        Ok(OciBlobUploadSession {
            id: upload.id,
            repository: upload.repository,
            size: upload.size,
        })
    }

    async fn append_blob_upload(
        &self, repository: &str, upload_id: &str, chunk: &[u8],
    ) -> Result<OciBlobUploadSession, Error> {
        let upload = self.load_upload(repository, upload_id).await?;
        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .open(&upload.temp_path)
            .await
            .map_err(|e| Error::Provider(e.into()))?;
        file.write_all(chunk).await.map_err(|e| Error::Provider(e.into()))?;
        file.sync_all().await.map_err(|e| Error::Provider(e.into()))?;
        let size = upload.size + chunk.len() as u64;

        Ok(OciBlobUploadSession {
            id: upload.id,
            repository: upload.repository,
            size,
        })
    }

    async fn finalize_blob_upload(
        &self, repository: &str, upload_id: &str, digest: &str, final_chunk: Option<&[u8]>,
    ) -> Result<B256, Error> {
        let upload = self.load_upload(repository, upload_id).await?;
        let digest = DirectoryRepo::parse_oci_digest(digest)?;
        {
            if let Some(chunk) = final_chunk {
                let mut file = tokio::fs::OpenOptions::new()
                    .append(true)
                    .open(&upload.temp_path)
                    .await
                    .map_err(|e| Error::Provider(e.into()))?;
                file.write_all(chunk).await.map_err(|e| Error::Provider(e.into()))?;
                file.sync_all().await.map_err(|e| Error::Provider(e.into()))?;
            }
        }

        let temp_path = upload.temp_path.clone();

        let result = self
            .repo
            .move_verified_blob_into_place(&temp_path, digest)
            .await
            .map(|_| digest);
        let _ = tokio::fs::remove_file(&temp_path).await;
        result
    }
}
