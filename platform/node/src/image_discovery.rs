use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use futures::{Stream, StreamExt};
use lyquor_api::anyhow;
use lyquor_image_store::{DirectoryRepo, Error as ImageRepoError};
use lyquor_net::Hub;
use lyquor_oci::OciArtifact;
use lyquor_oci::pack::{LyquidPackDigest, OciImageManifest, sha256_digest};
use lyquor_primitives::{B256, Bytes, NodeID};
use lyquor_proto::internal::v1::{
    BlobChunk, FetchBlobRequest,
    lyquid_image_service_client::LyquidImageServiceClient,
    lyquid_image_service_server::{LyquidImageService, LyquidImageServiceServer},
};
use tonic::{Request, Response, Status};
use tower::Service;

const BLOB_CHUNK_SIZE: usize = 64 * 1024;
const MAX_PEER_BLOB_BYTES: usize = crate::http::MAX_BLOB_UPLOAD_CHUNK_BYTES;
const PEER_BLOB_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct PeerImageSource {
    hub: Arc<Hub>,
}

impl PeerImageSource {
    pub(crate) fn new(hub: Arc<Hub>) -> Self {
        Self { hub }
    }

    async fn fetch_artifact(&self, image_digest: B256) -> Result<OciArtifact, ImageRepoError> {
        let manifest_bytes = match self.fetch_blob(image_digest).await {
            Ok(bytes) => bytes,
            Err(ImageRepoError::BlobNotFound(_)) => return Err(ImageRepoError::ImageNotFound),
            Err(error) => return Err(error),
        };
        let manifest: OciImageManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|error| ImageRepoError::InvalidImage(format!("Cannot decode peer image manifest: {error}")))?;
        let config_bytes = self.fetch_descriptor_blob(&manifest.config.digest, "config").await?;
        let mut layer_bytes = Vec::with_capacity(manifest.layers.len());
        for (index, descriptor) in manifest.layers.iter().enumerate() {
            layer_bytes.push(
                self.fetch_descriptor_blob(&descriptor.digest, &format!("layer #{index}"))
                    .await?,
            );
        }

        OciArtifact::from_parts(
            LyquidPackDigest::new(image_digest),
            manifest_bytes,
            config_bytes,
            layer_bytes,
        )
        .map_err(Into::into)
    }

    async fn fetch_descriptor_blob(&self, digest: &str, name: &str) -> Result<Bytes, ImageRepoError> {
        let digest = LyquidPackDigest::from_oci_digest(digest)
            .map_err(|error| ImageRepoError::InvalidImage(format!("Invalid {name} digest: {error}")))?;
        self.fetch_blob(*digest.digest()).await
    }

    async fn fetch_blob(&self, digest: B256) -> Result<Bytes, ImageRepoError> {
        let peers = self.hub.get_peers().await;
        if peers.is_empty() {
            return Err(ImageRepoError::Provider(anyhow::anyhow!("no peers are connected")));
        }

        let hub = self.hub.clone();
        fetch_blob_from_peers(peers, digest, PEER_BLOB_FETCH_TIMEOUT, move |peer, digest| {
            let hub = hub.clone();
            async move { fetch_blob_from_peer(&hub, peer, digest).await }
        })
        .await
    }
}

impl Service<B256> for PeerImageSource {
    type Response = OciArtifact;
    type Error = ImageRepoError;
    type Future = BoxFuture<'static, Result<OciArtifact, ImageRepoError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, image_digest: B256) -> Self::Future {
        let source = self.clone();
        Box::pin(async move { source.fetch_artifact(image_digest).await })
    }
}

async fn fetch_blob_from_peers<F, Fut>(
    peers: Vec<NodeID>, digest: B256, fetch_timeout: Duration, mut fetch: F,
) -> Result<Bytes, ImageRepoError>
where
    F: FnMut(NodeID, B256) -> Fut,
    Fut: Future<Output = Result<Bytes, ImageRepoError>>,
{
    let mut failures = Vec::new();
    let mut all_not_found = true;
    // Hub peers retain the randomized iteration order established by the backing scc::HashMap.
    let peer_query_count = peers.len().div_ceil(5);
    for peer in peers.into_iter().take(peer_query_count) {
        match tokio::time::timeout(fetch_timeout, fetch(peer, digest)).await {
            Ok(Ok(bytes)) => return Ok(bytes),
            Ok(Err(error)) => {
                all_not_found &= matches!(&error, ImageRepoError::BlobNotFound(_));
                failures.push(format!("{peer}: {error}"));
            }
            Err(_) => {
                all_not_found = false;
                failures.push(format!("{peer}: blob fetch timed out after {fetch_timeout:?}"));
            }
        }
    }

    if all_not_found {
        return Err(ImageRepoError::BlobNotFound(
            LyquidPackDigest::new(digest).to_oci_digest(),
        ));
    }
    Err(ImageRepoError::Provider(anyhow::anyhow!(
        "no selected peer returned blob {digest:?}: {}",
        failures.join(", ")
    )))
}

#[derive(Clone)]
struct LyquidImageRpc {
    image_repo: Arc<DirectoryRepo>,
}

#[tonic::async_trait]
impl LyquidImageService for LyquidImageRpc {
    type FetchBlobStream = Pin<Box<dyn Stream<Item = Result<BlobChunk, Status>> + Send + 'static>>;

    async fn fetch_blob(&self, request: Request<FetchBlobRequest>) -> Result<Response<Self::FetchBlobStream>, Status> {
        let raw_digest = request.into_inner().digest;
        let digest = B256::try_from(raw_digest.as_slice())
            .map_err(|_| Status::invalid_argument("digest must contain exactly 32 bytes"))?;
        let blob = self
            .image_repo
            .read_blob_by_digest(digest)
            .await
            .map_err(image_repo_status)?;
        if blob.len() > MAX_PEER_BLOB_BYTES {
            return Err(Status::resource_exhausted(format!(
                "blob exceeds the {MAX_PEER_BLOB_BYTES}-byte peer transfer limit"
            )));
        }

        let stream = futures::stream::unfold((blob, 0), |(blob, offset)| async move {
            if offset == blob.len() {
                return None;
            }
            let end = (offset + BLOB_CHUNK_SIZE).min(blob.len());
            let chunk = BlobChunk {
                data: blob[offset..end].to_vec(),
            };
            Some((Ok(chunk), (blob, end)))
        });
        Ok(Response::new(Box::pin(stream)))
    }
}

fn image_repo_status(error: ImageRepoError) -> Status {
    match error {
        ImageRepoError::ImageNotFound | ImageRepoError::BlobNotFound(_) => Status::not_found("blob not found"),
        error => Status::internal(format!("failed to read local image repository: {error}")),
    }
}

pub(crate) fn serve_image_service(hub: &Hub, image_repo: Arc<DirectoryRepo>) {
    hub.serve_rpc(LyquidImageServiceServer::new(LyquidImageRpc { image_repo }));
}

async fn fetch_blob_from_peer(hub: &Hub, peer: NodeID, digest: B256) -> Result<Bytes, ImageRepoError> {
    let outbound = hub
        .outbound(&peer)
        .map_err(|error| ImageRepoError::Provider(anyhow::anyhow!(error.to_string())))?;
    let mut client = LyquidImageServiceClient::new(outbound);
    let response = client
        .fetch_blob(FetchBlobRequest {
            digest: digest.to_vec(),
        })
        .await
        .map_err(|error| match error.code() {
            tonic::Code::NotFound => ImageRepoError::BlobNotFound(LyquidPackDigest::new(digest).to_oci_digest()),
            _ => ImageRepoError::Provider(error.into()),
        })?;
    let bytes = collect_blob(response.into_inner(), MAX_PEER_BLOB_BYTES).await?;
    validate_blob_digest(digest, bytes)
}

async fn collect_blob<S>(mut stream: S, max_bytes: usize) -> Result<Bytes, ImageRepoError>
where
    S: Stream<Item = Result<BlobChunk, Status>> + Unpin,
{
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| ImageRepoError::Provider(error.into()))?;
        if chunk.data.len() > max_bytes.saturating_sub(bytes.len()) {
            return Err(ImageRepoError::InvalidImage(format!(
                "peer blob exceeds the {max_bytes}-byte transfer limit"
            )));
        }
        bytes.extend_from_slice(&chunk.data);
    }
    Ok(bytes.into())
}

fn validate_blob_digest(digest: B256, bytes: Bytes) -> Result<Bytes, ImageRepoError> {
    let expected = LyquidPackDigest::new(digest).to_oci_digest();
    let actual = sha256_digest(&bytes);
    if actual != expected {
        return Err(ImageRepoError::DigestMismatch { expected, actual });
    }
    Ok(bytes)
}
