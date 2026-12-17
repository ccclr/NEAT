use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use lyquor_api::log::LogClass;
use lyquor_image_store::{Error as ImageRepoError, LyquidImageStore};
use lyquor_oci::OciArtifact;
use lyquor_oci::pack::LyquidPackDigest;
use lyquor_oci::registry::{OCIRegistryClient, PinnedImage};
use lyquor_primitives::{B256, Bytes};
use thiserror::Error;
use tower::util::rng::HasherRng;
use tower::{
    Layer, Service,
    retry::{
        Policy, RetryLayer,
        backoff::{Backoff, ExponentialBackoff, ExponentialBackoffMaker, MakeBackoff},
    },
    util::{BoxCloneSyncService, ServiceExt},
};

const INITIAL_IMAGE_PULL_RETRY_DELAY: Duration = Duration::from_millis(250);
const MAX_IMAGE_PULL_RETRY_DELAY: Duration = Duration::from_secs(30);
const IMAGE_PULL_RETRY_JITTER: f64 = 0.2;

type RepoHintsByDigest = Arc<RwLock<HashMap<B256, Vec<String>>>>;
type OciCandidatePullService = BoxCloneSyncService<RemoteImagePullRequest, OciArtifact, ImagePullError>;
/// Fallback artifact source tried after configured OCI repositories.
pub type ImageArtifactSource = BoxCloneSyncService<B256, OciArtifact, ImageRepoError>;
type DefaultImagePullRetry = ImagePullRetry<ExponentialBackoff<HasherRng>>;

/// Errors returned while resolving or pulling Lyquid images.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Image repository lookup: {0}")]
    ImageRepo(#[from] ImageRepoError),
    #[error("Failed to store resolved image in the local repository.\nDetail: {0}")]
    ImageRepoWrite(String),
    #[error("No image source candidates are known for digest {0:?}.")]
    NoCandidates(B256),
    #[error("Failed to resolve image digest {image_digest:?}.\nAttempts: {attempts}")]
    ResolveFailed { image_digest: B256, attempts: String },
}

#[derive(Debug, Error)]
enum ImagePullError {
    #[error("Invalid pull reference: {0}")]
    InvalidReference(String),
    #[error("Pull failed: {0}")]
    Pull(String),
}

#[derive(Clone, Debug)]
struct ImagePullRequest {
    image_digest: B256,
    attempt: u64,
}

impl ImagePullRequest {
    fn new(image_digest: B256) -> Self {
        Self {
            image_digest,
            attempt: 1,
        }
    }
}

#[derive(Clone, Debug)]
struct RemoteImagePullRequest {
    repo_hint: String,
    image_digest: B256,
}

#[derive(Clone, Debug)]
struct ImagePullRetry<B> {
    backoff: B,
}

/// Locally resolved Lyquid image content ready for VM startup.
#[derive(Clone, Debug)]
pub struct ResolvedImage {
    pub wasm: Bytes,
    pub wasm_digest: B256,
    pub assets: BTreeMap<String, Bytes>,
}

/// Resolves Lyquid images from local storage and optional remote OCI repositories.
pub struct ImageResolver {
    image_repo: Arc<dyn LyquidImageStore>,
    repo_hints_by_digest: RepoHintsByDigest,
    image_pull_service: ImagePullAttemptService,
}

impl ImageResolver {
    /// Create an image resolver with OCI candidate pull support.
    pub fn new(image_repo: Arc<dyn LyquidImageStore>, fallback_repository_roots: Vec<String>) -> Self {
        Self::with_oci_candidate_pull_service(
            image_repo,
            fallback_repository_roots,
            None,
            BoxCloneSyncService::new(OciImagePullService),
        )
    }

    /// Create an image resolver with a fallback artifact source tried after all OCI repositories.
    pub fn new_with_fallback_artifact_source(
        image_repo: Arc<dyn LyquidImageStore>, fallback_repository_roots: Vec<String>,
        fallback_artifact_source: ImageArtifactSource,
    ) -> Self {
        Self::with_oci_candidate_pull_service(
            image_repo,
            fallback_repository_roots,
            Some(fallback_artifact_source),
            BoxCloneSyncService::new(OciImagePullService),
        )
    }

    fn with_oci_candidate_pull_service(
        image_repo: Arc<dyn LyquidImageStore>, fallback_repository_roots: Vec<String>,
        fallback_artifact_source: Option<ImageArtifactSource>, oci_candidate_pull_service: OciCandidatePullService,
    ) -> Self {
        let repo_hints_by_digest = Arc::new(RwLock::new(HashMap::new()));
        let fallback_repository_roots = Arc::<[String]>::from(fallback_repository_roots);
        Self {
            image_repo: image_repo.clone(),
            repo_hints_by_digest: repo_hints_by_digest.clone(),
            image_pull_service: ImagePullAttemptService {
                image_repo,
                repo_hints_by_digest,
                fallback_repository_roots,
                fallback_artifact_source,
                oci_candidate_pull_service,
            },
        }
    }

    /// Return the local image repository used by this resolver.
    pub fn image_repo(&self) -> Arc<dyn LyquidImageStore> {
        self.image_repo.clone()
    }

    /// Ensure an image digest is present in the local repository.
    pub async fn ensure_local(&self, image_digest: B256) -> Result<(), Error> {
        self.image_pull_service
            .clone()
            .oneshot(ImagePullRequest::new(image_digest))
            .await
    }

    /// Ensure an image is local and then load its WASM and assets.
    pub async fn resolve(&self, image_digest: B256) -> Result<ResolvedImage, Error> {
        self.ensure_local(image_digest).await?;
        self.load_local(image_digest).await
    }

    /// Resolve an image using the configured remote pull retry policy.
    pub async fn resolve_with_pull_retry(&self, image_digest: B256) -> Result<ResolvedImage, Error> {
        self.resolve_with_pull_retry_policy(image_digest, default_image_pull_retry_policy())
            .await
    }

    async fn resolve_with_pull_retry_policy<P>(
        &self, image_digest: B256, retry_policy: P,
    ) -> Result<ResolvedImage, Error>
    where
        P: Policy<ImagePullRequest, (), Error> + Clone,
    {
        self.ensure_local_with_pull_retry(image_digest, retry_policy).await?;
        self.load_local(image_digest).await
    }

    async fn ensure_local_with_pull_retry<P>(&self, image_digest: B256, retry_policy: P) -> Result<(), Error>
    where
        P: Policy<ImagePullRequest, (), Error> + Clone,
    {
        RetryLayer::new(retry_policy)
            .layer(self.image_pull_service.clone())
            .oneshot(ImagePullRequest::new(image_digest))
            .await
    }

    async fn load_local(&self, image_digest: B256) -> Result<ResolvedImage, Error> {
        let image_pack = self.image_repo.retrieve(image_digest).await?;
        let wasm = image_pack
            .load_wasm()
            .await
            .map_err(|e| ImageRepoError::InvalidImage(e.to_string()))?;
        let wasm_digest = image_pack
            .wasm_digest()
            .map_err(|e| ImageRepoError::InvalidImage(e.to_string()))?;
        let assets = image_pack
            .load_assets()
            .await
            .map_err(|e| ImageRepoError::InvalidImage(e.to_string()))?;

        Ok(ResolvedImage {
            wasm,
            wasm_digest,
            assets,
        })
    }

    /// Remember a repository hint to try first for future pulls of a digest.
    pub fn remember_repository_hint(&self, image_digest: B256, repo_hint: &str) {
        remember_repository_hint(&self.repo_hints_by_digest, image_digest, repo_hint);
    }
}

#[derive(Clone)]
struct ImagePullAttemptService {
    image_repo: Arc<dyn LyquidImageStore>,
    repo_hints_by_digest: RepoHintsByDigest,
    fallback_repository_roots: Arc<[String]>,
    fallback_artifact_source: Option<ImageArtifactSource>,
    oci_candidate_pull_service: OciCandidatePullService,
}

impl Service<ImagePullRequest> for ImagePullAttemptService {
    type Response = ();
    type Error = Error;
    type Future = BoxFuture<'static, Result<(), Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: ImagePullRequest) -> Self::Future {
        let image_repo = self.image_repo.clone();
        let repo_hints_by_digest = self.repo_hints_by_digest.clone();
        let fallback_repository_roots = self.fallback_repository_roots.clone();
        let fallback_artifact_source = self.fallback_artifact_source.clone();
        let oci_candidate_pull_service = self.oci_candidate_pull_service.clone();

        Box::pin(async move {
            let image_digest = request.image_digest;
            if image_repo.contains(image_digest).await? {
                return Ok(());
            }

            let mut failures = Vec::new();
            let candidates = repository_candidates(&repo_hints_by_digest, &fallback_repository_roots, image_digest);
            for candidate in candidates {
                tracing::debug!(
                    image_digest = %image_digest,
                    repository = %candidate,
                    "resolving Lyquid image"
                );
                let pull_request = RemoteImagePullRequest {
                    repo_hint: candidate.clone(),
                    image_digest,
                };
                match oci_candidate_pull_service.clone().oneshot(pull_request).await {
                    Ok(artifact) => {
                        image_repo
                            .put_artifact(artifact)
                            .await
                            .map_err(|e| Error::ImageRepoWrite(e.to_string()))?;
                        remember_repository_hint(&repo_hints_by_digest, image_digest, &candidate);
                        return Ok(());
                    }
                    Err(err) => failures.push(format!("{candidate} ({err})")),
                }
            }

            if let Some(source) = fallback_artifact_source {
                tracing::debug!(image_digest = %image_digest, "resolving Lyquid image from fallback source");
                match source.oneshot(image_digest).await {
                    Ok(artifact) => {
                        image_repo
                            .put_artifact(artifact)
                            .await
                            .map_err(|e| Error::ImageRepoWrite(e.to_string()))?;
                        return Ok(());
                    }
                    Err(error) => failures.push(format!("fallback artifact source ({error})")),
                }
            }

            if failures.is_empty() {
                return Err(Error::NoCandidates(image_digest));
            }

            Err(Error::ResolveFailed {
                image_digest,
                attempts: failures.join(", "),
            })
        })
    }
}

#[derive(Clone, Debug)]
struct OciImagePullService;

impl Service<RemoteImagePullRequest> for OciImagePullService {
    type Response = OciArtifact;
    type Error = ImagePullError;
    type Future = BoxFuture<'static, Result<OciArtifact, ImagePullError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: RemoteImagePullRequest) -> Self::Future {
        Box::pin(async move {
            let pinned = PinnedImage::new(&request.repo_hint, LyquidPackDigest::new(request.image_digest))
                .map_err(|e| ImagePullError::InvalidReference(e.to_string()))?;
            let oci = OCIRegistryClient::new(pinned.protocol());
            oci.pull_pinned(&pinned)
                .await
                .map_err(|e| ImagePullError::Pull(e.to_string()))
        })
    }
}

impl<B> Policy<ImagePullRequest, (), Error> for ImagePullRetry<B>
where
    B: Backoff,
{
    type Future = B::Future;

    fn retry(&mut self, request: &mut ImagePullRequest, result: &mut Result<(), Error>) -> Option<Self::Future> {
        match result {
            Err(err @ (Error::NoCandidates(_) | Error::ResolveFailed { .. })) => {
                tracing::warn!(
                    image_digest = %request.image_digest,
                    attempt = request.attempt,
                    class = %LogClass::NodeExternal,
                    error = ?err,
                    "failed to pull Lyquid image; retrying with backoff"
                );
                request.attempt = request.attempt.saturating_add(1);
                Some(self.backoff.next_backoff())
            }
            _ => None,
        }
    }

    fn clone_request(&mut self, request: &ImagePullRequest) -> Option<ImagePullRequest> {
        Some(request.clone())
    }
}

fn default_image_pull_retry_policy() -> DefaultImagePullRetry {
    let backoff = ExponentialBackoffMaker::new(
        INITIAL_IMAGE_PULL_RETRY_DELAY,
        MAX_IMAGE_PULL_RETRY_DELAY,
        IMAGE_PULL_RETRY_JITTER,
        HasherRng::default(),
    )
    .expect("default image pull retry backoff must be valid")
    .make_backoff();
    ImagePullRetry { backoff }
}

fn remember_repository_hint(repo_hints_by_digest: &RepoHintsByDigest, image_digest: B256, repo_hint: &str) {
    if repo_hint.is_empty() {
        return;
    }

    let mut repo_hints_by_digest = repo_hints_by_digest.write().expect("repo hint cache poisoned");
    let repo_hints = repo_hints_by_digest.entry(image_digest).or_default();
    if let Some(pos) = repo_hints.iter().position(|candidate| candidate == repo_hint) {
        repo_hints.remove(pos);
    }
    repo_hints.insert(0, repo_hint.to_owned());
}

fn repository_candidates(
    repo_hints_by_digest: &RepoHintsByDigest, fallback_repository_roots: &[String], image_digest: B256,
) -> Vec<String> {
    let cached = repo_hints_by_digest
        .read()
        .expect("repo hint cache poisoned")
        .get(&image_digest)
        .cloned()
        .unwrap_or_default();

    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

    for candidate in &cached {
        if seen.insert(candidate.clone()) {
            candidates.push(candidate.clone());
        }
    }

    for fallback_root in fallback_repository_roots {
        if fallback_root.is_empty() {
            continue;
        }
        if seen.insert(fallback_root.clone()) {
            candidates.push(fallback_root.clone());
        }
    }

    candidates
}
