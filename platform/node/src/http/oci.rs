use std::{convert::Infallible, sync::Arc};

use axum::{
    Router,
    body::Body,
    extract::{Query, Request},
    middleware,
    response::Response,
};
use futures::stream;
use http_body_util::BodyExt;
use hyper::{
    Method, StatusCode,
    header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION},
};
use lyquor_image_store::{Error as StoreError, OciDistributionStore, StoredBlob};
use lyquor_primitives::{Bytes, hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt;
use tower::service_fn;
use tower_http::cors::{Any, CorsLayer};

const DISTRIBUTION_API_VERSION: &str = "registry/2.0";
const MAX_MANIFEST_BODY_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_BLOB_UPLOAD_CHUNK_BYTES: usize = 128 * 1024 * 1024;

/// Shared state for OCI distribution API routes.
#[derive(Clone)]
pub(super) struct OciRouteState {
    store: Arc<dyn OciDistributionStore>,
}

impl OciRouteState {
    /// Create OCI route state from the image distribution store.
    pub(super) fn new(store: Arc<dyn OciDistributionStore>) -> Self {
        Self { store }
    }
}

#[derive(Debug)]
enum OciPath {
    Manifest { repository: String, reference: String },
    Blob { repository: String, digest: String },
    Uploads { repository: String },
    Upload { repository: String, upload_id: String },
}

#[derive(Debug, Deserialize)]
struct FinalizeUploadQuery {
    digest: String,
}

#[derive(Debug, Serialize)]
struct OciErrorEnvelope {
    errors: Vec<OciErrorEntry>,
}

#[derive(Debug, Serialize)]
struct OciErrorEntry {
    code: String,
    message: String,
    detail: Value,
}

/// Build the OCI Distribution v2 route surface for Lyquid images.
pub(super) fn build_oci_router(state: OciRouteState) -> Router {
    let root_state = state.clone();
    let slash_state = state.clone();
    let rest_state = state;
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::PATCH, Method::PUT])
        .allow_headers([CONTENT_TYPE])
        .expose_headers([
            HeaderName::from_static("docker-content-digest"),
            LOCATION,
            HeaderName::from_static("docker-upload-uuid"),
        ]);

    Router::new()
        .route_service(
            "/v2",
            service_fn(move |req: Request| {
                let state = root_state.clone();
                async move { Ok::<_, Infallible>(root_route(req, state).await) }
            }),
        )
        .route_service(
            "/v2/",
            service_fn(move |req: Request| {
                let state = slash_state.clone();
                async move { Ok::<_, Infallible>(root_route(req, state).await) }
            }),
        )
        .route_service(
            "/v2/{*rest}",
            service_fn(move |req: Request| {
                let state = rest_state.clone();
                async move { Ok::<_, Infallible>(dispatch_route(req, state).await) }
            }),
        )
        .layer(middleware::map_response(with_oci_distribution_headers))
        .layer(cors)
}

async fn root_route(req: Request, _state: OciRouteState) -> Response {
    match *req.method() {
        Method::GET | Method::HEAD => empty_response(StatusCode::OK),
        _ => oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "Method not allowed.",
            Value::Null,
        ),
    }
}

async fn dispatch_route(req: Request, state: OciRouteState) -> Response {
    let path = req.uri().path();
    let Some(rest) = path.strip_prefix("/v2/").or_else(|| path.strip_prefix("/v2")) else {
        return oci_error_response(
            StatusCode::NOT_FOUND,
            "NAME_UNKNOWN",
            "Repository route not found.",
            Value::Null,
        );
    };
    let Some(parsed) = parse_oci_path(rest) else {
        return oci_error_response(
            StatusCode::NOT_FOUND,
            "NAME_UNKNOWN",
            "Repository route not found.",
            Value::Null,
        );
    };

    match (req.method().clone(), parsed) {
        (Method::GET, OciPath::Manifest { repository, reference }) => {
            get_manifest(req, state, &repository, &reference, false).await
        }
        (Method::HEAD, OciPath::Manifest { repository, reference }) => {
            get_manifest(req, state, &repository, &reference, true).await
        }
        (Method::PUT, OciPath::Manifest { repository, reference }) => {
            put_manifest(req, state, &repository, &reference).await
        }
        (Method::GET, OciPath::Blob { repository, digest }) => get_blob(state, &repository, &digest, false).await,
        (Method::HEAD, OciPath::Blob { repository, digest }) => get_blob(state, &repository, &digest, true).await,
        (Method::POST, OciPath::Uploads { repository }) => start_blob_upload(state, &repository).await,
        (Method::PATCH, OciPath::Upload { repository, upload_id }) => {
            append_blob_upload(req, state, &repository, &upload_id).await
        }
        (Method::PUT, OciPath::Upload { repository, upload_id }) => {
            finalize_blob_upload(req, state, &repository, &upload_id).await
        }
        _ => oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "Method not allowed.",
            Value::Null,
        ),
    }
}

fn parse_oci_path(rest: &str) -> Option<OciPath> {
    let rest = rest.trim_matches('/');
    if rest.is_empty() {
        return None;
    }

    let segments: Vec<&str> = rest.split('/').filter(|segment| !segment.is_empty()).collect();
    if segments.len() >= 2 && segments[segments.len() - 2] == "manifests" {
        let repository = segments[..segments.len() - 2].join("/");
        let reference = segments[segments.len() - 1].to_owned();
        if repository.is_empty() || !repository_is_valid(&repository) {
            return None;
        }
        return Some(OciPath::Manifest { repository, reference });
    }

    if segments.len() >= 3 && segments[segments.len() - 2] == "uploads" && segments[segments.len() - 3] == "blobs" {
        let repository = segments[..segments.len() - 3].join("/");
        let upload_id = segments[segments.len() - 1].to_owned();
        if repository.is_empty() || !repository_is_valid(&repository) {
            return None;
        }
        return Some(OciPath::Upload { repository, upload_id });
    }

    if segments.len() >= 2 && segments[segments.len() - 1] == "uploads" && segments[segments.len() - 2] == "blobs" {
        let repository = segments[..segments.len() - 2].join("/");
        if repository.is_empty() || !repository_is_valid(&repository) {
            return None;
        }
        return Some(OciPath::Uploads { repository });
    }

    if segments.len() >= 2 && segments[segments.len() - 2] == "blobs" {
        let repository = segments[..segments.len() - 2].join("/");
        let digest = segments[segments.len() - 1].to_owned();
        if repository.is_empty() || !repository_is_valid(&repository) {
            return None;
        }
        return Some(OciPath::Blob { repository, digest });
    }

    None
}

fn repository_is_valid(repository: &str) -> bool {
    !repository
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

async fn get_manifest(_req: Request, state: OciRouteState, repository: &str, reference: &str, head: bool) -> Response {
    match state.store.get_manifest(repository, reference).await {
        Ok(stored) => {
            let digest = format!("sha256:{}", hex::encode(stored.digest));
            if head {
                builder_response(StatusCode::OK)
                    .header(CONTENT_TYPE, stored.media_type)
                    .header("docker-content-digest", digest)
                    .header(CONTENT_LENGTH, stored.bytes.len().to_string())
                    .body(axum::body::Body::empty())
                    .expect("manifest HEAD response should be valid")
            } else {
                builder_response(StatusCode::OK)
                    .header(CONTENT_TYPE, stored.media_type)
                    .header("docker-content-digest", digest)
                    .header(CONTENT_LENGTH, stored.bytes.len().to_string())
                    .body(axum::body::Body::from(stored.bytes))
                    .expect("manifest response should be valid")
            }
        }
        Err(err) => manifest_store_error(err, repository, reference),
    }
}

async fn put_manifest(req: Request, state: OciRouteState, repository: &str, reference: &str) -> Response {
    let body = match read_body(req, MAX_MANIFEST_BODY_BYTES).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };

    match state.store.put_manifest(repository, reference, body.as_ref()).await {
        Ok(stored) => {
            let digest = format!("sha256:{}", hex::encode(stored.digest));
            builder_response(StatusCode::CREATED)
                .header(LOCATION, manifest_location(repository, &digest))
                .header("docker-content-digest", digest)
                .body(axum::body::Body::empty())
                .expect("manifest put response should be valid")
        }
        Err(err) => manifest_store_error(err, repository, reference),
    }
}

async fn get_blob(state: OciRouteState, _repository: &str, digest: &str, head: bool) -> Response {
    match state.store.get_blob(digest).await {
        Ok(blob) if head => builder_response(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header("docker-content-digest", format!("sha256:{}", hex::encode(blob.digest)))
            .header(CONTENT_LENGTH, blob.size.to_string())
            .body(axum::body::Body::empty())
            .expect("blob HEAD response should be valid"),
        Ok(blob) => match open_blob_stream(&blob).await {
            Ok(body) => builder_response(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header("docker-content-digest", format!("sha256:{}", hex::encode(blob.digest)))
                .header(CONTENT_LENGTH, body.0.to_string())
                .body(body.1)
                .expect("blob response should be valid"),
            Err(err) => internal_store_error(StoreError::Provider(err.into())),
        },
        Err(err) => blob_store_error(err, digest),
    }
}

async fn open_blob_stream(blob: &StoredBlob) -> std::io::Result<(u64, Body)> {
    let file = tokio::fs::File::open(&blob.path).await?;
    let expected_digest = format!("sha256:{}", hex::encode(blob.digest));
    let stream = stream::try_unfold(
        (file, Sha256::new(), expected_digest),
        |(mut file, mut hasher, expected)| async move {
            let mut buffer = vec![0u8; 64 * 1024];
            let read = file.read(&mut buffer).await?;
            if read == 0 {
                let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
                if actual != expected {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Blob digest mismatch. expected={expected} actual={actual}"),
                    ));
                }
                return Ok(None);
            }
            hasher.update(&buffer[..read]);
            buffer.truncate(read);
            Ok(Some((Bytes::from(buffer), (file, hasher, expected))))
        },
    );
    Ok((blob.size, Body::from_stream(stream)))
}

async fn start_blob_upload(state: OciRouteState, repository: &str) -> Response {
    match state.store.start_blob_upload(repository).await {
        Ok(upload) => builder_response(StatusCode::ACCEPTED)
            .header(LOCATION, upload_location(repository, &upload.id))
            .header("docker-upload-uuid", upload.id)
            .body(axum::body::Body::empty())
            .expect("blob upload start response should be valid"),
        Err(err) => upload_store_error(err),
    }
}

async fn append_blob_upload(req: Request, state: OciRouteState, repository: &str, upload_id: &str) -> Response {
    let body = match read_body(req, MAX_BLOB_UPLOAD_CHUNK_BYTES).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };

    match state
        .store
        .append_blob_upload(repository, upload_id, body.as_ref())
        .await
    {
        Ok(upload) => builder_response(StatusCode::ACCEPTED)
            .header(LOCATION, upload_location(repository, &upload.id))
            .header("docker-upload-uuid", upload.id)
            .body(axum::body::Body::empty())
            .expect("blob upload patch response should be valid"),
        Err(err) => upload_store_error(err),
    }
}

async fn finalize_blob_upload(req: Request, state: OciRouteState, repository: &str, upload_id: &str) -> Response {
    let digest = match Query::<FinalizeUploadQuery>::try_from_uri(req.uri()) {
        Ok(Query(query)) => query.digest,
        Err(_) => {
            return oci_error_response(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "Missing or invalid digest query parameter.",
                Value::Null,
            );
        }
    };

    let body = match read_body(req, MAX_BLOB_UPLOAD_CHUNK_BYTES).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let final_chunk = (!body.is_empty()).then_some(body.as_ref());

    match state
        .store
        .finalize_blob_upload(repository, upload_id, &digest, final_chunk)
        .await
    {
        Ok(_) => builder_response(StatusCode::CREATED)
            .header(LOCATION, blob_location(repository, &digest))
            .header("docker-content-digest", digest)
            .body(axum::body::Body::empty())
            .expect("blob upload finalize response should be valid"),
        Err(err) => upload_store_error(err),
    }
}

#[allow(clippy::result_large_err)]
async fn read_body(req: Request, max_bytes: usize) -> Result<Bytes, Response> {
    read_limited_body(req.into_body(), max_bytes).await
}

#[allow(clippy::result_large_err)]
async fn read_limited_body(body: Body, max_bytes: usize) -> Result<Bytes, Response> {
    let mut body = body;
    let mut bytes = Vec::new();

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| {
            oci_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "Failed to read request body.",
                Value::String(e.to_string()),
            )
        })?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(oci_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "TOOBIG",
                format!("Request body exceeds the {max_bytes}-byte limit."),
                json!({ "limit": max_bytes }),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    Ok(Bytes::from(bytes))
}

fn manifest_store_error(err: StoreError, repository: &str, reference: &str) -> Response {
    match err {
        StoreError::ManifestNotFound { .. } => oci_error_response(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            format!("Manifest `{reference}` is unknown in repository `{repository}`."),
            Value::Null,
        ),
        StoreError::InvalidRepository(name) => oci_error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            format!("Repository `{name}` is invalid."),
            Value::Null,
        ),
        StoreError::InvalidReference(reference) => oci_error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            format!("Reference `{reference}` is invalid."),
            Value::Null,
        ),
        StoreError::DigestMismatch { expected, actual } => oci_error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            "Manifest digest does not match request reference.",
            json!({ "expected": expected, "actual": actual }),
        ),
        StoreError::InvalidImage(detail) => oci_error_response(
            StatusCode::BAD_REQUEST,
            "MANIFEST_INVALID",
            "Manifest validation failed.",
            Value::String(detail),
        ),
        other => internal_store_error(other),
    }
}

fn blob_store_error(err: StoreError, digest: &str) -> Response {
    match err {
        StoreError::BlobNotFound(_) => oci_error_response(
            StatusCode::NOT_FOUND,
            "BLOB_UNKNOWN",
            format!("Blob `{digest}` is unknown to the registry."),
            Value::Null,
        ),
        StoreError::InvalidReference(reference) => oci_error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            format!("Digest `{reference}` is invalid."),
            Value::Null,
        ),
        StoreError::DigestMismatch { expected, actual } => oci_error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            "Blob digest validation failed.",
            json!({ "expected": expected, "actual": actual }),
        ),
        other => internal_store_error(other),
    }
}

fn upload_store_error(err: StoreError) -> Response {
    match err {
        StoreError::UploadNotFound(upload_id) => oci_error_response(
            StatusCode::NOT_FOUND,
            "BLOB_UPLOAD_UNKNOWN",
            format!("Blob upload `{upload_id}` is unknown."),
            Value::Null,
        ),
        StoreError::UploadRepositoryMismatch { expected, actual } => oci_error_response(
            StatusCode::NOT_FOUND,
            "BLOB_UPLOAD_UNKNOWN",
            "Blob upload does not belong to the requested repository.",
            json!({ "expected": expected, "actual": actual }),
        ),
        StoreError::InvalidRepository(name) => oci_error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            format!("Repository `{name}` is invalid."),
            Value::Null,
        ),
        StoreError::InvalidReference(reference) => oci_error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            format!("Digest `{reference}` is invalid."),
            Value::Null,
        ),
        StoreError::DigestMismatch { expected, actual } => oci_error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            "Uploaded blob digest does not match requested digest.",
            json!({ "expected": expected, "actual": actual }),
        ),
        other => internal_store_error(other),
    }
}

fn internal_store_error(err: StoreError) -> Response {
    oci_error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "UNKNOWN",
        "Internal OCI storage error.",
        Value::String(err.to_string()),
    )
}

fn upload_location(repository: &str, upload_id: &str) -> String {
    format!("/v2/{repository}/blobs/uploads/{upload_id}")
}

fn blob_location(repository: &str, digest: &str) -> String {
    format!("/v2/{repository}/blobs/{digest}")
}

fn manifest_location(repository: &str, digest: &str) -> String {
    format!("/v2/{repository}/manifests/{digest}")
}

fn oci_error_response(
    status: StatusCode, code: impl Into<String>, message: impl Into<String>, detail: Value,
) -> Response {
    let body = serde_json::to_vec(&OciErrorEnvelope {
        errors: vec![OciErrorEntry {
            code: code.into(),
            message: message.into(),
            detail,
        }],
    })
    .expect("OCI error envelope should serialize");

    builder_response(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(axum::body::Body::from(body))
        .expect("OCI error response should be valid")
}

fn empty_response(status: StatusCode) -> Response {
    builder_response(status)
        .body(axum::body::Body::empty())
        .expect("empty response should be valid")
}

fn builder_response(status: StatusCode) -> axum::http::response::Builder {
    axum::http::Response::builder().status(status)
}

async fn with_oci_distribution_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        "docker-distribution-api-version",
        HeaderValue::from_static(DISTRIBUTION_API_VERSION),
    );
    resp
}
