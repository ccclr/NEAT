//! Authentication is applied to the entire admin prefix before transport dispatch.

use axum::{
    Router,
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use lyquor_api::log::LogClass;
use lyquor_tls::auth::{AuthError, OperatorIdentity, Verifier};
use std::sync::Arc;
use tonic::Status;

pub(super) mod hosting;

fn auth_status(error: AuthError) -> Status {
    match error {
        AuthError::Unauthenticated(message) => Status::unauthenticated(message),
        AuthError::PermissionDenied(message) => Status::permission_denied(message),
    }
}

fn identity<T>(request: &tonic::Request<T>, scope: &str) -> Result<OperatorIdentity, Status> {
    let identity = request
        .extensions()
        .get::<OperatorIdentity>()
        .ok_or_else(|| Status::unauthenticated("missing operator identity"))?;
    identity.require(scope).map_err(auth_status)?;
    Ok(identity.clone())
}

pub(super) async fn authenticate(State(verifier): State<Arc<Verifier>>, mut request: Request, next: Next) -> Response {
    if !request.uri().path().starts_with("/lyquor.admin.v1.") {
        return next.run(request).await;
    }
    let method = request.uri().path().to_owned();
    let token = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    // This is an untrusted audit label until signature verification succeeds.
    let kid = token
        .and_then(|token| jsonwebtoken::decode_header(token).ok())
        .and_then(|header| header.kid);
    let result = verifier.verify(token.unwrap_or_default()).map_err(auth_status);
    let identity = match result {
        Ok(identity) => identity,
        Err(status) => {
            tracing::warn!(class = %LogClass::Client, kid, method, reason = %status.message(), "admin authentication failed");
            return error_response(&request, status);
        }
    };
    // Exhaustive list of mounted admin methods: unknown methods fail closed.
    let scope = match method.as_str() {
        "/lyquor.admin.v1.HostingService/HostLyquid" => "admin:hosting",
        "/lyquor.node.v1.NodeAdminService/AdoptName" |
        "/lyquor.node.v1.NodeAdminService/DropName" |
        "/lyquor.node.v1.NodeAdminService/ListAdoptedNames" => "admin:nns",
        _ => {
            tracing::warn!(class = %LogClass::Client, kid = %identity.kid, method, reason = "unknown admin method", "admin authorization failed");
            return error_response(&request, Status::permission_denied("unknown admin method"));
        }
    };
    if let Err(error) = identity.require(scope) {
        tracing::warn!(class = %LogClass::Client, kid = %identity.kid, method, reason = %error, "admin authorization failed");
        return error_response(&request, auth_status(error));
    }
    tracing::info!(kid = %identity.kid, operator = %identity.name, method, "admin request authorized");
    request.extensions_mut().insert(identity);
    next.run(request).await
}

fn error_response(request: &Request, status: Status) -> Response {
    if lyquor_proto::json_grpc::is_json_content_type(request.headers()) {
        lyquor_proto::json_grpc::json_error_response(status).into_response()
    } else {
        status.into_http::<axum::body::Body>()
    }
}

pub(super) fn build_router(
    hosting: hosting::HostingGrpcService, node_admin: Option<super::node_admin::NodeAdminGrpcService>,
) -> Router {
    let mut router = tonic::service::Routes::new(lyquor_proto::admin::v1::HostingServiceJsonGrpcServer::new(hosting));

    if let Some(node_admin) = node_admin {
        router = router.add_service(lyquor_proto::node::v1::NodeAdminServiceJsonGrpcServer::new(node_admin));
    }

    router.prepare().into_axum_router().reset_fallback()
}
