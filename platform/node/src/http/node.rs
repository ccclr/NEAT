use std::sync::Arc;

use axum::Router;
use axum::http::{Method, header::CONTENT_TYPE};
use lyquor_config::config::NodeConfig;
use lyquor_net::Hub;
use lyquor_proto::node::v1::{GetNodeInfoRequest, NodeServiceJsonGrpcServer, node_service_server::NodeService};
use lyquor_proto::node::v1::{GetNodeInfoResponse, GetPeersRequest, GetPeersResponse, PeerInfo};
use tonic::{Request, Response, Status};
use tower_http::cors::{Any, CorsLayer};

/// Shared state for node metadata JSON-gRPC handlers.
#[derive(Clone)]
pub struct NodeServiceContext {
    pub config: Arc<NodeConfig>,
    pub network: Arc<Hub>,
}

impl NodeServiceContext {
    /// Create node service context from static config and live network hub.
    pub fn new(config: Arc<NodeConfig>, network: Arc<Hub>) -> Self {
        Self { config, network }
    }
}

#[derive(Clone)]
struct NodeGrpcService {
    context: Arc<NodeServiceContext>,
}

impl NodeGrpcService {
    fn new(context: Arc<NodeServiceContext>) -> Self {
        Self { context }
    }

    fn server(context: Arc<NodeServiceContext>) -> NodeServiceJsonGrpcServer<Self> {
        NodeServiceJsonGrpcServer::new(Self::new(context))
    }
}

#[tonic::async_trait]
impl NodeService for NodeGrpcService {
    async fn get_node_info(
        &self, _request: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        Ok(Response::new(GetNodeInfoResponse {
            node_id: Some(self.context.network.get_id().into()),
            host: self.context.config.network.external_host.clone().unwrap_or_default(),
            version: lyquor_cli::build_version!().to_string(),
        }))
    }

    async fn get_peers(&self, _request: Request<GetPeersRequest>) -> Result<Response<GetPeersResponse>, Status> {
        let mut peer_observer = self.context.network.observe_peers();
        let peers = peer_observer
            .peer_ids()
            .into_iter()
            .map(|v| PeerInfo { id: Some((&v).into()) })
            .collect();

        Ok(Response::new(GetPeersResponse { peers }))
    }
}

/// Build JSON-gRPC routes for node metadata APIs.
pub(super) fn build_node_router(context: Arc<NodeServiceContext>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::POST])
        .allow_headers([CONTENT_TYPE]);

    tonic::service::Routes::new(NodeGrpcService::server(context))
        .prepare()
        .into_axum_router()
        .reset_fallback()
        .layer(cors)
}
