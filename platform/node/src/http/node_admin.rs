use lyquor_proto::node::v1::{
    AdoptNameRequest, AdoptNameResponse, AdoptedName, DropNameRequest, DropNameResponse, ListAdoptedNamesRequest,
    ListAdoptedNamesResponse, NodeNameState as ProtoNodeNameState, node_admin_service_server::NodeAdminService,
};
use tonic::{Request, Response, Status};

use crate::node_name_adoption::{NodeNameAdoptionHandle, NodeNameState};

#[derive(Clone)]
pub(super) struct NodeAdminGrpcService {
    pub(super) handle: NodeNameAdoptionHandle,
}

#[tonic::async_trait]
impl NodeAdminService for NodeAdminGrpcService {
    async fn adopt_name(&self, request: Request<AdoptNameRequest>) -> Result<Response<AdoptNameResponse>, Status> {
        self.handle
            .adopt(request.into_inner().name)
            .await
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        Ok(Response::new(AdoptNameResponse {}))
    }

    async fn drop_name(&self, request: Request<DropNameRequest>) -> Result<Response<DropNameResponse>, Status> {
        self.handle
            .drop_name(request.into_inner().name)
            .await
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        Ok(Response::new(DropNameResponse {}))
    }

    async fn list_adopted_names(
        &self, _request: Request<ListAdoptedNamesRequest>,
    ) -> Result<Response<ListAdoptedNamesResponse>, Status> {
        let names = self
            .handle
            .statuses()
            .into_iter()
            .map(|status| AdoptedName {
                name: status.name,
                state: proto_state(status.state).into(),
            })
            .collect();
        Ok(Response::new(ListAdoptedNamesResponse { names }))
    }
}

fn proto_state(state: NodeNameState) -> ProtoNodeNameState {
    match state {
        NodeNameState::Live => ProtoNodeNameState::Live,
        NodeNameState::Unclaimed => ProtoNodeNameState::Unclaimed,
        NodeNameState::BoundElsewhere => ProtoNodeNameState::BoundElsewhere,
    }
}
