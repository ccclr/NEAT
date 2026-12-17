//! Hosting transport adapter. Closure loading remains owned by the existing node load path.

use crate::discovery::{LoadError, load_lyquid_closure};
use lyquor_hosting::{Error as HostingError, LyquidRegistry, ProcessManagerHandle};
use lyquor_primitives::DeployStatus;
use lyquor_proto::admin::v1::{HostLyquidRequest, HostLyquidResponse, hosting_service_server::HostingService};
use tonic::{Request, Response, Status};

#[derive(Clone)]
pub(crate) struct HostingGrpcService {
    pub registry: LyquidRegistry,
    pub process_manager: ProcessManagerHandle,
    pub fco: lyquor_seq::fco::FCOHandle,
}

#[tonic::async_trait]
impl HostingService for HostingGrpcService {
    async fn host_lyquid(&self, request: Request<HostLyquidRequest>) -> Result<Response<HostLyquidResponse>, Status> {
        super::identity(&request, "admin:hosting")?;
        let id = request
            .into_inner()
            .lyquid_id
            .ok_or_else(|| Status::invalid_argument("missing lyquid_id"))?
            .try_into()
            .map_err(|error| Status::invalid_argument(format!("invalid lyquid_id: {error}")))?;
        load_lyquid_closure(&self.registry, &self.process_manager, &self.fco, id)
            .await
            .map_err(load_status)?;
        Ok(Response::new(HostLyquidResponse {}))
    }
}

fn load_status(error: LoadError) -> Status {
    match error {
        LoadError::Hosting(id, HostingError::DeploymentNotHostable(DeployStatus::Pending)) => {
            Status::failed_precondition(format!(
                "Cannot load {id}: its latest deployment is Pending, awaiting availability certification"
            ))
        }
        LoadError::Hosting(id, HostingError::DeploymentNotHostable(DeployStatus::Void)) => {
            Status::failed_precondition(format!("Cannot load {id}: its latest deployment is terminally Void"))
        }
        error => Status::internal(error.to_string()),
    }
}
