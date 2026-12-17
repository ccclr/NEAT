use std::sync::Arc;

use barstrainer_proto::{
    DeleteRecordRequest, DeleteRecordResponse, UpsertRecordRequest, UpsertRecordResponse,
    barstrainer_server::{Barstrainer, BarstrainerServer},
};
use tonic::{Request, Response, Status};

use crate::Barstrainer as Core;

/// Tonic service adapter around the Barstrainer core service.
#[derive(Clone)]
pub struct BarstrainerService {
    inner: Arc<Core>,
}

impl BarstrainerService {
    /// Create a service adapter around shared Barstrainer state.
    pub fn new(inner: Arc<Core>) -> Self {
        Self { inner }
    }

    /// Create a generated Barstrainer gRPC server.
    pub fn server(inner: Arc<Core>) -> BarstrainerServer<Self> {
        BarstrainerServer::new(Self::new(inner))
    }
}

#[tonic::async_trait]
impl Barstrainer for BarstrainerService {
    async fn upsert_record(
        &self, request: Request<UpsertRecordRequest>,
    ) -> Result<Response<UpsertRecordResponse>, Status> {
        let request = request.into_inner();
        let result = self.inner.upsert_record(request).await;
        match result {
            Ok(()) => Ok(Response::new(UpsertRecordResponse {})),
            Err(err) => Err(err.into_status()),
        }
    }

    async fn delete_record(
        &self, request: Request<DeleteRecordRequest>,
    ) -> Result<Response<DeleteRecordResponse>, Status> {
        let request = request.into_inner();
        let result = self.inner.delete_record(request).await;
        match result {
            Ok(()) => Ok(Response::new(DeleteRecordResponse {})),
            Err(err) => Err(err.into_status()),
        }
    }
}
