use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::http::{Method, header::CONTENT_TYPE};
use futures::{Stream, StreamExt as _};
use lyquor_api::log::LogClass;
use lyquor_primitives::{ConsoleSink, LyquidID, Range};
use lyquor_proto::lyquid::v1::{
    GetLyquidByAddressRequest, GetLyquidByAddressResponse, GetLyquidInfoRequest, GetLyquidInfoResponse,
    ListLyquidsRequest, ListLyquidsResponse, LyquidInfo as ProtoLyquidInfo, LyquidServiceJsonGrpcServer,
    StreamConsoleRequest, StreamConsoleResponse, lyquid_service_server::LyquidService,
};
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};
use tower_http::cors::{Any, CorsLayer};

/// Shared state for Lyquid service routes and JSON-gRPC handlers.
#[derive(Clone)]
pub struct LyquidServiceContext {
    pub process_manager: lyquor_hosting::ProcessManagerHandle,
    pub registry: lyquor_hosting::LyquidRegistry,
}

impl LyquidServiceContext {
    /// Create Lyquid service context from hosting and registry handles.
    pub fn new(
        process_manager: lyquor_hosting::ProcessManagerHandle, registry: lyquor_hosting::LyquidRegistry,
    ) -> Self {
        Self {
            process_manager,
            registry,
        }
    }
}

#[derive(Clone)]
struct LyquidGrpcService {
    context: Arc<LyquidServiceContext>,
    shutdown: CancellationToken,
}

impl LyquidGrpcService {
    fn new(context: Arc<LyquidServiceContext>, shutdown: CancellationToken) -> Self {
        Self { context, shutdown }
    }

    fn server(context: Arc<LyquidServiceContext>, shutdown: CancellationToken) -> LyquidServiceJsonGrpcServer<Self> {
        LyquidServiceJsonGrpcServer::new(Self::new(context, shutdown))
    }
}

fn split_console_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.split_inclusive('\n').map(ToOwned::to_owned).collect()
    }
}

fn end_stream_on_shutdown<S>(stream: S, shutdown: CancellationToken) -> impl Stream<Item = S::Item>
where
    S: Stream,
{
    stream.take_until(shutdown.cancelled_owned())
}

async fn read_console_chunk(
    process_manager: &lyquor_hosting::ProcessManagerHandle, id: LyquidID, sink: ConsoleSink, next_line_id: usize,
) -> Result<Option<(StreamConsoleResponse, usize)>, Status> {
    let result = process_manager
        .get_console_buffer(
            id,
            sink,
            None,
            Some(Range {
                start: Some(next_line_id),
                end: None,
            }),
        )
        .await
        .map_err(|err| Status::internal(format!("process manager request failed: {err}")))?;

    let Some(result) = result else {
        return Err(Status::not_found(format!("Lyquid {id} is not hosted.")));
    };

    let mut lines = split_console_lines(&result.text);
    let had_partial_tail = lines.last().is_some_and(|line| !line.ends_with('\n'));
    if had_partial_tail {
        lines.pop();
    }
    let expected_reported = lines.len() + usize::from(had_partial_tail);
    if result.line_num != expected_reported {
        tracing::warn!(
            lyquid_id = %id,
            ?sink,
            reported_lines = result.line_num,
            split_lines = expected_reported,
            emitted_lines = lines.len(),
            has_partial_tail = had_partial_tail,
            class = %LogClass::CoreInvariant,
            "console line count mismatch while streaming"
        );
    }
    if lines.is_empty() {
        return Ok(None);
    }

    // Emit only complete lines; keep cursor on unterminated trailing line ids until newline.
    let consumed_lines = lines.len();

    let line_id = u64::try_from(result.line_id).map_err(|_| Status::internal("console line id does not fit in u64"))?;
    let next_line_id = result
        .line_id
        .checked_add(consumed_lines)
        .ok_or_else(|| Status::internal("console line cursor overflow"))?;

    Ok(Some((StreamConsoleResponse { line_id, lines }, next_line_id)))
}

#[tonic::async_trait]
impl LyquidService for LyquidGrpcService {
    type StreamConsoleStream = Pin<Box<dyn Stream<Item = Result<StreamConsoleResponse, Status>> + Send + 'static>>;

    async fn list_lyquids(
        &self, request: Request<ListLyquidsRequest>,
    ) -> Result<Response<ListLyquidsResponse>, Status> {
        let hosted_only = request.into_inner().hosted_only;
        let lyquids = if hosted_only {
            self.context.process_manager.get_hosted_lyquid_list().await
        } else {
            self.context.registry.get_deployed_lyquid_list().await
        }
        .map_err(|err| Status::internal(format!("lyquid request failed: {err}")))?;

        Ok(Response::new(ListLyquidsResponse {
            lyquid_ids: lyquids.into_iter().map(From::from).collect(),
        }))
    }

    async fn get_lyquid_by_address(
        &self, request: Request<GetLyquidByAddressRequest>,
    ) -> Result<Response<GetLyquidByAddressResponse>, Status> {
        let address = request
            .into_inner()
            .address
            .ok_or_else(|| Status::invalid_argument("missing address"))?
            .try_into()?;
        let registry = &self.context.registry;
        let lyquid_id = registry
            .get_id_by_contract(address)
            .await
            .map_err(|err| Status::internal(format!("lyquid registry request failed: {err}")))?;

        Ok(Response::new(GetLyquidByAddressResponse {
            lyquid_id: lyquid_id.map(From::from),
        }))
    }

    async fn get_lyquid_info(
        &self, request: Request<GetLyquidInfoRequest>,
    ) -> Result<Response<GetLyquidInfoResponse>, Status> {
        let process_manager = &self.context.process_manager;
        let registry = &self.context.registry;
        let id = match request.into_inner().lyquid_id {
            None => *process_manager
                .get_bartender()
                .await
                .map_err(|err| Status::internal(format!("process manager request failed: {err}")))?
                .id(),
            Some(lyquid_id) => lyquid_id.try_into()?,
        };

        let deploy_info = registry
            .get_latest_lyquid_deployment_info(id)
            .await
            .map_err(|err| Status::internal(format!("lyquid registry request failed: {err}")))?;
        let Some(deploy_info) = deploy_info else {
            return Ok(Response::new(GetLyquidInfoResponse { lyquid_info: None }));
        };
        let hosted_status = process_manager
            .get_lyquid(id)
            .await
            .map_err(|err| Status::internal(format!("process manager request failed: {err}")))?
            .and_then(|lyquid| lyquid.status());
        let (sequence_backend, lyquid_number) = match hosted_status {
            Some(status) => (status.sequence_backend, Some(status.lyquid_number)),
            None => (registry.sequence_backend_id(), None),
        };

        Ok(Response::new(GetLyquidInfoResponse {
            lyquid_info: Some(ProtoLyquidInfo {
                lyquid_id: Some(id.into()),
                contract: Some(deploy_info.contract.into()),
                sequence_backend: super::sequence_backend_id_to_hex(sequence_backend),
                image_digest: format!("{:#x}", deploy_info.image_digest),
                lyquid_number: lyquid_number.map(From::from),
            }),
        }))
    }

    async fn stream_console(
        &self, request: Request<StreamConsoleRequest>,
    ) -> Result<Response<Self::StreamConsoleStream>, Status> {
        let StreamConsoleRequest {
            lyquid_id,
            sink: raw_sink,
            from_line_id,
        } = request.into_inner();

        let lyquid_id = lyquid_id.ok_or_else(|| Status::invalid_argument("missing lyquid_id"))?;
        let id = lyquid_id.try_into()?;
        let sink = match raw_sink {
            0 => ConsoleSink::StdOut,
            1 => ConsoleSink::StdErr,
            other => return Err(Status::invalid_argument(format!("invalid console sink: {other}"))),
        };
        let next_line_id = usize::try_from(from_line_id)
            .map_err(|_| Status::invalid_argument("from_line_id exceeds supported range"))?;

        let lyquid = self
            .context
            .process_manager
            .get_lyquid(id)
            .await
            .map_err(|err| Status::internal(format!("process manager request failed: {err}")))?
            .ok_or_else(|| Status::not_found(format!("Lyquid {id} is not hosted.")))?;

        struct StreamState {
            process_manager: lyquor_hosting::ProcessManagerHandle,
            id: LyquidID,
            sink: ConsoleSink,
            updates: tokio::sync::broadcast::Receiver<lyquor_hosting::ConsoleUpdate>,
            next_line_id: usize,
            initialized: bool,
            finished: bool,
        }

        let state = StreamState {
            process_manager: self.context.process_manager.clone(),
            id,
            sink,
            updates: lyquid.subscribe_console(),
            next_line_id,
            initialized: false,
            finished: false,
        };

        let stream = futures::stream::unfold(state, |mut state| async move {
            if state.finished {
                return None;
            }

            loop {
                if state.initialized {
                    match state.updates.recv().await {
                        Ok(update) => {
                            if update.sink != state.sink {
                                continue;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => return None,
                    }
                } else {
                    state.initialized = true;
                }

                match read_console_chunk(&state.process_manager, state.id, state.sink, state.next_line_id).await {
                    Ok(Some((response, next_line_id))) => {
                        state.next_line_id = next_line_id;
                        return Some((Ok(response), state));
                    }
                    Ok(None) => {}
                    Err(status) => {
                        state.finished = true;
                        return Some((Err(status), state));
                    }
                }
            }
        });
        let stream = end_stream_on_shutdown(stream, self.shutdown.clone());

        Ok(Response::new(Box::pin(stream)))
    }
}

/// Build JSON-gRPC routes for Lyquid registry, metadata, and console APIs.
pub(super) fn build_lyquid_router(context: Arc<LyquidServiceContext>, shutdown: CancellationToken) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::POST])
        .allow_headers([CONTENT_TYPE]);

    tonic::service::Routes::new(LyquidGrpcService::server(context, shutdown))
        .prepare()
        .into_axum_router()
        .reset_fallback()
        .layer(cors)
}
