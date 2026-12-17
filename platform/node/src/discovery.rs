use std::collections::HashMap;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use futures::future::{BoxFuture, join_all};
use lyquor_api::{anyhow, log::LogClass};
use lyquor_primitives::{Address, DeployStatus, LyquidID, LyteLog, RegisterEvent};
use tokio::sync::{Notify, SetOnce, mpsc};
use tokio_util::sync::CancellationToken;
use tower::Service;
use tower::util::BoxCloneSyncService;

use lyquor_hosting::{Error as HostingError, LyquidRegistry, ProcessManagerHandle};

const REGISTRY_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Direct dependency lists as registered in bartender.
type RegisteredDeps = HashMap<LyquidID, Vec<LyquidID>>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum LoadError {
    #[error("Failed to query registered Lyquids: {0}")]
    Registry(#[source] HostingError),
    #[error("Failed to obtain the registered Lyquid list.")]
    ListUnavailable,
    #[error("Lyquid {0} is not registered.")]
    NotRegistered(LyquidID),
    #[allow(clippy::upper_case_acronyms)]
    #[error("Failed to load {0}: {1}")]
    FCO(LyquidID, #[source] lyquor_seq::fco::Error),
    #[error("Failed to load {0}: {1}")]
    Hosting(LyquidID, #[source] HostingError),
}

/// Transitive closure of `root` over the registered graph, root included. Pure.
fn dependency_closure(root: LyquidID, registered: &RegisteredDeps) -> Result<RegisteredDeps, LyquidID> {
    let mut closure = RegisteredDeps::new();
    let mut pending = vec![root];

    while let Some(id) = pending.pop() {
        if closure.contains_key(&id) {
            continue;
        }
        let deps = registered.get(&id).ok_or(id)?.clone();
        pending.extend(deps.iter().copied());
        closure.insert(id, deps);
    }

    Ok(closure)
}

/// Register dependency facts with FCO, then host every closure member. No ordering.
pub(crate) async fn load_lyquid_closure(
    registry: &LyquidRegistry, process_manager: &ProcessManagerHandle, fco: &lyquor_seq::fco::FCOHandle, root: LyquidID,
) -> Result<(), LoadError> {
    let registered: RegisteredDeps = registry
        .get_registered_lyquid_list()
        .await
        .map_err(LoadError::Registry)?
        .ok_or(LoadError::ListUnavailable)?
        .into_iter()
        .collect();
    let closure = dependency_closure(root, &registered).map_err(LoadError::NotRegistered)?;

    let mut initialized = Vec::with_capacity(closure.len());
    for (id, deps) in closure {
        fco.init_deps(lyquor_seq::fco::InitDeps { lyquid: id, deps })
            .await
            .map_err(|error| LoadError::FCO(root, error))?;
        initialized.push(id);
    }

    // Concurrent on purpose: hosting order is not a contract. The manager worker serializes today,
    // and #1505 removes that serialization.
    let results = join_all(initialized.into_iter().map(|id| async move {
        process_manager
            .ensure_hosted(id)
            .await
            .map_err(|error| LoadError::Hosting(id, error))
    }))
    .await;
    for result in results {
        result?;
    }
    Ok(())
}

struct ContractResolverState {
    registry: SetOnce<LyquidRegistry>,
    register_event: Notify,
    bartender_id: LyquidID,
    bartender_addr: Address,
}

/// Contract lookup service shared with sequence backends.
pub struct ContractResolver {
    handle: ContractResolverHandle,
}

/// Cloneable handle that resolves Lyquid contract addresses from the hosting registry.
#[derive(Clone)]
pub struct ContractResolverHandle {
    state: Arc<ContractResolverState>,
}

impl Service<lyquor_seq::eth::GetContract> for ContractResolverHandle {
    type Response = Address;
    type Error = anyhow::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: lyquor_seq::eth::GetContract) -> Self::Future {
        let handle = self.clone();
        Box::pin(async move { handle.resolve_contract(msg).await })
    }
}

impl Service<lyquor_seq::eth::GetHostingBase> for ContractResolverHandle {
    type Response = u32;
    type Error = anyhow::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: lyquor_seq::eth::GetHostingBase) -> Self::Future {
        let handle = self.clone();
        Box::pin(async move { handle.resolve_hosting_base(msg).await })
    }
}

impl ContractResolver {
    /// Create a resolver with the built-in bartender contract mapping.
    pub fn new(bartender_id: LyquidID, bartender_addr: Address) -> Self {
        let handle = ContractResolverHandle {
            state: Arc::new(ContractResolverState {
                registry: SetOnce::new(),
                register_event: Notify::new(),
                bartender_id,
                bartender_addr,
            }),
        };
        Self { handle }
    }

    /// Return a cloneable handle for contract lookup and registry binding.
    pub fn handle(&self) -> ContractResolverHandle {
        self.handle.clone()
    }
}

impl ContractResolverHandle {
    /// Adapt this resolver handle into the sequence backend contract-registry service type.
    pub fn contract_registry_service(&self) -> lyquor_seq::eth::ContractRegistry {
        BoxCloneSyncService::new(self.clone())
    }

    /// Adapt this resolver handle into the sequence backend hosting-base service type.
    pub fn hosting_base_service(&self) -> lyquor_seq::eth::HostingBaseRegistry {
        BoxCloneSyncService::new(self.clone())
    }

    /// Bind the hosting registry used for non-bartender contract resolution.
    pub async fn bind_registry(&self, registry: LyquidRegistry) -> anyhow::Result<()> {
        if self.state.registry.set(registry).is_err() {
            return Ok(());
        }
        Ok(())
    }

    fn notify_registered(&self) {
        self.state.register_event.notify_waiters();
    }

    async fn resolve_contract(&self, msg: lyquor_seq::eth::GetContract) -> anyhow::Result<Address> {
        let lyquor_seq::eth::GetContract { id, idx } = msg;
        if id == self.state.bartender_id && idx == Some(0) {
            return Ok(self.state.bartender_addr);
        }
        let registry = self.state.registry.wait().await.clone();

        loop {
            if let Some(n) = idx {
                match registry.get_lyquid_deployment_info(id, n).await {
                    Ok(Some(info)) => return Ok(info.contract),
                    Ok(None) => self.state.register_event.notified().await,
                    Err(e) => {
                        tracing::error!(
                            lyquid_id = %id,
                            deployment = n,
                            class = %LogClass::CoreRuntime,
                            error = ?e,
                            "failed to retrieve Lyquid deployment"
                        );
                        // Stall forever for safety.
                        std::future::pending::<()>().await;
                    }
                }
            } else {
                match registry.get_latest_lyquid_deployment_info(id).await {
                    Ok(Some(info)) => return Ok(info.contract),
                    Ok(None) => self.state.register_event.notified().await,
                    Err(e) => {
                        tracing::error!(
                            lyquid_id = %id,
                            class = %LogClass::CoreRuntime,
                            error = ?e,
                            "failed to retrieve latest Lyquid deployment"
                        );
                        // Stall forever for safety.
                        std::future::pending::<()>().await;
                    }
                }
            }
        }
    }

    async fn resolve_hosting_base(&self, msg: lyquor_seq::eth::GetHostingBase) -> anyhow::Result<u32> {
        let lyquor_seq::eth::GetHostingBase { id } = msg;
        // Bartender's backend starts before the registry binds; its first
        // deployment is always Live (exempt by identity).
        if id == self.state.bartender_id {
            return Ok(0);
        }
        let registry = self.state.registry.wait().await.clone();
        loop {
            match registry.get_hosting_base(id).await {
                Ok(Some(base)) => return Ok(base),
                // No Live deployment yet: wait for the next registration/flip
                // event. Hosting only starts for Live Lyquids, so this
                // resolves promptly.
                Ok(None) => self.state.register_event.notified().await,
                Err(e) => {
                    tracing::error!(
                        lyquid_id = %id,
                        class = %LogClass::CoreRuntime,
                        error = ?e,
                        "failed to retrieve Lyquid hosting base"
                    );
                    tokio::time::sleep(REGISTRY_RETRY_DELAY).await;
                }
            }
        }
    }
}

/// Run initial registry loading and registration-log watching until cancellation.
pub async fn run_registration_watcher(
    registry: LyquidRegistry, process_manager: ProcessManagerHandle, fco: lyquor_seq::fco::FCOHandle,
    resolver: ContractResolverHandle, log_stream: mpsc::Receiver<LyteLog>, shutdown: CancellationToken,
) {
    let initial_load = initial_load(registry.clone(), process_manager.clone(), fco.clone(), resolver.clone());
    let watch_logs = watch_register_logs(registry, process_manager, fco, resolver, log_stream);

    tokio::select! {
        biased;
        () = shutdown.cancelled() => {}
        () = async move {
            tokio::join!(initial_load, watch_logs);
        } => {}
    }
}

async fn initial_load(
    registry: LyquidRegistry, process_manager: ProcessManagerHandle, fco: lyquor_seq::fco::FCOHandle,
    resolver: ContractResolverHandle,
) {
    // TODO: right now we just subscribe to every lyquid known in history, need to change this
    // to user-configured set (or groups)
    let lyquids_with_deps = loop {
        match registry.get_registered_lyquid_list().await {
            Ok(Some(lyquids_with_deps)) => break lyquids_with_deps,
            Ok(None) => tracing::warn!(
                class = %LogClass::CoreRuntime,
                "registered Lyquid list unavailable; retrying"
            ),
            Err(e) => tracing::error!(
                class = %LogClass::CoreRuntime,
                error = ?e,
                "failed to obtain registered Lyquid list"
            ),
        }
        tokio::time::sleep(REGISTRY_RETRY_DELAY).await;
    };

    let mut initialized = Vec::with_capacity(lyquids_with_deps.len());
    for (id, deps) in lyquids_with_deps {
        if let Err(error) = fco.init_deps(lyquor_seq::fco::InitDeps { lyquid: id, deps }).await {
            log_load_result(&resolver, id, Err(LoadError::FCO(id, error)));
            return;
        }
        initialized.push(id);
    }

    let process_manager = &process_manager;
    let results = join_all(initialized.into_iter().map(|id| async move {
        let result = process_manager
            .ensure_hosted(id)
            .await
            .map_err(|error| LoadError::Hosting(id, error));
        (id, result)
    }))
    .await;
    for (id, result) in results {
        log_load_result(&resolver, id, result);
    }
}

async fn watch_register_logs(
    registry: LyquidRegistry, process_manager: ProcessManagerHandle, fco: lyquor_seq::fco::FCOHandle,
    resolver: ContractResolverHandle, mut log_stream: mpsc::Receiver<LyteLog>,
) {
    while let Some(log) = log_stream.recv().await {
        let event: Option<RegisterEvent> = lyquor_primitives::decode_object(&log.data);
        if let Some(event) = event {
            let result = load_lyquid_closure(&registry, &process_manager, &fco, event.id).await;
            log_load_result(&resolver, event.id, result);
        }
    }
}

fn log_load_result(resolver: &ContractResolverHandle, id: LyquidID, result: Result<(), LoadError>) {
    match result {
        Ok(()) => tracing::info!(lyquid_id = %id, "Lyquid discovered and hosted"),
        Err(LoadError::Hosting(id, HostingError::DeploymentNotHostable(DeployStatus::Pending))) => {
            tracing::info!(
                lyquid_id = %id,
                "deferring Lyquid until deployment is available"
            );
        }
        Err(LoadError::Hosting(id, HostingError::DeploymentNotHostable(DeployStatus::Void))) => {
            tracing::info!(
                lyquid_id = %id,
                class = %LogClass::Client,
                "ignoring Lyquid with terminally void deployment"
            );
        }
        Err(error) => tracing::error!(
            lyquid_id = %id,
            class = %LogClass::CoreRuntime,
            error = ?error,
            "failed to load Lyquid"
        ),
    }
    resolver.notify_registered();
}
