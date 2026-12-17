use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};

use futures::future::BoxFuture;
use lyquor_api::{
    anyhow,
    call::CallParams,
    interface::{
        GetAddressByEd25519, GetAddressByEd25519Service, GetEd25519ByAddress, GetEd25519ByAddressService,
        GetEthContractAddr, GetEthContractAddrService,
    },
};
use lyquor_primitives::{Address, B256, ChainPos, LyquidID, LyquidNumber, NodeID, SequenceBackendID, encode_by_fields};
use lyquor_vm::scheduler::{RunOptions, RunSource};
use serde::Deserialize;
use tokio::sync::{OnceCell, SetOnce};
use tower::{Service, service_fn, util::BoxCloneSyncService};

use crate::lvm::Bartender;
use crate::manager::ProcessManagerHandle;
use crate::process::{Error, Lyquid};

/// Deployment metadata returned by the bartender registry.
///
/// Mirrors bartender's `DeployInfo` (postcard is positional: field order must
/// match `ldk/bartender/src/lib.rs`).
#[derive(Deserialize, Clone, Debug)]
pub struct DeployInfo {
    pub contract: Address,
    pub repo_hint: Option<String>,
    pub image_digest: lyquor_primitives::B256,
    pub status: lyquor_primitives::DeployStatus,
    pub deadline: Option<ChainPos>,
}

/// Read-only registry facade backed by the hosted bartender Lyquid.
#[derive(Clone)]
pub struct LyquidRegistry {
    inner: Arc<LyquidRegistryInner>,
}

// These two bartender getters read only the specified network version. Cache only
// a successful mapping; a bootstrap miss or failed lookup remains retryable.
struct VersionedReads<K, V>(Mutex<VecDeque<(K, Arc<OnceCell<V>>)>>);

impl<K: PartialEq, V: Copy> VersionedReads<K, V> {
    fn new() -> Self {
        Self(Mutex::new(VecDeque::new()))
    }

    async fn lookup<F>(&self, key: K, read: F) -> Result<Option<V>, Error>
    where
        F: Future<Output = Result<Option<V>, Error>>,
    {
        let cell = {
            let mut entries = self.0.lock().expect("registry cache mutex poisoned");
            if let Some((_, found)) = entries.iter().find(|(existing, _)| existing == &key) {
                found.clone()
            } else {
                if entries.len() >= 128 {
                    entries.pop_front();
                }
                let cell = Arc::new(OnceCell::new());
                entries.push_back((key, cell.clone()));
                cell
            }
        };
        match cell
            .get_or_try_init(|| async { read.await.map_err(Some)?.ok_or(None) })
            .await
        {
            Ok(value) => Ok(Some(*value)),
            Err(None) => Ok(None),
            Err(Some(error)) => Err(error),
        }
    }
}

struct LyquidRegistryInner {
    bartender: Lyquid,
    ids: VersionedReads<(LyquidNumber, Address), LyquidID>,
    contracts: VersionedReads<(LyquidNumber, LyquidID, u32), Address>,
    sequence_backend_id: SequenceBackendID,
    process_manager: SetOnce<ProcessManagerHandle>,
}

impl LyquidRegistry {
    /// Create a registry facade from the hosted bartender and sequence backend ID.
    pub fn new(bartender: Lyquid, sequence_backend_id: SequenceBackendID) -> Self {
        Self {
            inner: Arc::new(LyquidRegistryInner {
                bartender,
                ids: VersionedReads::new(),
                contracts: VersionedReads::new(),
                sequence_backend_id,
                process_manager: SetOnce::new(),
            }),
        }
    }

    /// Bind the process manager used for hosted Lyquid lookups.
    pub async fn bind_process_manager(&self, process_manager: ProcessManagerHandle) -> anyhow::Result<()> {
        if self.inner.process_manager.set(process_manager).is_err() {
            return Ok(());
        }
        Ok(())
    }

    /// Build the bartender service bundle exposed to hosted Lyquid VM environments.
    pub fn bartender_env(&self) -> Bartender {
        Bartender {
            get_address_by_ed25519: self.get_address_by_ed25519_service(),
            get_ed25519_by_address: self.get_ed25519_by_address_service(),
            get_eth_contract_address: self.get_eth_contract_addr_service(),
        }
    }

    /// Return the configured sequence backend ID.
    pub fn sequence_backend_id(&self) -> SequenceBackendID {
        self.inner.sequence_backend_id
    }

    /// Return a service wrapper for ed25519-to-address lookups.
    pub fn get_address_by_ed25519_service(&self) -> GetAddressByEd25519Service {
        let registry = self.clone();
        BoxCloneSyncService::new(service_fn(move |msg: GetAddressByEd25519| {
            let registry = registry.clone();
            async move {
                registry
                    .get_address_by_ed25519(msg.pos, msg.id)
                    .await
                    .map_err(anyhow::Error::from)
            }
        }))
    }

    /// Return a service wrapper for address-to-ed25519 lookups.
    pub fn get_ed25519_by_address_service(&self) -> GetEd25519ByAddressService {
        let registry = self.clone();
        BoxCloneSyncService::new(service_fn(move |msg: GetEd25519ByAddress| {
            let registry = registry.clone();
            async move {
                registry
                    .get_ed25519_by_address(msg.pos, msg.address)
                    .await
                    .map_err(anyhow::Error::from)
            }
        }))
    }

    /// Return a service wrapper for Lyquid contract address lookups.
    pub fn get_eth_contract_addr_service(&self) -> GetEthContractAddrService {
        let registry = self.clone();
        BoxCloneSyncService::new(service_fn(move |msg: GetEthContractAddr| {
            let registry = registry.clone();
            async move {
                registry
                    .get_eth_contract_address(msg.pos, msg.id)
                    .await
                    .map_err(anyhow::Error::from)
            }
        }))
    }

    /// Resolve a node address from an ed25519 node ID at a chain position.
    pub async fn get_address_by_ed25519(&self, pos: ChainPos, id: NodeID) -> Result<Option<Address>, Error> {
        self.address_by_ed25519(pos, id).await
    }

    /// Resolve an ed25519 node ID from an address at a chain position.
    pub async fn get_ed25519_by_address(&self, pos: ChainPos, address: Address) -> Result<Option<NodeID>, Error> {
        self.ed25519_by_address(pos, address).await
    }

    /// Resolve the active Ethereum contract address for a Lyquid at a chain position.
    pub async fn get_eth_contract_address(&self, pos: ChainPos, id: LyquidID) -> Result<Option<Address>, Error> {
        let process_manager = self.inner.process_manager.wait().await.clone();
        let lyquid = process_manager.get_lyquid(id).await?;
        self.eth_contract_address_for_lyquid(pos, id, lyquid).await
    }

    /// Resolve a Lyquid ID by deployed contract address.
    pub async fn get_id_by_contract(&self, addr: Address) -> Result<Option<LyquidID>, Error> {
        self.id_by_contract(addr).await
    }

    /// Resolve a hosted Lyquid and LyquidNumber by Ethereum contract address, returning `None` unless the address is
    /// the Lyquid's active contract at the given chain position.
    pub async fn get_lyquid_by_eth_addr(
        &self, addr: Address, pos: ChainPos,
    ) -> Result<Option<(Lyquid, LyquidNumber)>, Error> {
        let Some(id) = self.id_by_contract(addr).await? else {
            return Ok(None)
        };
        let process_manager = self.inner.process_manager.wait().await.clone();
        let Some(lyquid) = process_manager.get_lyquid(id).await? else {
            return Ok(None);
        };

        let Some(ln) = lyquid.get_lyquid_number(pos).await? else {
            return Ok(None);
        };
        let contract = self.contract_at_position(pos, id, ln.image).await?;
        if contract == Some(addr) {
            Ok(Some((lyquid, ln)))
        } else {
            Ok(None)
        }
    }

    /// Return registered Lyquids and dependency lists from the bartender registry.
    pub async fn get_registered_lyquid_list(&self) -> Result<Option<Vec<(LyquidID, Vec<LyquidID>)>>, Error> {
        self.registered_lyquid_list().await
    }

    /// Return deployment metadata for one indexed Lyquid deployment.
    pub async fn get_lyquid_deployment_info(&self, id: LyquidID, idx: u32) -> Result<Option<DeployInfo>, Error> {
        self.lyquid_deployment_info(id, idx).await
    }

    /// Return deployment metadata for the latest Lyquid deployment.
    pub async fn get_latest_lyquid_deployment_info(&self, id: LyquidID) -> Result<Option<DeployInfo>, Error> {
        self.latest_lyquid_deployment_info(id).await
    }

    /// Whether immutable content was admitted when `pos` was sequenced.
    pub(crate) async fn is_image_admitted(&self, pos: ChainPos, image_digest: B256) -> Result<bool, Error> {
        // Generated upgrades register with bartender later in the same
        // transaction as their image slot. Waiting for that later slot makes
        // this historical read independent of local task scheduling.
        self.inner.bartender.proc.wait_until_position(pos).await?;
        let Some(bar_ln) = self.inner.bartender.get_lyquid_number(pos).await? else {
            return Ok(false);
        };
        let call = self
            .inner
            .bartender
            .call_instance_func_decoded(
                bar_ln,
                CallParams::builder()
                    .caller(Address::ZERO)
                    .method("is_image_admitted".into())
                    .input(encode_by_fields!(image_digest: B256 = image_digest).into())
                    .build(),
                RunOptions::new(RunSource::Bartender),
            )
            .await;
        call.await.map_err(|e| lyquor_vm::Error::from(e).into())
    }

    /// Return all deployed Lyquid IDs known by the bartender registry.
    pub async fn get_deployed_lyquid_list(&self) -> Result<Vec<LyquidID>, Error> {
        self.deployed_lyquid_list().await
    }

    async fn id_by_contract(&self, addr: Address) -> Result<Option<LyquidID>, Error> {
        let bar_ln = self.inner.bartender.latest_number().await;
        self.inner
            .ids
            .lookup((bar_ln, addr), self.read_id_at_version(bar_ln, addr))
            .await
    }

    async fn read_id_at_version(&self, bar_ln: LyquidNumber, addr: Address) -> Result<Option<LyquidID>, Error> {
        let call = {
            self.inner
                .bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_lyquid_id_by_eth_addr".into())
                        .input(encode_by_fields!(addr: Address = addr).into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        match call.await {
            Ok(id) => Ok(id),
            // During bartender bootstrap the address lookup may race ahead of
            // the first image load. Deployment polling should keep waiting in
            // that state; post-bootstrap registry failures still propagate.
            Err(lyquor_vm::instance::Error::ImageNotFound) => Ok(None),
            Err(e) => Err(lyquor_vm::Error::from(e).into()),
        }
    }

    async fn registered_lyquid_list(&self) -> Result<Option<Vec<(LyquidID, Vec<LyquidID>)>>, Error> {
        let call = {
            let bar_ln = self.inner.bartender.latest_number().await;
            // TODO: get_lyquid_list_with_deps() is not scalable even if the node wants to subscribe to all
            // lyquids. This should move to an iterator-style invocation.
            self.inner
                .bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_lyquid_list_with_deps".into())
                        .input(encode_by_fields!().into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let result: Vec<(LyquidID, Vec<LyquidID>)> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(Some(result))
    }

    /// Return the index of the Lyquid's first `Live` deployment (hosting base),
    /// or `None` when no deployment has been certified available yet.
    pub async fn get_hosting_base(&self, id: LyquidID) -> Result<Option<u32>, Error> {
        let call = {
            let bar_ln = self.inner.bartender.latest_number().await;
            self.inner
                .bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_hosting_base".into())
                        .input(encode_by_fields!(id: LyquidID = id).into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let result: Option<u32> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(result)
    }

    async fn lyquid_deployment_info(&self, id: LyquidID, nth: u32) -> Result<Option<DeployInfo>, Error> {
        let call = {
            let bar_ln = self.inner.bartender.latest_number().await;
            // TODO: get_lyquid_list() is not scalable even if the node wants to subscribe to all
            // lyquids. This should move to an iterator-style invocation.
            self.inner
                .bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_lyquid_deployment_info".into())
                        .input(encode_by_fields!(id: LyquidID = id, nth: u32 = nth).into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let result: Option<DeployInfo> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(result)
    }

    async fn latest_lyquid_deployment_info(&self, id: LyquidID) -> Result<Option<DeployInfo>, Error> {
        let call = {
            let bar_ln = self.inner.bartender.latest_number().await;
            self.inner
                .bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_last_lyquid_deployment_info".into())
                        .input(encode_by_fields!(id: LyquidID = id).into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let result: Option<DeployInfo> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(result)
    }

    async fn deployed_lyquid_list(&self) -> Result<Vec<LyquidID>, Error> {
        let call = {
            let bar_ln = self.inner.bartender.latest_number().await;
            self.inner
                .bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_lyquid_list".into())
                        .input(encode_by_fields!().into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let resp: Vec<LyquidID> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(resp)
    }

    async fn eth_contract_address_for_lyquid(
        &self, pos: ChainPos, id: LyquidID, lyquid: Option<Lyquid>,
    ) -> Result<Option<Address>, Error> {
        let Some(lyquid) = lyquid else {
            return Ok(None);
        };
        let Some(ln) = lyquid.get_lyquid_number(pos).await? else {
            return Ok(None);
        };
        self.contract_at_position(pos, id, ln.image).await
    }

    async fn contract_at_position(&self, pos: ChainPos, id: LyquidID, ln_image: u32) -> Result<Option<Address>, Error> {
        let Some(bar_ln) = self.inner.bartender.get_lyquid_number(pos).await? else {
            return Ok(None);
        };
        self.inner
            .contracts
            .lookup((bar_ln, id, ln_image), self.read_contract(bar_ln, id, ln_image))
            .await
    }

    async fn read_contract(&self, bar_ln: LyquidNumber, id: LyquidID, ln_image: u32) -> Result<Option<Address>, Error> {
        let call = {
            self.inner
                .bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_eth_addr".into())
                        .input(encode_by_fields!(id: LyquidID = id, ln_image: u32 = ln_image).into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let result: Option<Address> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(result)
    }

    async fn address_by_ed25519(&self, pos: ChainPos, id: NodeID) -> Result<Option<Address>, Error> {
        let bartender = self.inner.bartender.clone();
        let call = {
            let Some(bar_ln) = bartender.get_lyquid_number(pos).await? else {
                return Ok(None);
            };
            bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_address_by_ed25519".into())
                        .input(encode_by_fields!(id: NodeID).into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let result: Option<Address> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(result)
    }

    async fn ed25519_by_address(&self, pos: ChainPos, address: Address) -> Result<Option<NodeID>, Error> {
        let bartender = self.inner.bartender.clone();
        let call = {
            let Some(bar_ln) = bartender.get_lyquid_number(pos).await? else {
                return Ok(None);
            };
            bartender
                .call_instance_func_decoded(
                    bar_ln,
                    CallParams::builder()
                        .caller(Address::ZERO)
                        .method("get_ed25519_by_address".into())
                        .input(encode_by_fields!(address: Address).into())
                        .build(),
                    RunOptions::new(RunSource::Bartender),
                )
                .await
        };
        let result: Option<NodeID> = call.await.map_err(lyquor_vm::Error::from)?;
        Ok(result)
    }
}

impl Service<lyquor_seq::eth::GetContract> for LyquidRegistry {
    type Response = Address;
    type Error = anyhow::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: lyquor_seq::eth::GetContract) -> Self::Future {
        let registry = self.clone();
        Box::pin(async move {
            let lyquor_seq::eth::GetContract { id, idx } = msg;
            match idx {
                Some(idx) => registry
                    .get_lyquid_deployment_info(id, idx)
                    .await?
                    .map(|info| info.contract)
                    .ok_or_else(|| anyhow::anyhow!("Unknown lyquid deployment {id}:{idx}.")),
                None => registry
                    .get_latest_lyquid_deployment_info(id)
                    .await?
                    .map(|info| info.contract)
                    .ok_or_else(|| anyhow::anyhow!("Unknown latest lyquid deployment {id}.")),
            }
        })
    }
}
