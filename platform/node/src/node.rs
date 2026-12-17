//! Node assembly, startup, and ordered shutdown.
//!
//! The binary owns process concerns such as CLI parsing, Tokio runtimes, Anvil, and Unix signals.
//! This module owns the long-lived node components themselves: it constructs ordinary capability
//! handles, immediately registers their task groups, and records the teardown dependencies between
//! them.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use barstrainer_client::SigningIdentity;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use lyquor_api::{
    anyhow::{self, Context as _},
    log::LogClass,
    store::{KVStore, Key, PrefixedKVStore, ShadowKVStore},
    subkey_builder,
    subsys::{SubsysId, Supervisor, TaskGroup},
};
use lyquor_config::{
    config::{DB, NodeConfig},
    profile::LyquorProfile,
};
use lyquor_db::{MemDB, RocksDB};
use lyquor_hosting::{
    EgressConfig, ImageResolver, LyquidConfig, LyquidLogConfig, LyquidRegistry, ProcessFactory, ProcessFactoryDeps,
    ProcessManagerConfig, ProcessStoreFactory, ProcessStores, Sequencer, VmRuntime,
};
use lyquor_image_store::{DirectoryOciStore, DirectoryRepo, LyquidImageStore, OciDistributionStore};
use lyquor_jsonrpc::client::{ClientConfig, ClientHandle};
use lyquor_jsonrpc::types::{EthGetChainId, EthGetChainIdResp};
use lyquor_net::hub::{Hub, HubConfig};
use lyquor_primitives::{Address, Bytes, LyquidID, LyquidNumber, LyteLog};
use lyquor_seq::{eth, fco::FCOConfig};
use lyquor_tls::TlsConfig;
use tower::util::BoxCloneSyncService;

use crate::availability::run_availability_watcher;
use crate::db::DBFlusher;
use crate::discovery::{ContractResolver, run_registration_watcher};
use crate::http;
use crate::http::httptls::{HttpsTlsConfig, HttpsTlsRuntime};
use crate::image_discovery::{PeerImageSource, serve_image_service};
use crate::node_name_adoption::NodeNameAdoptionConfig;
use crate::peer_discovery::PeerDiscoveryConfig;
use crate::side_effects::{SideEffectRuntime, build_side_effect_runtime};

subkey_builder!(RootSubKey(
    ([0x01])-lyquid() => Key,
    ([0x02])-fco() => Key,
    ([0x03])-log() => Key,
    ([0x04])-side_effect_store() => Key,
    ([0x05])-node_name_adoption() => Key,
));

fn subkey() -> &'static RootSubKey {
    static KEY: std::sync::OnceLock<RootSubKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| RootSubKey::new(Bytes::new().into()))
}

/// File name of the devnet Anvil state snapshot inside the profile data directory.
pub const ANVIL_STATE_FILENAME: &str = "anvil-state.json";

/// Path of the devnet Anvil state snapshot for a profile.
pub fn anvil_state_path(data_dir: &Path, profile_id: &str) -> PathBuf {
    data_dir.join(profile_id).join(ANVIL_STATE_FILENAME)
}

fn internal_api_target(addr: SocketAddr, https: bool) -> String {
    let addr = match addr {
        SocketAddr::V4(addr) if addr.ip().is_unspecified() => SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port())),
        SocketAddr::V6(addr) if addr.ip().is_unspecified() => SocketAddr::from((Ipv6Addr::LOCALHOST, addr.port())),
        addr => addr,
    };
    let scheme = if https { "https" } else { "http" };
    format!("{scheme}://{addr}")
}

/// Solana fees are paid by the same derived Ed25519 identity advertised in NodeID.
fn solana_fee_payer(tls_config: &TlsConfig) -> Arc<lyquor_crypto::ed25519_dalek::SigningKey> {
    tls_config.signing_key()
}

const PROGRESS_KEY: [u8; 1] = [0x00];

subkey_builder!(ProcessStoreRootSubkey(
    ([])-lyquid(&LyquidID) => ProcessLyquidSubkey,
));

subkey_builder!(ProcessLyquidSubkey(
    (PROGRESS_KEY)-progress() => Key
));

type NodeStore = Arc<ShadowKVStore<Box<dyn KVStore>>>;

fn register_topic() -> lyquor_primitives::LyteLogTopic {
    LyteLog::tagged_value_topic("Register")
}

fn lyquid_number_map_factory() -> lyquor_hosting::LyquidNumberMapFactory {
    Arc::new(|store, cache_size| {
        Box::pin(async move {
            let store = lyquor_db::SortedMappingStore::new(store, cache_size).await?;
            Ok(Arc::new(store) as lyquor_hosting::LyquidNumberMap)
        })
    })
}

fn kv_store_backed_process_store_factory<V: KVStore + 'static>(store: Arc<V>) -> ProcessStoreFactory {
    Arc::new(move |id| {
        let store = store.clone();
        Box::pin(async move {
            let subkey = ProcessStoreRootSubkey::new([].into()).lyquid(&id);
            let vm_root: Arc<dyn KVStore> = Arc::new(PrefixedKVStore::new(store.clone(), subkey.prefix().clone()));
            let vm = lyquor_vm::InstanceStores::kv(vm_root).await?;
            let progress: Arc<dyn KVStore> = Arc::new(PrefixedKVStore::new(store.clone(), subkey.progress()));
            Ok(ProcessStores { vm, progress })
        })
    })
}

/// Inputs the binary resolves before handing control to [`LyquorNode::start`].
pub struct NodeArgs {
    pub config: Arc<NodeConfig>,
    pub profile: Arc<LyquorProfile>,
    pub seq_eth_url: String,
    pub tls_config: TlsConfig,
    pub started_anvil: bool,
    pub vm_runtime: tokio::runtime::Handle,
}

/// A running Lyquor node whose supervisor owns every long-lived node component.
pub struct LyquorNode {
    supervisor: Supervisor,
}

lyquor_primitives::debug_struct_name!(LyquorNode);

impl LyquorNode {
    /// Construct the node and register every successfully-started component with its task group.
    ///
    /// A later failure drains all earlier components in graph order before the error is returned.
    pub async fn start(args: NodeArgs) -> anyhow::Result<Self> {
        let bartender_id = *args.profile.bartender_id();
        let mut supervisor = Supervisor::default();

        if let Err(error) = Self::compose(&mut supervisor, args).await {
            tracing::error!(
                class = %LogClass::NodeConfig,
                error = ?error,
                "node startup failed; stopping initialized subsystems"
            );
            supervisor.shutdown().await;
            return Err(error);
        }

        tracing::info!(lyquid_id = %bartender_id, "node initialization complete");
        Ok(Self { supervisor })
    }

    /// Wait until every node subsystem has finished without requesting shutdown.
    pub async fn finished(&self) {
        self.supervisor.finished().await;
    }

    /// Stop all node components in dependency order and wait until they drain.
    pub async fn shutdown(self) {
        self.supervisor.shutdown().await;
    }

    async fn compose(supervisor: &mut Supervisor, args: NodeArgs) -> anyhow::Result<()> {
        let NodeArgs {
            config,
            profile,
            seq_eth_url,
            tls_config,
            started_anvil,
            vm_runtime,
        } = args;
        let bartender_id = *profile.bartender_id();
        let bartender_addr =
            Address::from_str(profile.bartender_addr()).context("Invalid bartender address in profile.")?;

        //// 1. Infrastructure: UPC hub, sequencer JSON-RPC, and DNS publication inputs.
        let serving_dns_suffix = config.resolved_serving_dns_suffix()?;
        let dns_publish_inputs = prepare_dns_publish(&config, &tls_config);

        // Extract cert/key before moving tls_config (needed for HTTPS TLS after adoption, NNS Block 5)
        let tls_cert = tls_config.cert.clone();
        let tls_key = tls_config.key.clone_key();
        let tls_node_id = tls_config.node_id();
        let solana_signer = solana_fee_payer(&tls_config);

        let (hub, hub_task_group) = HubConfig {
            tls_config,
            listen_addr: config.network.upc_addr.clone(),
        }
        .spawn()
        .await
        .context("Failed to setup network.")?;
        let hub_id = supervisor.register("network-hub", hub_task_group);
        let (peer_discovery, peer_discovery_task_group) = PeerDiscoveryConfig {
            external_host: config.network.external_host.clone(),
            hub: hub.clone(),
        }
        .spawn()?;
        let peer_discovery_id = supervisor.register("peer-discovery", peer_discovery_task_group);
        supervisor.stop_before(peer_discovery_id, hub_id);
        hub.serve_rpc(peer_discovery);
        // Connect to configured peers
        connect_configured_peers(&hub, &config).await?;

        // `lyquor-jsonrpc` is a toolchain crate, so its cancellation token is bridged by this
        // composition-local supervisor task rather than a platform task group in that crate.
        let client_shutdown = CancellationToken::new();
        let client = ClientConfig::builder()
            .url(seq_eth_url.parse()?)
            .build()
            .into_client(client_shutdown.child_token());
        let stopped_client = client.clone();
        let client_id = supervisor.spawn("jsonrpc-client", move |task_group| async move {
            task_group.shutdown_token().cancelled().await;
            client_shutdown.cancel();
            stopped_client.wait_for_shutdown().await;
        });

        let chain_id: u64 = client
            .request::<EthGetChainId, EthGetChainIdResp>(EthGetChainId)
            .await
            .context("Failed to query sequence backend chain ID.")?
            .0
            .to();
        let sequence_backend_id = lyquor_primitives::sequence_backend_id(chain_id, bartender_addr);

        //// 2. Persistent state and side effects.
        let store = open_store(&config, &profile, started_anvil)?;
        let store_factory =
            kv_store_backed_process_store_factory(Arc::new(PrefixedKVStore::new(store.clone(), subkey().lyquid())));

        //// 3. Fate-constrained ordering: contract resolution, Ethereum backend, and FCO.
        let resolver = ContractResolver::new(bartender_id, bartender_addr).handle();
        let (backend_for_fco, eth_task_group, sequence_submitter) = setup_eth_backend(
            config.as_ref(),
            &profile,
            resolver.contract_registry_service(),
            resolver.hosting_base_service(),
            client.clone(),
            chain_id,
        )
        .await?;
        let eth_id = supervisor.register("eth-backend", eth_task_group);
        supervisor.stop_before(eth_id, client_id);

        let SideEffectRuntime {
            store: side_effect_store,
            provider: side_effect_provider,
        } = build_side_effect_runtime(config.as_ref(), store.clone(), subkey().side_effect_store())?;
        let archive_inbound_store = (!side_effect_provider.is_selective_hosting()).then(|| side_effect_store.clone());

        let solana = if config.solana_destinations.is_empty() {
            None
        } else {
            let mut adapters = lyquor_solana::SolanaAdapters::default();
            for destination in &config.solana_destinations {
                adapters.insert(
                    &destination.genesis_hash,
                    Arc::new(lyquor_solana::SolanaSubmitter::new(
                        Arc::new(lyquor_solana::HttpRpc::new(&destination.rpc_url)?),
                        solana_signer.clone(),
                        config.solana_priority_fee_lamports,
                    )),
                )?;
            }
            Some(Arc::new(adapters))
        };
        // Receiver certificates may target the sequencing chain itself. Share its
        // submitter so certificates and governance calls reserve nonces together.
        let mut remote_evm = std::collections::HashMap::from([(
            chain_id,
            Arc::new(lyquor_seq::fco::RemoteEvmDestination {
                oracle: eth::OracleService::new(
                    client.clone(),
                    serde_json::from_str(profile.finality()).context("Invalid finality tag.")?,
                ),
                submitter: sequence_submitter,
            }),
        )]);
        let mut remote_evm_client_ids = Vec::new();
        if !config.remote_evm_destinations.is_empty() {
            let submitter = config.resolved_submitter(profile.network_type())?;
            let signer = Arc::new(lyquor_eth::signer_from_hex(&submitter.key_hex)?);
            for destination in &config.remote_evm_destinations {
                let id = destination.chain_id;
                anyhow::ensure!(
                    id != chain_id && !remote_evm.contains_key(&id),
                    "Duplicate or local chain ID in remote EVM destinations: {id}"
                );
                let shutdown = CancellationToken::new();
                let client = ClientConfig::builder()
                    .url(destination.rpc_url.parse()?)
                    .build()
                    .into_client(shutdown.child_token());
                let stopped_client = client.clone();
                let task_id = supervisor.spawn("remote-evm-client", move |task_group| async move {
                    task_group.shutdown_token().cancelled().await;
                    shutdown.cancel();
                    stopped_client.wait_for_shutdown().await;
                });
                let actual: EthGetChainIdResp =
                    tokio::time::timeout(std::time::Duration::from_secs(20), client.request(EthGetChainId))
                        .await
                        .context("Remote EVM chain ID request timed out")??;
                anyhow::ensure!(
                    actual.0.to::<u64>() == id,
                    "Wrong RPC chain ID for remote EVM destination {id}"
                );
                remote_evm.insert(
                    id,
                    Arc::new(lyquor_seq::fco::RemoteEvmDestination {
                        oracle: eth::OracleService::new(client.clone(), lyquor_jsonrpc::types::BlockNumber::Finalized)
                            .with_included_receivers(destination.included_oracle_receivers.iter().copied()),
                        submitter: Arc::new(configured_eth_submitter(client, signer.clone(), id)?),
                    }),
                );
                remote_evm_client_ids.push(task_id);
            }
        }
        let (fco_handle, fco_task_group) = FCOConfig::new(
            backend_for_fco,
            Arc::new(PrefixedKVStore::new(store.clone(), subkey().fco())),
            Some(profile.init_chain_position()),
            side_effect_provider,
            archive_inbound_store,
        )
        .with_solana(solana)
        .with_remote_evm(remote_evm)
        .spawn()
        .await
        .map_err(anyhow::Error::from)?;
        let fco_id = supervisor.register("fco", fco_task_group);
        supervisor.stop_before(fco_id, eth_id);
        for client_id in remote_evm_client_ids {
            supervisor.stop_before(fco_id, client_id);
        }

        //// 4. Lyquid log, image storage, VM, and hosted-process manager.
        let log_store: Arc<dyn KVStore> = Arc::new(PrefixedKVStore::new(store.clone(), subkey().log()));
        let (log_handle, log_task_group) = LyquidLogConfig::new(log_store).spawn()?;
        let log_id = supervisor.register("lyquid-log", log_task_group);

        let image_repo = Arc::new(
            DirectoryRepo::new(&config.resolved_image_repo_dir())
                .await
                .context("Failed to initialize image store.")?,
        );
        let image_repo_for_resolver: Arc<dyn LyquidImageStore> = image_repo.clone();
        let image_repo_for_http: Arc<dyn OciDistributionStore> = Arc::new(DirectoryOciStore::new(image_repo.clone()));
        serve_image_service(&hub, image_repo);
        let availability_image_resolver = Arc::new(ImageResolver::new(
            image_repo_for_resolver.clone(),
            config.image.fallback_repos.clone(),
        ));
        let image_resolver = Arc::new(ImageResolver::new_with_fallback_artifact_source(
            image_repo_for_resolver,
            config.image.fallback_repos.clone(),
            BoxCloneSyncService::new(PeerImageSource::new(hub.clone())),
        ));

        let api_listener = TcpListener::bind(&config.network.api_addr)
            .await
            .context("Failed to bind HTTP API listener.")?;
        let https_enabled = config.network.acme.is_some();
        let node_api_target = internal_api_target(api_listener.local_addr()?, https_enabled);
        let egress_config = match config.profile.sequencer_rpc.as_deref() {
            Some(sequencer_rpc) => EgressConfig::default().with_sequencer_rpc_target(sequencer_rpc),
            None => EgressConfig::default().with_sequencer_rpc_from_sequencer_url(&seq_eth_url),
        }
        .and_then(|egress| match config.profile.source_rpc.as_deref() {
            Some(source_rpc) => egress.with_source_rpc_target(source_rpc),
            None => Ok(egress),
        })
        .and_then(|egress| egress.with_node_api_target(node_api_target))
        .context("Failed to configure VM HTTP egress")?;
        let lvm = VmRuntime::new(
            vm_runtime,
            hub.clone(),
            Some(Sequencer {
                inter: lyquor_api::interface::InterCallService::new(fco_handle.clone()),
                submit: lyquor_api::interface::SubmitService::new(fco_handle.clone()),
                fetch_oracle_info: lyquor_api::interface::OracleInfoService::new(fco_handle.clone()),
            }),
            egress_config,
            sequence_backend_id,
        )
        .context("Failed to initialize shared wasmtime engine.")?;
        let (process_manager_handle, process_manager_task_group) = ProcessManagerConfig::new(
            bartender_id,
            ProcessFactory::new(
                lvm,
                ProcessFactoryDeps {
                    fco: fco_handle.clone(),
                    store_factory,
                    lyquid_number_map_factory: lyquid_number_map_factory(),
                    image_resolver: image_resolver.clone(),
                    side_effect_store,
                    log_hub: log_handle.clone(),
                    config: LyquidConfig::builder().build(),
                },
            ),
        )
        .spawn()
        .await?;
        let process_manager_id = supervisor.register("process-manager", process_manager_task_group);
        for dependency in [fco_id, log_id, hub_id] {
            supervisor.stop_before(process_manager_id, dependency);
        }

        //// 5. Registry, HTTP API, bartender readiness, and long-lived node watchers.
        let bartender = process_manager_handle
            .get_bartender()
            .await
            .context("Failed to obtain bartender.")?;
        let registry = LyquidRegistry::new(bartender.clone(), sequence_backend_id);
        registry
            .bind_process_manager(process_manager_handle.clone())
            .await
            .context("Failed to bind process manager into LyquidRegistry.")?;
        process_manager_handle
            .bind_registry(registry.clone())
            .await
            .context("Failed to bind LyquidRegistry into ProcessManager.")?;

        // NNS node-name adoption worker (issue #1553, Block 2)
        let adoption_store: Arc<dyn KVStore> =
            Arc::new(PrefixedKVStore::new(store.clone(), subkey().node_name_adoption()));
        let (adoption_handle, adoption_task_group) = NodeNameAdoptionConfig {
            store: adoption_store,
            process_manager: process_manager_handle.clone(),
            self_node_id: hub.get_id(),
            poll_interval: Duration::from_secs(20),
        }
        .spawn()
        .await
        .context("Failed to start node-name adoption.")?;
        let adoption_id = supervisor.register("node-name-adoption", adoption_task_group);
        supervisor.stop_before(adoption_id, process_manager_id);

        // Start HTTPS TLS with NNS multi-certificate support (Block 5: issue #1553)
        let (http_tls, tls_id) = match spawn_https_tls(
            &config,
            &tls_cert,
            &tls_key,
            tls_node_id,
            &serving_dns_suffix,
            adoption_handle.live_names(),
        )
        .await?
        {
            Some((runtime, task_group)) => {
                let id = supervisor.register("https-tls", task_group);
                supervisor.stop_before(id, adoption_id);
                (Some(runtime), Some(id))
            }
            None => (None, None),
        };

        // Start DNS publish worker (Block 4: issue #1553)
        if let Some(inputs) = dns_publish_inputs {
            spawn_dns_publish(
                supervisor,
                &config,
                &serving_dns_suffix,
                &adoption_handle,
                adoption_id,
                inputs,
            );
        }

        let (_, http_task_group) = http::HttpServerConfig {
            listener: api_listener,
            client: client.clone(),
            fco: fco_handle.clone(),
            process_manager: process_manager_handle.clone(),
            registry: registry.clone(),
            node_service_context: http::NodeServiceContext::new(config.clone(), hub.clone()),
            oci_store: image_repo_for_http,
            http_tls: http_tls.clone(),
            node_adoption: Some(adoption_handle),
        }
        .spawn()
        .await?;
        let http_id = supervisor.register("http-server", http_task_group);
        for dependency in [client_id, fco_id, process_manager_id, hub_id] {
            supervisor.stop_before(http_id, dependency);
        }
        if let Some(tls_id) = tls_id {
            supervisor.stop_before(http_id, tls_id);
        }

        let register_topic = register_topic();
        let register_count = log_handle.get_number_of_records(bartender_id, register_topic).await;
        if register_count == 0 {
            tracing::info!(lyquid_id = %bartender_id, "waiting for bartender registration");
            log_handle
                .wait_next(bartender_id, register_topic)
                .await
                .context("Failed to wait for bartender registration.")?;
        }
        let bartender_number = bartender.max_number().await.unwrap_or(LyquidNumber::ZERO);
        tracing::debug!(
            lyquid_id = %bartender_id,
            version = %bartender_number,
            "waiting for bartender replay"
        );
        bartender
            .wait_until(bartender_number)
            .await
            .context("Failed to wait for the initial re-execution of bartender.")?;
        resolver
            .bind_registry(registry.clone())
            .await
            .context("Failed to bind LyquidRegistry into ContractResolver.")?;

        let registration_stream = log_handle
            .subscribe(bartender_id, register_topic)
            .await
            .context("Failed to subscribe to log system for RegistrationWatcher.")?;
        let registration_fco = fco_handle.clone();
        let registration_id = supervisor.spawn("registration-watcher", move |task_group| {
            run_registration_watcher(
                registry,
                process_manager_handle,
                registration_fco,
                resolver,
                registration_stream,
                task_group.shutdown_token().clone(),
            )
        });
        for dependency in [process_manager_id, fco_id, log_id] {
            supervisor.stop_before(registration_id, dependency);
        }

        let availability_stream = log_handle
            .subscribe(bartender_id, LyteLog::tagged_value_topic("AvailabilityPending"))
            .await
            .context("Failed to subscribe to log system for AvailabilityWatcher.")?;
        let availability_id = supervisor.spawn("availability-watcher", move |task_group| {
            run_availability_watcher(
                bartender,
                availability_image_resolver,
                availability_stream,
                task_group.shutdown_token().clone(),
            )
        });
        for dependency in [process_manager_id, log_id] {
            supervisor.stop_before(availability_id, dependency);
        }

        //// 6. Durability: periodic flushing while FCO is live, including a final flush on shutdown.
        let flusher_store = store.clone();
        let flusher_fco = fco_handle.clone();
        let flush_interval = Duration::from_secs(config.flush_interval_secs);
        let flusher_id = supervisor.spawn("db-flusher", move |task_group| async move {
            DBFlusher {
                store: flusher_store,
                fco: flusher_fco,
                flush_interval,
            }
            .run(task_group.shutdown_token().clone())
            .await;
        });
        supervisor.stop_before(process_manager_id, flusher_id);
        supervisor.stop_before(flusher_id, fco_id);

        Ok(())
    }
}

async fn connect_configured_peers(hub: &Hub, config: &NodeConfig) -> anyhow::Result<()> {
    let local_node_id = hub.get_id();
    for peer in &config.peers {
        if peer.node_id == local_node_id {
            continue;
        }
        hub.add_peer(&peer.node_id, &peer.upc_addr)
            .await
            .map_err(|error| anyhow::anyhow!("Failed to add network peer {}: {error}", peer.node_id))?;
    }
    Ok(())
}

fn configured_eth_submitter(
    client: ClientHandle, signer: Arc<dyn lyquor_eth::Signer + Send + Sync>, chain_id: u64,
) -> anyhow::Result<lyquor_eth::EthSubmitter> {
    let submitter = lyquor_eth::EthSubmitter::new(client, signer).with_chain_id(chain_id);
    let Some(limit) = std::env::var_os("LYQUOR_ETH_BROADCAST_CONCURRENCY") else {
        return Ok(submitter);
    };
    let limit = limit
        .to_str()
        .and_then(|limit| limit.parse::<std::num::NonZeroUsize>().ok())
        .filter(|limit| limit.get() <= 100)
        .context("LYQUOR_ETH_BROADCAST_CONCURRENCY must be in 1..=100")?;
    tracing::info!(chain_id, max_in_flight = limit.get(), "EVM pipelined broadcast enabled");
    Ok(submitter.with_pipelined_broadcasts(limit))
}

async fn setup_eth_backend(
    config: &NodeConfig, profile: &LyquorProfile, registry: eth::ContractRegistry,
    hosting_base: eth::HostingBaseRegistry, client: ClientHandle, chain_id: u64,
) -> anyhow::Result<(eth::Backend, TaskGroup, Arc<lyquor_eth::EthSubmitter>)> {
    let finality_tag: lyquor_jsonrpc::types::BlockNumber =
        serde_json::from_str(profile.finality()).context("Invalid finality tag.")?;
    let submitter = config
        .resolved_submitter(profile.network_type())
        .context("Failed to resolve Ethereum submitter config.")?;
    let submitter_signer =
        lyquor_eth::signer_from_hex(&submitter.key_hex).context("Invalid Ethereum submitter private key.")?;
    let blocks_per_request = match std::env::var("LYQUOR_ETH_BLOCKS_PER_REQUEST") {
        Ok(value) => value
            .parse::<std::num::NonZeroUsize>()
            .context("LYQUOR_ETH_BLOCKS_PER_REQUEST must be a positive integer")?,
        Err(std::env::VarError::NotPresent) => std::num::NonZeroUsize::new(10).unwrap(),
        Err(error) => return Err(error).context("Invalid LYQUOR_ETH_BLOCKS_PER_REQUEST"),
    };
    let head_poll_interval_ms = match std::env::var("LYQUOR_ETH_HEAD_POLL_INTERVAL_MS") {
        Ok(value) => value
            .parse::<std::num::NonZeroU64>()
            .context("LYQUOR_ETH_HEAD_POLL_INTERVAL_MS must be a positive integer")?,
        Err(std::env::VarError::NotPresent) => std::num::NonZeroU64::new(eth::DEFAULT_HEAD_POLL_INTERVAL_MS).unwrap(),
        Err(error) => return Err(error).context("Invalid LYQUOR_ETH_HEAD_POLL_INTERVAL_MS"),
    };
    tracing::info!(
        chain_id,
        head_poll_interval_ms = head_poll_interval_ms.get(),
        "Sequencer head fallback interval configured"
    );

    let eth_submitter = Arc::new(configured_eth_submitter(
        client.clone(),
        Arc::new(submitter_signer),
        chain_id,
    )?);

    let (backend, tasks) = eth::Config::builder()
        .client(client)
        .finality_tag(finality_tag)
        .head_poll_interval_ms(head_poll_interval_ms)
        .registry(registry)
        .hosting_base(hosting_base)
        .submitter(eth_submitter.clone())
        .blocks_per_request(blocks_per_request)
        .contract_map_factory(Arc::new(|store, cache_size| {
            Box::pin(async move {
                let store = lyquor_db::SortedMappingStore::new(store, cache_size).await?;
                Ok(Arc::new(store) as eth::ContractMap)
            })
        }))
        .build()
        .spawn()?;
    Ok((backend, tasks, eth_submitter))
}

fn open_store(config: &NodeConfig, profile: &LyquorProfile, started_anvil: bool) -> anyhow::Result<NodeStore> {
    Ok(match &config.storage.db {
        DB::MemDb => {
            tracing::warn!(
                storage_backend = "memory",
                class = %LogClass::NodeConfig,
                "node storage is ephemeral"
            );
            Arc::new(ShadowKVStore::new(Box::new(MemDB::new()) as Box<dyn KVStore>))
        }
        DB::RocksDb { .. } => {
            let base_dir = config.resolved_db_dir();
            let store = Arc::new(ShadowKVStore::new(
                Box::new(RocksDB::new(&base_dir.join(profile.id()))?) as Box<dyn KVStore>,
            ));

            if started_anvil {
                let state_file = anvil_state_path(&base_dir, profile.id());
                if state_file.exists() {
                    tracing::info!(path = %state_file.display(), "using Anvil state file");
                } else {
                    tracing::info!(path = %state_file.display(), "starting Anvil with fresh state");
                }
            }

            store
        }
    })
}

async fn spawn_https_tls(
    config: &NodeConfig, tls_cert: &[CertificateDer<'static>], tls_key: &PrivateKeyDer<'static>,
    tls_node_id: lyquor_primitives::NodeID, serving_dns_suffix: &str, live_names: watch::Receiver<HashSet<String>>,
) -> anyhow::Result<Option<(HttpsTlsRuntime, TaskGroup)>> {
    let Some(mut acme_config) = config.network.acme.clone() else {
        return Ok(None);
    };
    acme_config.storage_path = config
        .resolved_acme_storage_path()
        .expect("resolved ACME storage path should exist when ACME is configured");
    let acme = match crate::acme::Acme::new_from_parts(
        acme_config,
        config.network.barstrainer_addr.clone().unwrap_or_default(),
        serving_dns_suffix.to_owned(),
        tls_cert,
        tls_key,
        tls_node_id,
    ) {
        Ok(acme) => acme,
        Err(error) => {
            tracing::warn!(
                class = %LogClass::NodeConfig,
                error = ?error,
                "failed to construct ACME configuration"
            );
            return Ok(None);
        }
    };
    let domain = barstrainer_client::fqdn_for_node(&tls_node_id, serving_dns_suffix, None);
    let wildcard_domain = barstrainer_client::fqdn_for_node(&tls_node_id, serving_dns_suffix, Some("*"));
    match HttpsTlsConfig::new(
        acme,
        vec![domain, wildcard_domain],
        tls_cert.to_vec(),
        tls_key.clone_key(),
        live_names,
        serving_dns_suffix.to_owned(),
    )
    .spawn()
    .await
    {
        Ok((runtime, task_group)) => Ok(Some((runtime, task_group))),
        Err(error) => {
            tracing::warn!(
                class = %LogClass::NodeConfig,
                error = ?error,
                "failed to initialize HTTP TLS"
            );
            Ok(None)
        }
    }
}

/// Resolve the inputs for the DNS-publish worker, or `None` if external DNS publication is not
/// configured — matching the previous one-shot function's skip behavior byte-for-byte.
struct DnsPublishInputs {
    identity: SigningIdentity,
    external_host: String,
    barstrainer_addr: String,
}

fn prepare_dns_publish(config: &NodeConfig, tls_config: &TlsConfig) -> Option<DnsPublishInputs> {
    let (Some(external_host), Some(barstrainer_addr)) = (
        config.network.external_host.as_deref(),
        config.network.barstrainer_addr.as_deref(),
    ) else {
        if config.network.external_host.is_some() {
            tracing::warn!(
                reason = "barstrainer not configured",
                class = %LogClass::NodeConfig,
                "skipping external DNS publication"
            );
        }
        return None;
    };

    match SigningIdentity::from_tls_config(tls_config) {
        Ok(identity) => Some(DnsPublishInputs {
            identity,
            external_host: external_host.to_owned(),
            barstrainer_addr: barstrainer_addr.to_owned(),
        }),
        Err(error) => {
            tracing::warn!(
                class = %LogClass::NodeConfig,
                error = ?error,
                "skipping external DNS publication"
            );
            None
        }
    }
}

fn spawn_dns_publish(
    supervisor: &mut Supervisor, _config: &NodeConfig, serving_dns_suffix: &str,
    adoption_handle: &crate::node_name_adoption::NodeNameAdoptionHandle, adoption_id: SubsysId,
    inputs: DnsPublishInputs,
) {
    // Start persistent DNS publish worker (Block 4: issue #1553)
    let (_, dns_task_group) = match (crate::dns_updater::DnsPublishConfig {
        identity: inputs.identity,
        dns_suffix: serving_dns_suffix.to_string(),
        external_host: inputs.external_host,
        barstrainer_addr: inputs.barstrainer_addr,
        live_names: adoption_handle.live_names(),
    })
    .spawn()
    {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(
                class = %LogClass::NodeExternal,
                error = ?error,
                "failed to start DNS publish worker"
            );
            return;
        }
    };

    let dns_id = supervisor.register("dns-publish", dns_task_group);
    supervisor.stop_before(dns_id, adoption_id);
}
