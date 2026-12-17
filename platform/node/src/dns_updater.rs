use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use barstrainer_client::{
    SigningIdentity, connect, fqdn_for_node,
    proto::{Record, record},
};
use lyquor_api::{
    anyhow::{self, Context as _},
    log::LogClass,
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_config::validate_domain_name;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// How often the live-name set is fully re-upserted even without a change, so any upsert that
/// failed earlier (transient barstrainer/network error) is retried without operator intervention
/// (issue #1553, Block 4).
const DNS_RENEW_INTERVAL: Duration = Duration::from_hours(1);

/// Inputs required to keep NNS node-name DNS records (issue #1553) in sync with the node's live
/// adopted-name set, on top of the node's own external-host records.
///
/// This replaces the previous one-shot `publish_external_host_dns` startup call with a
/// persistent worker: the node's own records are still published as this worker's initial state,
/// and every subsequently live NNS name (from Block 2/3's `NodeNameAdoptionHandle::live_names`)
/// gets its own `<name>.<suffix>` / `*.<name>.<suffix>` records upserted the same way. Per
/// decision 4, a name leaving the live set is never actively deleted; this worker simply stops
/// re-publishing it and lets the record expire on its own.
pub struct DnsPublishConfig {
    pub identity: SigningIdentity,
    pub dns_suffix: String,
    pub external_host: String,
    pub barstrainer_addr: String,
    pub live_names: watch::Receiver<HashSet<String>>,
}

impl DnsPublishConfig {
    /// Start the persistent DNS-publish worker. Network calls happen entirely inside the spawned
    /// task, matching the previous fire-and-forget behavior: a slow or failing barstrainer never
    /// blocks or fails node startup.
    pub fn spawn(self) -> SpawnResult<()> {
        let task_group = TaskGroup::default();
        task_group.spawn_cancellable(move |shutdown| self.run(shutdown));
        Ok(((), task_group))
    }

    async fn run(self, shutdown: CancellationToken) {
        let Self {
            identity,
            dns_suffix,
            external_host,
            barstrainer_addr,
            mut live_names,
        } = self;

        loop {
            let names = live_names.borrow().clone();
            publish_all(&identity, &dns_suffix, &external_host, &barstrainer_addr, &names).await;

            tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                changed = live_names.changed() => {
                    if changed.is_err() {
                        // Adoption worker is gone; nothing left to react to.
                        return;
                    }
                }
                () = tokio::time::sleep(DNS_RENEW_INTERVAL) => {}
            }
        }
    }
}

async fn publish_all(
    identity: &SigningIdentity, dns_suffix: &str, external_host: &str, barstrainer_addr: &str, names: &HashSet<String>,
) {
    if let Err(error) = publish_external_host_dns(identity, dns_suffix, external_host, barstrainer_addr).await {
        tracing::warn!(
            class = %LogClass::NodeExternal,
            error = ?error,
            "failed to publish external host DNS records"
        );
    }
    for name in names {
        if let Err(error) = publish_node_name_dns(identity, dns_suffix, external_host, barstrainer_addr, name).await {
            tracing::warn!(
                name = %name,
                class = %LogClass::NodeExternal,
                error = ?error,
                "failed to publish NNS node-name DNS records"
            );
        }
    }
}

/// Publish `<name>.<suffix>` and `*.<name>.<suffix>` records for a live NNS node name (issue
/// #1553, Block 4), pointing at the same external host as the node's own records.
async fn publish_node_name_dns(
    identity: &SigningIdentity, dns_suffix: &str, external_host: &str, barstrainer_addr: &str, name: &str,
) -> anyhow::Result<()> {
    let dns_suffix = validate_domain_name(dns_suffix).context("Failed to validate barstrainer DNS suffix")?;
    let desired_record = external_host_record_data(external_host)?;
    let fqdn = format!("{name}.{dns_suffix}");
    let wildcard_fqdn = format!("*.{name}.{dns_suffix}");
    let mut client =
        connect(barstrainer_addr).with_context(|| format!("Failed to connect to barstrainer at {barstrainer_addr}"))?;

    let upsert_request = identity
        .build_upsert_request(
            &dns_suffix,
            vec![
                request_record(&fqdn, desired_record.clone()),
                request_record(&wildcard_fqdn, desired_record),
            ],
        )
        .context("Failed to build DNS upsert request")?;
    client
        .upsert_record(upsert_request)
        .await
        .with_context(|| format!("Failed to upsert DNS RRsets for {fqdn} and {wildcard_fqdn}"))?;

    tracing::info!(
        name = %name,
        fqdn = %fqdn,
        wildcard_fqdn = %wildcard_fqdn,
        barstrainer_addr = %barstrainer_addr,
        "NNS node-name DNS records published"
    );

    Ok(())
}

/// Publish node and wildcard DNS records for the configured external host.
pub async fn publish_external_host_dns(
    identity: &SigningIdentity, dns_suffix: &str, external_host: &str, barstrainer_addr: &str,
) -> anyhow::Result<()> {
    let dns_suffix = validate_domain_name(dns_suffix).context("Failed to validate barstrainer DNS suffix")?;
    let desired_record = external_host_record_data(external_host)?;
    let fqdn = fqdn_for_node(identity.node_id(), &dns_suffix, None);
    let wildcard_fqdn = fqdn_for_node(identity.node_id(), &dns_suffix, Some("*"));
    let mut client =
        connect(barstrainer_addr).with_context(|| format!("Failed to connect to barstrainer at {barstrainer_addr}"))?;

    let upsert_request = identity
        .build_upsert_request(
            &dns_suffix,
            vec![
                request_record(&fqdn, desired_record.clone()),
                request_record(&wildcard_fqdn, desired_record),
            ],
        )
        .context("Failed to build DNS upsert request")?;
    client
        .upsert_record(upsert_request)
        .await
        .with_context(|| format!("Failed to upsert DNS RRsets for {fqdn} and {wildcard_fqdn}"))?;

    tracing::info!(
        external_host = %external_host.trim(),
        fqdn = %fqdn,
        wildcard_fqdn = %wildcard_fqdn,
        barstrainer_addr = %barstrainer_addr,
        "external host DNS records published"
    );

    Ok(())
}

fn external_host_record_data(host: &str) -> anyhow::Result<record::Data> {
    let host = host.trim();
    if host.is_empty() {
        anyhow::bail!("network.external_host must not be empty");
    }

    match IpAddr::from_str(host) {
        Ok(IpAddr::V4(addr)) => Ok(record::Data::A(addr.to_string())),
        Ok(IpAddr::V6(addr)) => Ok(record::Data::Aaaa(addr.to_string())),
        Err(_) => Ok(record::Data::Cname(host.to_string())),
    }
}

fn request_record(fqdn: &str, data: record::Data) -> Record {
    Record {
        fqdn: fqdn.to_string(),
        data: Some(data),
        ttl: 0,
    }
}
