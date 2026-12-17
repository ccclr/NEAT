use std::time::Duration;

use async_trait::async_trait;
use google_cloud_dns_v1::model::change::Status as ChangeStatus;
use google_cloud_dns_v1::model::resource_record_sets::ListRequest;
use google_cloud_dns_v1::{
    client::{Changes, ResourceRecordSets},
    model::{Change, ResourceRecordSet},
};
use tracing::{debug, field, instrument, trace};

use super::{DnsBackend, DnsError, RecordType};

const GCP_CHANGE_DONE_POLL_ATTEMPTS: usize = 60;
#[cfg(not(test))]
const GCP_CHANGE_DONE_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Google Cloud DNS-backed DNS mutation backend.
#[derive(Clone)]
pub struct GcpCloudDnsBackend {
    project: String,
    managed_zone: String,
    changes: Changes,
    rrsets: ResourceRecordSets,
}

impl GcpCloudDnsBackend {
    /// Create a Google Cloud DNS backend for `project` and `managed_zone`.
    pub async fn new(project: String, managed_zone: String) -> Result<Self, DnsError> {
        let rrsets = ResourceRecordSets::builder()
            .build()
            .await
            .map_err(|err| DnsError::Backend(format!("gcp dns rrsets client: {err}")))?;
        let changes = Changes::builder()
            .build()
            .await
            .map_err(|err| DnsError::Backend(format!("gcp dns changes client: {err}")))?;
        Ok(Self {
            project,
            managed_zone,
            changes,
            rrsets,
        })
    }

    #[instrument(
        level = "debug",
        skip(self),
        fields(fqdn = %fqdn, record_type = record_type.as_str())
    )]
    async fn list_rrset(&self, fqdn: &str, record_type: RecordType) -> Result<Option<ResourceRecordSet>, DnsError> {
        let name = ensure_trailing_dot(fqdn);
        let request = ListRequest::new()
            .set_project(self.project.clone())
            .set_managed_zone(self.managed_zone.clone())
            .set_name(name)
            .set_type(record_type.as_str().to_string());

        let result = self.rrsets.list().with_request(request).send().await;

        match result {
            Ok(list) => {
                let mut iter = list.rrsets.into_iter();
                let rrset = iter.next();
                if let Some(rrset) = rrset {
                    trace!(record_values = rrset.rrdatas.len(), "DNS record set found");
                    Ok(Some(rrset))
                } else {
                    trace!("DNS record set not found");
                    Ok(None)
                }
            }
            Err(err) => {
                debug!(error = ?err, "DNS record set lookup failed");
                Err(DnsError::Backend(err.to_string()))
            }
        }
    }

    #[instrument(
        level = "debug",
        skip(self, additions, deletions),
        fields(additions = additions.len(), deletions = deletions.len())
    )]
    async fn apply_change(
        &self, additions: Vec<ResourceRecordSet>, deletions: Vec<ResourceRecordSet>,
    ) -> Result<(), DnsError> {
        if additions.is_empty() && deletions.is_empty() {
            trace!("skipping empty DNS change");
            return Ok(());
        }

        let change = Change::new().set_additions(additions).set_deletions(deletions);

        let change = self
            .changes
            .create()
            .set_project(self.project.clone())
            .set_managed_zone(self.managed_zone.clone())
            .set_body(change)
            .send()
            .await
            .map_err(|err| DnsError::Backend(err.to_string()))?;

        self.wait_for_change_done(change).await
    }

    fn build_rrset(&self, fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32) -> ResourceRecordSet {
        build_rrset(fqdn, record_type, values, ttl)
    }

    #[instrument(level = "debug", skip(self, change), fields(change_id = field::Empty))]
    async fn wait_for_change_done(&self, change: Change) -> Result<(), DnsError> {
        if change.status.as_ref() == Some(&ChangeStatus::Done) {
            trace!("DNS change completed");
            return Ok(());
        }

        let change_id = change
            .id
            .as_deref()
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| DnsError::Backend("gcp dns change did not complete and response omitted change id".into()))?
            .to_string();
        tracing::Span::current().record("change_id", &change_id);

        for attempt in 1..=GCP_CHANGE_DONE_POLL_ATTEMPTS {
            tokio::time::sleep(GCP_CHANGE_DONE_POLL_INTERVAL).await;
            let change = self
                .changes
                .get()
                .set_project(self.project.clone())
                .set_managed_zone(self.managed_zone.clone())
                .set_change_id(change_id.clone())
                .send()
                .await
                .map_err(|err| DnsError::Backend(err.to_string()))?;
            if change.status.as_ref() == Some(&ChangeStatus::Done) {
                trace!(attempt, "DNS change completed");
                return Ok(());
            }
            trace!(attempt, status = ?change.status, "DNS change pending");
        }

        Err(DnsError::Backend(format!(
            "gcp dns change {change_id} did not reach done after {GCP_CHANGE_DONE_POLL_ATTEMPTS} polls"
        )))
    }
}

#[async_trait]
impl DnsBackend for GcpCloudDnsBackend {
    #[instrument(
        level = "debug",
        skip(self, values),
        fields(fqdn = %fqdn, record_type = record_type.as_str(), values = values.len(), ttl)
    )]
    async fn upsert_rrset(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32,
    ) -> Result<(), DnsError> {
        if values.is_empty() {
            return self.delete_rrset(fqdn, record_type).await;
        }

        let existing = self.list_rrset(fqdn, record_type).await?;
        let desired = self.build_rrset(fqdn, record_type, values, ttl);
        let deletions = existing.into_iter().collect();
        self.apply_change(vec![desired], deletions).await
    }

    #[instrument(level = "debug", skip(self), fields(fqdn = %fqdn, target = %target, ttl))]
    async fn upsert_cname(&self, fqdn: &str, target: String, ttl: u32) -> Result<(), DnsError> {
        let existing = self.list_rrset(fqdn, RecordType::Cname).await?;
        let desired = self.build_rrset(fqdn, RecordType::Cname, vec![target], ttl);
        let deletions = existing.into_iter().collect();
        self.apply_change(vec![desired], deletions).await
    }

    #[instrument(
        level = "debug",
        skip(self, values),
        fields(fqdn = %fqdn, record_type = record_type.as_str(), values = values.len(), ttl)
    )]
    async fn replace_exclusive_address_rrset(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32,
    ) -> Result<(), DnsError> {
        if !record_type.is_exclusive_address_type() {
            return Err(DnsError::Backend(format!(
                "replace_exclusive_address_rrset does not support {}",
                record_type.as_str()
            )));
        }

        let mut deletions = Vec::new();
        for rrset_type in
            std::iter::once(record_type).chain(record_type.incompatible_exclusive_address_types().iter().copied())
        {
            if let Some(existing) = self.list_rrset(fqdn, rrset_type).await? {
                deletions.push(existing);
            }
        }

        let desired = self.build_rrset(fqdn, record_type, values, ttl);
        self.apply_change(vec![desired], deletions).await
    }

    #[instrument(
        level = "debug",
        skip(self),
        fields(fqdn = %fqdn, record_type = record_type.as_str())
    )]
    async fn delete_rrset(&self, fqdn: &str, record_type: RecordType) -> Result<(), DnsError> {
        let existing = self.list_rrset(fqdn, record_type).await?;
        let deletions = existing.into_iter().collect();
        self.apply_change(Vec::new(), deletions).await
    }

    #[instrument(
        level = "debug",
        skip(self, values),
        fields(fqdn = %fqdn, record_type = record_type.as_str(), values = values.len())
    )]
    async fn delete_rrset_values(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>,
    ) -> Result<(), DnsError> {
        let Some(existing) = self.list_rrset(fqdn, record_type).await? else {
            return Ok(());
        };

        let (deletions, additions) = plan_delete_rrset_values(fqdn, record_type, existing, &values);
        self.apply_change(additions, deletions).await
    }
}

fn ensure_trailing_dot(input: &str) -> String {
    if input.ends_with('.') {
        input.to_string()
    } else {
        format!("{input}.")
    }
}

fn build_rrset(fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32) -> ResourceRecordSet {
    let mut rrdatas = values;
    if record_type == RecordType::Cname {
        rrdatas = rrdatas.into_iter().map(|value| ensure_trailing_dot(&value)).collect();
    } else if record_type == RecordType::Txt {
        rrdatas = rrdatas.into_iter().map(|value| canonical_txt_value(&value)).collect();
    }

    ResourceRecordSet::new()
        .set_name(ensure_trailing_dot(fqdn))
        .set_type(record_type.as_str())
        .set_ttl(ttl as i32)
        .set_rrdatas(rrdatas)
}

fn plan_delete_rrset_values(
    fqdn: &str, record_type: RecordType, existing: ResourceRecordSet, values: &[String],
) -> (Vec<ResourceRecordSet>, Vec<ResourceRecordSet>) {
    let deletions = vec![existing.clone()];
    let remaining: Vec<String> = if record_type == RecordType::Txt {
        let desired: Vec<String> = values.iter().map(|value| canonical_txt_value(value)).collect();
        existing
            .rrdatas
            .into_iter()
            .filter(|value| {
                let canonical = canonical_txt_value(value);
                !desired.iter().any(|wanted| wanted == &canonical)
            })
            .collect()
    } else {
        existing
            .rrdatas
            .into_iter()
            .filter(|value| !values.contains(value))
            .collect()
    };

    if remaining.is_empty() {
        return (deletions, Vec::new());
    }

    let ttl = existing.ttl.unwrap_or(0).max(0) as u32;
    let updated = build_rrset(fqdn, record_type, remaining, ttl);
    (deletions, vec![updated])
}

fn canonical_txt_value(value: &str) -> String {
    let trimmed = value.trim();
    let raw = if trimmed.len() >= 2 && trimmed.starts_with('\"') && trimmed.ends_with('\"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    // ACME DNS-01 tokens don't contain characters needing escaping.
    // TODO: if we ever accept arbitrary TXT values, escape quotes and backslashes.
    format!("\"{raw}\"")
}
