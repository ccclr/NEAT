use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use super::{DnsBackend, DnsError, RecordType};

/// Resource-record set stored by the in-memory DNS backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rrset {
    pub values: Vec<String>,
    pub ttl: u32,
}

/// In-memory DNS backend used by tests and local development.
#[derive(Clone, Default)]
pub struct InMemoryDnsBackend {
    records: Arc<Mutex<HashMap<(String, RecordType), Rrset>>>,
}

impl InMemoryDnsBackend {
    /// Create an empty in-memory DNS backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a stored resource-record set when present.
    pub fn get_rrset(&self, fqdn: &str, record_type: RecordType) -> Option<Rrset> {
        let records = self.records.lock().expect("in-memory dns backend poisoned");
        records.get(&(fqdn.to_string(), record_type)).cloned()
    }
}

#[async_trait]
impl DnsBackend for InMemoryDnsBackend {
    async fn upsert_rrset(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32,
    ) -> Result<(), DnsError> {
        let mut records = self.records.lock().expect("in-memory dns backend poisoned");
        if values.is_empty() {
            records.remove(&(fqdn.to_string(), record_type));
            return Ok(());
        }
        let mut set = BTreeSet::new();
        for value in values {
            set.insert(value);
        }
        let rrset = Rrset {
            values: set.into_iter().collect(),
            ttl,
        };
        records.insert((fqdn.to_string(), record_type), rrset);
        Ok(())
    }

    async fn upsert_cname(&self, fqdn: &str, target: String, ttl: u32) -> Result<(), DnsError> {
        let mut records = self.records.lock().expect("in-memory dns backend poisoned");
        let rrset = Rrset {
            values: vec![target],
            ttl,
        };
        records.insert((fqdn.to_string(), RecordType::Cname), rrset);
        Ok(())
    }

    async fn replace_exclusive_address_rrset(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32,
    ) -> Result<(), DnsError> {
        let mut records = self.records.lock().expect("in-memory dns backend poisoned");

        for incompatible_type in record_type.incompatible_exclusive_address_types() {
            records.remove(&(fqdn.to_string(), *incompatible_type));
        }

        let values = if record_type == RecordType::Cname {
            values
        } else {
            let mut set = BTreeSet::new();
            for value in values {
                set.insert(value);
            }
            set.into_iter().collect()
        };

        records.insert((fqdn.to_string(), record_type), Rrset { values, ttl });
        Ok(())
    }

    async fn delete_rrset(&self, fqdn: &str, record_type: RecordType) -> Result<(), DnsError> {
        let mut records = self.records.lock().expect("in-memory dns backend poisoned");
        records.remove(&(fqdn.to_string(), record_type));
        Ok(())
    }

    async fn delete_rrset_values(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>,
    ) -> Result<(), DnsError> {
        let mut records = self.records.lock().expect("in-memory dns backend poisoned");
        if let Some(rrset) = records.get_mut(&(fqdn.to_string(), record_type)) {
            let mut set: BTreeSet<String> = rrset.values.iter().cloned().collect();
            for value in values {
                set.remove(&value);
            }
            rrset.values = set.into_iter().collect();
            if rrset.values.is_empty() {
                records.remove(&(fqdn.to_string(), record_type));
            }
        }
        Ok(())
    }
}
