use async_trait::async_trait;

/// DNS record types supported by Barstrainer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

impl RecordType {
    /// Return the DNS wire/display name for this record type.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
        }
    }

    /// Return whether this record type is mutually exclusive with other address-like records.
    pub fn is_exclusive_address_type(&self) -> bool {
        matches!(self, Self::A | Self::Aaaa | Self::Cname)
    }

    /// Return record types that cannot coexist with this record type at the same name.
    pub fn incompatible_exclusive_address_types(&self) -> &'static [Self] {
        match self {
            Self::A => &[Self::Aaaa, Self::Cname],
            Self::Aaaa => &[Self::A, Self::Cname],
            Self::Cname => &[Self::A, Self::Aaaa],
            Self::Txt => &[],
        }
    }
}

impl TryFrom<i32> for RecordType {
    type Error = String;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::A),
            2 => Ok(Self::Aaaa),
            3 => Ok(Self::Cname),
            4 => Ok(Self::Txt),
            _ => Err("unknown record type".into()),
        }
    }
}

/// Errors returned by DNS backend operations.
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("backend error: {0}")]
    Backend(String),
}

/// DNS mutation backend used by Barstrainer service logic.
#[async_trait]
pub trait DnsBackend: Send + Sync {
    /// Upsert a resource-record set, replacing existing values of the same type.
    async fn upsert_rrset(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32,
    ) -> Result<(), DnsError>;

    /// Upsert a CNAME record.
    async fn upsert_cname(&self, fqdn: &str, target: String, ttl: u32) -> Result<(), DnsError>;

    /// Replace an exclusive address-like record set and remove incompatible record types.
    async fn replace_exclusive_address_rrset(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>, ttl: u32,
    ) -> Result<(), DnsError>;

    /// Delete a whole resource-record set.
    async fn delete_rrset(&self, fqdn: &str, record_type: RecordType) -> Result<(), DnsError>;

    /// Delete selected values from a resource-record set.
    async fn delete_rrset_values(
        &self, fqdn: &str, record_type: RecordType, values: Vec<String>,
    ) -> Result<(), DnsError>;
}

/// In-memory DNS backend used by tests and local development.
pub mod inmemory;

#[cfg(feature = "gcp")] pub mod gcp;
