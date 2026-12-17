//! Stable custom error codes for the receiver.
#[cfg(feature = "legacy-sdk")] pub use solana_program_error::ProgramError as Error;
#[cfg(not(feature = "legacy-sdk"))]
#[derive(Debug)]
pub enum Error {
    InvalidAccountData,
    InvalidInstructionData,
    Custom(u32),
}
#[cfg(not(feature = "legacy-sdk"))]
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
#[cfg(not(feature = "legacy-sdk"))]
impl std::error::Error for Error {}
use self::Error as ProgramError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum OracleError {
    InvalidBinding = 1,
    InvalidTopic,
    InvalidConfig,
    InvalidDelta,
    InvalidCertificate,
    InvalidEpoch,
    ConfigMismatch,
    Uninitialized,
    UnauthorizedBootstrap,
    NonceUsed,
    EpochFull,
    EpochAdvancedTooEarly,
    InvalidPrecompile,
    RouteMismatch,
    LimitExceeded,
}

impl From<OracleError> for ProgramError {
    fn from(value: OracleError) -> Self {
        Self::Custom(value as u32)
    }
}
