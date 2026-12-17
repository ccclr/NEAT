use crate::Signature;
use anyhow::Result;
use ed25519_dalek::{Signer, SigningKey};

/// Fee-payer signing is injected; the adapter never loads private keys.
pub trait TransactionSigner: Send + Sync {
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, message: &[u8]) -> Result<Signature>;
}
impl TransactionSigner for SigningKey {
    fn public_key(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }
    fn sign(&self, message: &[u8]) -> Result<Signature> {
        Ok(Signer::sign(self, message).to_bytes())
    }
}
