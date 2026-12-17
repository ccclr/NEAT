#![doc(html_no_source)]

//! Cryptographic identity adapters used by Lyquor subsystems.
//!
//! The crate wraps Ed25519 and secp256k1 keys behind a small signing and verification interface
//! built on `lyquor-primitives` byte and address types. The LVM host exposes these adapters to
//! Lyquid instance functions through the `sign`/`verify` host API, and the [`ed25519`] module
//! helps bind a node's Ed25519 identity to its derived Ethereum address on chain.

pub use ed25519_dalek;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use k256::ecdsa;
pub use lyquor_primitives::Cipher;
use lyquor_primitives::{Address, Bytes, alloy_primitives};

/// Ed25519-specific key conversion and verification helpers.
pub mod ed25519;

/// Common signing and verification interface for Lyquor-supported signature schemes.
pub trait SignatureCipher: Send + Sync {
    /// Sign `msg`, returning the scheme-specific signature bytes when signing is supported.
    fn sign(&self, msg: &[u8]) -> Option<Bytes>;
    /// Verify `sig` over `msg` against the scheme-specific public key bytes.
    fn verify(&self, msg: &[u8], sig: &[u8], pubkey: &[u8]) -> bool;
}

/// Ed25519 signing and verification adapter.
pub struct Ed25519Cipher {
    key: SigningKey,
}

impl Ed25519Cipher {
    /// Create an Ed25519 cipher from a signing key.
    pub fn new(key: SigningKey) -> Self {
        Self { key }
    }
}

impl SignatureCipher for Ed25519Cipher {
    fn sign(&self, msg: &[u8]) -> Option<Bytes> {
        let sig = self.key.sign(msg);
        Some(sig.to_vec().into())
    }

    fn verify(&self, msg: &[u8], sig: &[u8], pubkey: &[u8]) -> bool {
        let Ok(signature) = Signature::from_slice(sig) else {
            return false;
        };
        let Ok(pk_bytes) = pubkey.try_into() else {
            return false;
        };
        let Ok(public_key) = VerifyingKey::from_bytes(&pk_bytes) else {
            return false;
        };
        public_key.verify(msg, &signature).is_ok()
    }
}

/// Secp256k1 ECDSA adapter derived deterministically from an Ed25519 signing key.
pub struct EcdsaCipher {
    key: ecdsa::SigningKey,
}

impl EcdsaCipher {
    /// Derive the ECDSA signing key from an Ed25519 signing key seed.
    pub fn new(kp: &SigningKey) -> Self {
        use k256::{NonZeroScalar, Scalar, U256, elliptic_curve::ops::Reduce};
        // This follows Ed25519's practice to hash the seed to a pseudo-random space.
        let hash = lyquor_primitives::alloy_primitives::keccak256(kp.to_bytes());
        // Use mod reduction to make sure it's a valid secret key.
        let scalar = <Scalar as Reduce<U256>>::reduce(U256::from_be_slice(hash.as_ref()));
        let non_zero_scalar = NonZeroScalar::new(scalar).expect("Hash result is zero.");
        let key = ecdsa::SigningKey::from(non_zero_scalar);
        Self { key }
    }

    /// Return the Ethereum address corresponding to this ECDSA key.
    pub fn address(&self) -> Address {
        let vk = self.key.verifying_key();
        Address::from_slice(&Self::pubkey_to_address(vk))
    }

    fn pubkey_to_address(vk: &ecdsa::VerifyingKey) -> Bytes {
        let uncompressed = vk.to_encoded_point(false);
        let bytes = uncompressed.as_bytes();
        debug_assert_eq!(bytes.len(), 65);
        let h = alloy_primitives::keccak256(&bytes[1..]);
        Bytes::copy_from_slice(&h[12..])
    }
}

impl SignatureCipher for EcdsaCipher {
    fn sign(&self, msg: &[u8]) -> Option<Bytes> {
        let sk = &self.key;
        // Sign the 32-byte digest directly and obtain a recoverable ECDSA
        // signature so we can compute the correct recovery id (v) expected by
        // the EVM `ecrecover` precompile.
        let (sig, rec_id) = sk
            .sign_prehash_recoverable(alloy_primitives::keccak256(msg).as_slice())
            .ok()?;
        let mut out = vec![0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + u8::from(rec_id);
        Some(out.into())
    }

    fn verify(&self, msg: &[u8], sig: &[u8], pubkey: &[u8]) -> bool {
        if sig.len() != 65 {
            return false;
        }
        let v = sig[64];
        if v < 27 {
            return false;
        }
        let Ok(rec_id) = k256::ecdsa::RecoveryId::try_from(v - 27) else {
            return false;
        };
        let Ok(signature) = k256::ecdsa::Signature::from_slice(&sig[..64]) else {
            return false;
        };

        let Ok(recovered_pk) = k256::ecdsa::VerifyingKey::recover_from_prehash(
            alloy_primitives::keccak256(msg).as_slice(),
            &signature,
            rec_id,
        ) else {
            return false;
        };

        pubkey == Self::pubkey_to_address(&recovered_pk)
    }
}

/// Signature signing and verification service provider.
///
/// NOTE: Both `sign` and `verify` methods are async because in the future the provider will be a
/// worker pool that allows parallel computation of individual requests.
pub struct SigProvider {
    ed25519: Ed25519Cipher,
    ecdsa: EcdsaCipher,
}

impl SigProvider {
    /// Create a provider with Ed25519 and secp256k1 adapters derived from `key`.
    pub fn new(key: SigningKey) -> Self {
        Self {
            ed25519: Ed25519Cipher::new(key.clone()),
            ecdsa: EcdsaCipher::new(&key),
        }
    }

    fn get_cipher(&self, cipher: Cipher) -> &dyn SignatureCipher {
        match cipher {
            Cipher::Ed25519 => &self.ed25519,
            Cipher::Secp256k1 => &self.ecdsa,
        }
    }

    /// Sign `msg` with the selected signature cipher.
    pub async fn sign(&self, cipher: Cipher, msg: Bytes) -> Option<Bytes> {
        self.get_cipher(cipher).sign(&msg)
    }

    /// Verify `sig` over `msg` with the selected signature cipher.
    pub async fn verify(&self, cipher: Cipher, msg: Bytes, sig: Bytes, pubkey: Bytes) -> bool {
        self.verify_immediate(cipher, msg, sig, pubkey)
    }

    /// Verify immediately when the caller already owns the aggregation state.
    pub fn verify_immediate(&self, cipher: Cipher, msg: Bytes, sig: Bytes, pubkey: Bytes) -> bool {
        self.get_cipher(cipher).verify(&msg, &sig, &pubkey)
    }
}
