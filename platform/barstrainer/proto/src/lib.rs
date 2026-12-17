#![doc(html_no_source)]

//! Wire contract for the Barstrainer DNS service.
//!
//! This crate contains the generated protobuf bindings used by both the client and server, plus
//! the canonical signing-payload builder for DNS mutations. Keeping the payload construction here
//! makes the authentication boundary explicit: request senders and verifiers sign the same ordered
//! protobuf fields before any backend-specific DNS code runs.

use prost::Message;

tonic::include_proto!("lyquor.barstrainer.v1");

/// Encode the exact protobuf payload bytes that Barstrainer clients sign and servers verify.
pub fn build_signing_payload(payload: &SignedPayload) -> Result<Vec<u8>, prost::EncodeError> {
    let mut buf = Vec::new();
    payload.encode(&mut buf)?;
    Ok(buf)
}
