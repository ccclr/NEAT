use std::fmt;

use futures::channel::oneshot;
pub use lyquor_primitives::CallParams;
pub use typed_builder::TypedBuilder;

/// Sequenced call plus an optional reply channel for atomic inter-lyquid calls.
#[derive(Clone)]
pub struct SeqCall {
    /// Call origin and caller, method group and name, input bytes, and ABI selector.
    pub params: CallParams,
    /// One-shot reply path used only when this sequenced call was created by an inter-call.
    pub inter_call: InterCall,
}

impl fmt::Debug for SeqCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "SeqCall({:?})", self.params)
    }
}

impl PartialEq for SeqCall {
    fn eq(&self, other: &Self) -> bool {
        self.params.eq(&other.params)
    }
}

impl Eq for SeqCall {}

impl SeqCall {
    /// Create a sequenced call without an inter-call reply channel.
    pub fn new(params: CallParams) -> Self {
        Self {
            params,
            inter_call: InterCall::default(),
        }
    }
}

/// Used by the callee to end the call with a result.
#[derive(Default)]
pub struct InterCall(Option<oneshot::Sender<Vec<u8>>>);

impl Clone for InterCall {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl InterCall {
    /// Create a pending inter-call reply handle and the receiver waited on by the caller.
    pub fn new() -> (Self, oneshot::Receiver<Vec<u8>>) {
        let (tx, rx) = oneshot::channel();
        let me = Self(Some(tx));
        (me, rx)
    }

    /// Returns `true` when this call was created for an inter-lyquid call and still has a
    /// waiting caller.
    pub fn is_pending(&self) -> bool {
        self.0.is_some()
    }

    /// Complete the inter-call with encoded return bytes.
    ///
    /// If the receiver has already gone away, the result is dropped. Calling this on a
    /// non-pending or already-completed inter-call is a no-op.
    pub fn set_result(&mut self, data: Vec<u8>) {
        if let Some(tx) = self.0.take() {
            tx.send(data).ok();
        }
    }
}
