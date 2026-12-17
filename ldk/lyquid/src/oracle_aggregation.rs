//! Shared Oracle vote aggregation for guest and host execution.

use std::collections::{BTreeMap, BTreeSet};

use lyquor_primitives::oracle::{OracleCert, OracleHeader, SignerID};
use lyquor_primitives::{Bytes, Cipher, NodeID};
use serde::{Deserialize, Serialize};

/// One signed approval or rejection in the existing Oracle response format.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ValidationResponse {
    pub approval: bool,
    pub sig: Bytes,
}

/// Aggregates distinct, verified votes under one fixed header and committee.
pub struct ValidationAggregation {
    header: OracleHeader,
    yea_msg: Bytes,
    nay_msg: Bytes,
    committee: BTreeMap<NodeID, (SignerID, Bytes)>,
    threshold: u16,
    collected: BTreeSet<NodeID>,
    approved_sigs: Vec<(SignerID, Bytes)>,
    result: Option<Option<OracleCert>>,
}

impl ValidationAggregation {
    /// Create an aggregation with the target-specific verification key for each member.
    pub fn new(
        header: OracleHeader, yea_msg: Bytes, nay_msg: Bytes,
        members: impl IntoIterator<Item = (NodeID, SignerID, Bytes)>, threshold: u16,
    ) -> Self {
        Self {
            header,
            yea_msg,
            nay_msg,
            committee: members.into_iter().map(|(node, id, key)| (node, (id, key))).collect(),
            threshold,
            collected: BTreeSet::new(),
            approved_sigs: Vec::new(),
            result: None,
        }
    }

    /// Return a certificate or an impossible-quorum decision using the supplied verifier.
    pub fn add_response(
        &mut self, node: NodeID, response: ValidationResponse, verify: impl FnOnce(Bytes, Cipher, Bytes, Bytes) -> bool,
    ) -> Option<Option<OracleCert>> {
        if self.result.is_some() {
            return self.result.clone();
        }
        let Some((id, key)) = self.committee.get(&node) else {
            return None;
        };
        if !self.collected.insert(node) {
            return None;
        }
        if self.threshold == 0 || self.committee.len() < self.threshold as usize {
            self.result = Some(None);
            return self.result.clone();
        }
        let valid = verify(
            if response.approval {
                &self.yea_msg
            } else {
                &self.nay_msg
            }
            .clone(),
            self.header.target.cipher(),
            response.sig.clone(),
            key.clone(),
        );
        if valid && response.approval {
            self.approved_sigs.push((*id, response.sig));
        }
        if self.approved_sigs.len() >= self.threshold as usize {
            self.approved_sigs.sort_by_key(|(id, _)| *id);
            let (signers, signatures) = self.approved_sigs.iter().cloned().unzip();
            self.result = Some(Some(OracleCert {
                header: self.header,
                signers,
                signatures,
            }));
        } else if self.committee.len() + self.approved_sigs.len() < self.threshold as usize + self.collected.len() {
            self.result = Some(None);
        }
        self.result.clone()
    }
}
