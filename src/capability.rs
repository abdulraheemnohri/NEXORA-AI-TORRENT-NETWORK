//! Capability-based authorization for local and future remote agent tasks.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Capability { ReadArtifact, WriteArtifact, NetworkClient, NetworkServer, ExecuteSandbox, ManagePeers, ManageIdentity }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub subject: String,
    pub capabilities: BTreeSet<Capability>,
    pub expires_at_unix: Option<u64>,
}

impl CapabilityGrant {
    pub fn permits(&self, subject: &str, capability: &Capability, now_unix: u64) -> bool {
        self.subject == subject
            && self.capabilities.contains(capability)
            && self.expires_at_unix.map(|expiry| now_unix <= expiry).unwrap_or(true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationError { SubjectMismatch, CapabilityDenied, GrantExpired }

pub fn authorize(grant: &CapabilityGrant, subject: &str, capability: &Capability, now_unix: u64) -> Result<(), AuthorizationError> {
    if grant.subject != subject { return Err(AuthorizationError::SubjectMismatch); }
    if grant.expires_at_unix.map(|expiry| now_unix > expiry).unwrap_or(false) { return Err(AuthorizationError::GrantExpired); }
    if !grant.capabilities.contains(capability) { return Err(AuthorizationError::CapabilityDenied); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn exact_subject_and_capability_required() {
        let grant=CapabilityGrant{subject:"agent-a".into(),capabilities:[Capability::ReadArtifact].into_iter().collect(),expires_at_unix:Some(50)};
        assert!(authorize(&grant,"agent-a",&Capability::ReadArtifact,50).is_ok());
        assert_eq!(authorize(&grant,"agent-b",&Capability::ReadArtifact,10),Err(AuthorizationError::SubjectMismatch));
        assert_eq!(authorize(&grant,"agent-a",&Capability::NetworkServer,10),Err(AuthorizationError::CapabilityDenied));
        assert_eq!(authorize(&grant,"agent-a",&Capability::ReadArtifact,51),Err(AuthorizationError::GrantExpired));
    }
}
