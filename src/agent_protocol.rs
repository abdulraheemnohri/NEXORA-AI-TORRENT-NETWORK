//! Signed Agent-Torrent descriptors, task manifests and bounded execution leases.
//! This module defines authorization metadata only; it never executes downloaded code.
use crate::{agent::{AgentDescriptor,TaskManifest},identity};
use ed25519_dalek::SigningKey;
use serde::{Deserialize,Serialize};
use std::collections::BTreeMap;

pub const AGENT_DESCRIPTOR_DOMAIN:&str="NEXORA-AGENT-DESCRIPTOR-v1";
pub const TASK_MANIFEST_DOMAIN:&str="NEXORA-TASK-MANIFEST-v1";
pub const TASK_LEASE_DOMAIN:&str="NEXORA-TASK-LEASE-v1";
pub const MAX_AGENT_CAPABILITIES:usize=128;
pub const MAX_TASK_CAPABILITIES:usize=64;
pub const MAX_TASK_DESCRIPTION:usize=4096;
pub const MAX_ACTIVE_LEASES:usize=4096;
pub const MAX_LEASE_SECONDS:u64=3600;

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct SignedAgentDescriptor { pub descriptor:AgentDescriptor,pub signature_hex:String }
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct SignedTaskManifest { pub manifest:TaskManifest,pub publisher_public_key:String,pub signature_hex:String }
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct TaskLease {
    pub protocol:String,
    pub task_id:String,
    pub task_manifest_hash:String,
    pub assignee_peer_id:String,
    pub lease_id:String,
    pub issued_unix:u64,
    pub expires_unix:u64,
    pub signature_hex:String,
}

impl SignedAgentDescriptor {
    pub fn sign(descriptor:AgentDescriptor,key:&SigningKey)->anyhow::Result<Self> {
        validate_descriptor(&descriptor)?;
        let public=hex::encode(key.verifying_key().as_bytes());
        if descriptor.publisher_public_key!=public { anyhow::bail!("Descriptor publisher key does not match signing key"); }
        let payload=canonical(&descriptor,AGENT_DESCRIPTOR_DOMAIN)?;
        Ok(Self{descriptor,signature_hex:identity::sign(key,&payload)})
    }
    pub fn verify(&self)->anyhow::Result<()> {
        validate_descriptor(&self.descriptor)?;
        let payload=canonical(&self.descriptor,AGENT_DESCRIPTOR_DOMAIN)?;
        identity::verify(&self.descriptor.publisher_public_key,&payload,&self.signature_hex)
    }
}

impl SignedTaskManifest {
    pub fn sign(manifest:TaskManifest,key:&SigningKey)->anyhow::Result<Self> {
        manifest.validate()?;
        validate_task(&manifest)?;
        let publisher_public_key=hex::encode(key.verifying_key().as_bytes());
        let payload=canonical(&manifest,TASK_MANIFEST_DOMAIN)?;
        Ok(Self{manifest,publisher_public_key,signature_hex:identity::sign(key,&payload)})
    }
    pub fn verify(&self)->anyhow::Result<()> {
        self.manifest.validate()?;
        validate_task(&self.manifest)?;
        let payload=canonical(&self.manifest,TASK_MANIFEST_DOMAIN)?;
        identity::verify(&self.publisher_public_key,&payload,&self.signature_hex)
    }
    pub fn manifest_hash(&self)->anyhow::Result<String> {
        Ok(blake3::hash(&canonical(&self.manifest,TASK_MANIFEST_DOMAIN)?).to_hex().to_string())
    }
}

impl TaskLease {
    pub fn sign(task:&SignedTaskManifest,assignee_peer_id:String,lease_id:String,issued_unix:u64,expires_unix:u64,key:&SigningKey)->anyhow::Result<Self> {
        task.verify()?;
        let task_manifest_hash=task.manifest_hash()?;
        let mut lease=Self{
            protocol:crate::AGENT_TORRENT_PROTOCOL.into(),
            task_id:task.manifest.task_id.clone(),
            task_manifest_hash,
            assignee_peer_id,
            lease_id,
            issued_unix,
            expires_unix,
            signature_hex:String::new(),
        };
        lease.validate_bounds()?;
        lease.signature_hex=identity::sign(key,&lease.transcript());
        Ok(lease)
    }
    pub fn verify(&self,coordinator_public_key:&str,now:u64)->anyhow::Result<()> {
        self.validate_bounds()?;
        if now<self.issued_unix||now>=self.expires_unix { anyhow::bail!("Task lease is not currently valid"); }
        identity::verify(coordinator_public_key,&self.transcript(),&self.signature_hex)
    }
    fn validate_bounds(&self)->anyhow::Result<()> {
        if self.protocol!=crate::AGENT_TORRENT_PROTOCOL { anyhow::bail!("Unsupported task lease protocol"); }
        if !valid_identifier(&self.task_id)||!valid_identifier(&self.lease_id) { anyhow::bail!("Invalid task or lease identifier"); }
        if !valid_hash(&self.task_manifest_hash)||!valid_peer_id(&self.assignee_peer_id) { anyhow::bail!("Invalid task hash or assignee identity"); }
        if self.expires_unix<=self.issued_unix||self.expires_unix-self.issued_unix>MAX_LEASE_SECONDS { anyhow::bail!("Task lease duration is invalid"); }
        Ok(())
    }
    fn transcript(&self)->Vec<u8> {
        format!("{TASK_LEASE_DOMAIN}\0{}\0{}\0{}\0{}\0{}\0{}",self.protocol,self.task_id,self.task_manifest_hash,self.assignee_peer_id,self.lease_id,self.issued_unix,self.expires_unix).into_bytes()
    }
}

pub struct LeaseBook { local_peer_id:String,active:BTreeMap<String,TaskLease> }
impl LeaseBook {
    pub fn new(local_peer_id:String)->anyhow::Result<Self> {
        if !valid_peer_id(&local_peer_id) { anyhow::bail!("Invalid local peer ID"); }
        Ok(Self{local_peer_id,active:BTreeMap::new()})
    }
    pub fn accept(&mut self,lease:TaskLease,coordinator_public_key:&str,now:u64)->anyhow::Result<()> {
        lease.verify(coordinator_public_key,now)?;
        if lease.assignee_peer_id!=self.local_peer_id { anyhow::bail!("Task lease is assigned to another peer"); }
        self.prune(now);
        if self.active.len()>=MAX_ACTIVE_LEASES&&!self.active.contains_key(&lease.task_id) { anyhow::bail!("Active task lease capacity reached"); }
        if self.active.contains_key(&lease.task_id) { anyhow::bail!("Task already has an active lease"); }
        self.active.insert(lease.task_id.clone(),lease);
        Ok(())
    }
    pub fn complete(&mut self,task_id:&str)->bool { self.active.remove(task_id).is_some() }
    pub fn active_count(&mut self,now:u64)->usize { self.prune(now); self.active.len() }
    fn prune(&mut self,now:u64) { self.active.retain(|_,lease|lease.expires_unix>now); }
}

fn validate_descriptor(d:&AgentDescriptor)->anyhow::Result<()> {
    if d.protocol!=crate::AGENT_TORRENT_PROTOCOL||d.agent_id.is_empty()||d.agent_id.len()>128||d.name.is_empty()||d.name.len()>128||d.version.is_empty() { anyhow::bail!("Invalid agent descriptor metadata"); }
    if d.capabilities.is_empty()||d.capabilities.len()>MAX_AGENT_CAPABILITIES||d.capabilities.iter().any(|c|c.is_empty()||c.len()>128) { anyhow::bail!("Invalid agent capability list"); }
    if !valid_hash(&d.package_hash)||!valid_public_key(&d.publisher_public_key) { anyhow::bail!("Invalid agent package hash or publisher key"); }
    Ok(())
}
fn validate_task(m:&TaskManifest)->anyhow::Result<()> {
    if !valid_identifier(&m.task_id)||!valid_identifier(&m.task_type) { anyhow::bail!("Invalid task identifiers"); }
    if m.description.len()>MAX_TASK_DESCRIPTION||m.required_capabilities.len()>MAX_TASK_CAPABILITIES { anyhow::bail!("Task manifest exceeds metadata limits"); }
    if m.required_capabilities.iter().any(|c|c.is_empty()||c.len()>128) { anyhow::bail!("Invalid required capability"); }
    if m.network_access&&!m.approval_required { anyhow::bail!("Network access requires explicit approval"); }
    Ok(())
}
fn canonical<T:Serialize>(value:&T,domain:&str)->anyhow::Result<Vec<u8>> {
    let json=serde_json::to_vec(value)?;
    let mut bytes=domain.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(&json);
    Ok(bytes)
}
fn valid_hash(v:&str)->bool { v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()) }
fn valid_peer_id(v:&str)->bool { valid_hash(v) }
fn valid_public_key(v:&str)->bool { v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()) }
fn valid_identifier(v:&str)->bool { !v.is_empty()&&v.len()<=128&&v.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,45|95|46)) }

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn task()->TaskManifest {
        TaskManifest{protocol:crate::AGENT_TORRENT_PROTOCOL.into(),task_id:"task-1".into(),task_type:"index".into(),
            description:"Index an approved local dataset".into(),required_capabilities:vec!["read_dataset".into()],
            autonomy:"autonomous-approval".into(),sandbox_required:true,network_access:false,max_runtime_seconds:60,approval_required:true}
    }

    #[test]
    fn signs_and_verifies_task_manifest() {
        let key=SigningKey::generate(&mut OsRng);
        let signed=SignedTaskManifest::sign(task(),&key).unwrap();
        assert!(signed.verify().is_ok());
        let mut tampered=signed.clone();
        tampered.manifest.description="changed".into();
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn lease_is_bound_to_assignee_and_expiry() {
        let coordinator=SigningKey::generate(&mut OsRng);
        let assignee=SigningKey::generate(&mut OsRng);
        let assignee_id=blake3::hash(assignee.verifying_key().as_bytes()).to_hex().to_string();
        let signed=SignedTaskManifest::sign(task(),&coordinator).unwrap();
        let lease=TaskLease::sign(&signed,assignee_id.clone(),"lease-1".into(),100,160,&coordinator).unwrap();
        assert!(lease.verify(&hex::encode(coordinator.verifying_key().as_bytes()),120).is_ok());
        assert!(lease.verify(&hex::encode(coordinator.verifying_key().as_bytes()),160).is_err());
        let mut book=LeaseBook::new(assignee_id).unwrap();
        book.accept(lease.clone(),&hex::encode(coordinator.verifying_key().as_bytes()),120).unwrap();
        assert!(book.accept(lease,&hex::encode(coordinator.verifying_key().as_bytes()),120).is_err());
    }
}
