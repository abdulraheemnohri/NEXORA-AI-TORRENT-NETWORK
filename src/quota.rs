//! Deterministic local quota accounting. Persist the snapshot through the caller's storage layer.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Quota { pub max_bytes: u64, pub used_bytes: u64, pub max_active_transfers: u32, pub active_transfers: u32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaError { StorageLimit, TransferLimit, ArithmeticOverflow, Underflow }

impl Quota {
    pub fn reserve_bytes(&mut self, bytes: u64) -> Result<(), QuotaError> {
        let next=self.used_bytes.checked_add(bytes).ok_or(QuotaError::ArithmeticOverflow)?;
        if next > self.max_bytes { return Err(QuotaError::StorageLimit); }
        self.used_bytes=next; Ok(())
    }
    pub fn release_bytes(&mut self, bytes: u64) -> Result<(), QuotaError> {
        self.used_bytes=self.used_bytes.checked_sub(bytes).ok_or(QuotaError::Underflow)?; Ok(())
    }
    pub fn begin_transfer(&mut self) -> Result<(), QuotaError> {
        let next=self.active_transfers.checked_add(1).ok_or(QuotaError::ArithmeticOverflow)?;
        if next > self.max_active_transfers { return Err(QuotaError::TransferLimit); }
        self.active_transfers=next; Ok(())
    }
    pub fn end_transfer(&mut self) -> Result<(), QuotaError> {
        self.active_transfers=self.active_transfers.checked_sub(1).ok_or(QuotaError::Underflow)?; Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn enforces_storage_and_transfer_limits() {
        let mut q=Quota{max_bytes:10,used_bytes:0,max_active_transfers:1,active_transfers:0};
        q.reserve_bytes(10).unwrap(); assert_eq!(q.reserve_bytes(1),Err(QuotaError::StorageLimit));
        q.begin_transfer().unwrap(); assert_eq!(q.begin_transfer(),Err(QuotaError::TransferLimit));
        q.end_transfer().unwrap(); q.release_bytes(10).unwrap();
        assert_eq!(q.release_bytes(1),Err(QuotaError::Underflow));
    }
}
