use nexora::{capability::{authorize, Capability, CapabilityGrant}, quota::{Quota, QuotaError}, scheduler::PieceSchedule};
use std::collections::BTreeSet;

#[test]
fn capability_grants_are_scoped_and_expiring() {
    let grant=CapabilityGrant{subject:"worker-1".into(),capabilities:[Capability::ExecuteSandbox].into_iter().collect::<BTreeSet<_>>(),expires_at_unix:Some(100)};
    assert!(authorize(&grant,"worker-1",&Capability::ExecuteSandbox,99).is_ok());
    assert!(authorize(&grant,"worker-1",&Capability::ExecuteSandbox,101).is_err());
}
#[test]
fn quota_never_exceeds_configured_limit() {
    let mut q=Quota{max_bytes:32,used_bytes:0,max_active_transfers:2,active_transfers:0};
    q.reserve_bytes(32).unwrap();
    assert_eq!(q.reserve_bytes(1),Err(QuotaError::StorageLimit));
}
#[test]
fn scheduler_finishes_only_after_all_pieces() {
    let mut s=PieceSchedule::new(3);
    while let Some(i)=s.next_piece(){s.mark_complete(i).unwrap();}
    assert!(s.is_complete());
}
