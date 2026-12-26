//! Small deterministic piece scheduler. It does not perform network I/O.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PieceSchedule { pub piece_count: u32, pub completed: BTreeSet<u32>, pub in_flight: BTreeSet<u32> }

impl PieceSchedule {
    pub fn new(piece_count: u32) -> Self { Self { piece_count, completed:BTreeSet::new(), in_flight:BTreeSet::new() } }
    pub fn next_piece(&mut self) -> Option<u32> {
        let next=(0..self.piece_count).find(|i| !self.completed.contains(i) && !self.in_flight.contains(i))?;
        self.in_flight.insert(next); Some(next)
    }
    pub fn mark_complete(&mut self, index: u32) -> Result<(), &'static str> {
        if index >= self.piece_count { return Err("piece index out of range"); }
        self.in_flight.remove(&index); self.completed.insert(index); Ok(())
    }
    pub fn retry(&mut self, index: u32) -> Result<(), &'static str> {
        if index >= self.piece_count { return Err("piece index out of range"); }
        self.in_flight.remove(&index); Ok(())
    }
    pub fn is_complete(&self) -> bool { self.completed.len() == self.piece_count as usize }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn assigns_unique_pieces_and_retries() {
        let mut s=PieceSchedule::new(2);
        let a=s.next_piece().unwrap(); let b=s.next_piece().unwrap();
        assert_ne!(a,b); assert_eq!(s.next_piece(),None);
        s.retry(a).unwrap(); assert_eq!(s.next_piece(),Some(a));
        s.mark_complete(a).unwrap(); s.mark_complete(b).unwrap(); assert!(s.is_complete());
    }
}
