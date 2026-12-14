// Author: Lechnio (https://github.com/Lechnio)
//! The mask keyspace as a queue of batches that the GPU devices take in turn.

use crate::candidates::Mask;
use crate::state::Resume;
use std::sync::Mutex;

pub(super) struct Batch {
    pub len: usize,
    pub first_item: u128,
    pub items: u64,
}

/// Where a launch starts, as the kernels read it: the item index in base
/// `charset.len()`, cut into pieces of `digits` digits that each fit in a u64,
/// least significant first. Only lengths with more than 2^64 items reach `mid`
/// and `hi`; a launch never crosses the end of a piece, so `lo` + the
/// work-item id stays in it.
#[derive(Clone, Copy)]
pub(super) struct Start {
    pub lo: u64,
    pub mid: u64,
    pub hi: u64,
    pub digits: u32,
}

impl Start {
    /// For launches whose candidates do not matter (the speed test).
    pub const ANY: Start = Start { lo: 0, mid: 0, hi: 0, digits: 64 };
}

/// The mask keyspace in work-items (`per_item` candidates each), length by length.
pub(super) struct WorkQueue {
    pub per_item: u64,
    /// (length, items) for every length that still has work.
    lengths: Vec<(usize, u128)>,
    /// (index into `lengths`, next item).
    cursor: Mutex<(usize, u128)>,
    /// Candidates before the start (resumed).
    pub skipped: u128,
    /// Digits of one piece of `Start`, and the items they number.
    digits: u32,
    piece: u128,
}

impl WorkQueue {
    pub fn new(mask: &Mask, per_item: u64, resume: Option<Resume>) -> Self {
        let mut resume = resume.unwrap_or(Resume { len: mask.min, idx: 0 });
        resume.idx -= resume.idx % per_item as u128;
        let skipped: u128 = (mask.min..resume.len).map(|l| mask.count(l)).sum::<u128>() + resume.idx;
        let lengths = (resume.len.max(mask.min)..=mask.max).map(|len| (len, mask.count(len) / per_item as u128)).collect();
        let first = if resume.len >= mask.min { resume.idx / per_item as u128 } else { 0 };
        let base = mask.charset.len() as u128;
        let (mut digits, mut piece) = (0, 1u128);
        while digits < 64 && piece * base <= u64::MAX as u128 {
            (digits, piece) = (digits + 1, piece * base);
        }
        WorkQueue { per_item, lengths, cursor: Mutex::new((0, first)), skipped, digits, piece }
    }

    /// Takes up to `max_items` items; a batch never spans two lengths or two pieces.
    pub fn take(&self, max_items: u64) -> Option<Batch> {
        let mut cur = self.cursor.lock().unwrap();
        while let Some(&(len, items)) = self.lengths.get(cur.0) {
            if cur.1 < items {
                let n = (max_items as u128).min(items - cur.1).min(self.piece - cur.1 % self.piece) as u64;
                let batch = Batch { len, first_item: cur.1, items: n };
                cur.1 += n as u128;
                return Some(batch);
            }
            *cur = (cur.0 + 1, 0);
        }
        None
    }

    /// The kernels' form of item index `item`.
    pub fn start(&self, item: u128) -> Start {
        let rest = item / self.piece;
        Start {
            lo: (item % self.piece) as u64,
            mid: (rest % self.piece) as u64,
            hi: u64::try_from(rest / self.piece).expect("masks are limited to 2^128 candidates"),
            digits: self.digits,
        }
    }

    /// Where to resume, or `None` when every batch has been handed out.
    pub fn position(&self) -> Option<Resume> {
        let cur = self.cursor.lock().unwrap();
        let mut i = cur.0;
        let mut item = cur.1;
        while let Some(&(len, items)) = self.lengths.get(i) {
            if item < items {
                return Some(Resume { len, idx: item * self.per_item as u128 });
            }
            (i, item) = (i + 1, 0);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hands_out_everything_once_and_resumes() {
        let mask = Mask { charset: b"abc".to_vec(), min: 1, max: 3 };
        let q = WorkQueue::new(&mask, 3, None);
        let mut taken = 0u128;
        while let Some(b) = q.take(2) {
            taken += (b.items * 3) as u128;
            if let Some(at) = q.position() {
                assert_eq!(WorkQueue::new(&mask, 3, Some(at)).skipped, taken);
            }
        }
        assert_eq!(taken, mask.total());
        assert!(q.position().is_none());
    }

    /// A length with more than 2^64 candidates: batches stop at the end of a
    /// piece, and the pieces of a start rebuild its index.
    #[test]
    fn numbers_lengths_beyond_u64() {
        let mask = Mask { charset: (0..=255).collect(), min: 15, max: 15 };
        let q = WorkQueue::new(&mask, 1, None);
        assert_eq!((q.digits, q.piece), (7, 1 << 56));
        let s = q.start((5u128 << 112) + (3 << 56) + 7);
        assert_eq!((s.lo, s.mid, s.hi), (7, 3, 5));
        let p = q.piece;
        let to_end = WorkQueue { cursor: Mutex::new((0, p - 10)), ..WorkQueue::new(&mask, 1, None) };
        assert_eq!(to_end.take(u64::MAX).unwrap().items, 10);
        assert_eq!(to_end.take(5).unwrap().first_item, p);
    }
}
