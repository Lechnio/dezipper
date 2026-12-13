// Author: Lechnio (https://github.com/Lechnio)
//! The mask keyspace as a queue of batches that the GPU devices take in turn.

use crate::candidates::Mask;
use crate::state::Resume;
use std::sync::Mutex;

pub(super) struct Batch {
    pub len: usize,
    pub first_item: u64,
    pub items: u64,
}

/// The mask keyspace in work-items (`per_item` candidates each), length by length.
pub(super) struct WorkQueue {
    pub per_item: u64,
    /// (length, items) for every length that still has work.
    lengths: Vec<(usize, u64)>,
    /// (index into `lengths`, next item).
    cursor: Mutex<(usize, u64)>,
    /// Candidates before the start (resumed, or lengths too large for the GPU).
    pub skipped: u128,
}

impl WorkQueue {
    pub fn new(mask: &Mask, per_item: u64, resume: Option<Resume>) -> Self {
        let mut resume = resume.unwrap_or(Resume { len: mask.min, idx: 0 });
        resume.idx -= resume.idx % per_item as u128;
        let mut skipped: u128 = (mask.min..resume.len).map(|l| mask.count(l)).sum::<u128>() + resume.idx;
        let mut lengths = vec![];
        for len in resume.len.max(mask.min)..=mask.max {
            let count = mask.count(len);
            if count > u64::MAX as u128 {
                crate::warn!("Length {len} has too many combinations for GPU mode - skipping (use a shorter mask)");
                skipped += count;
                continue;
            }
            lengths.push((len, count as u64 / per_item));
        }
        let first = if lengths.first().is_some_and(|l| l.0 == resume.len) { (resume.idx / per_item as u128) as u64 } else { 0 };
        WorkQueue { per_item, lengths, cursor: Mutex::new((0, first)), skipped }
    }

    /// Takes up to `max_items` items; a batch never spans two lengths.
    pub fn take(&self, max_items: u64) -> Option<Batch> {
        let mut cur = self.cursor.lock().unwrap();
        while let Some(&(len, items)) = self.lengths.get(cur.0) {
            if cur.1 < items {
                let n = max_items.min(items - cur.1);
                let batch = Batch { len, first_item: cur.1, items: n };
                cur.1 += n;
                return Some(batch);
            }
            *cur = (cur.0 + 1, 0);
        }
        None
    }

    /// Where to resume, or `None` when every batch has been handed out.
    pub fn position(&self) -> Option<Resume> {
        let cur = self.cursor.lock().unwrap();
        let mut i = cur.0;
        let mut item = cur.1;
        while let Some(&(len, items)) = self.lengths.get(i) {
            if item < items {
                return Some(Resume { len, idx: (item * self.per_item) as u128 });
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
}
