// Author: Lechnio (https://github.com/Lechnio)
//! Password candidate generators: a mask (one character set, increasing
//! length) and a dictionary with simple rules, both split into numbered jobs
//! that worker threads take in increasing order.

use crate::state::Resume;
use std::fs;
use std::path::Path;

/// Every candidate of length `min..=max` over `charset`, ordered by length and
/// then as a number in base `charset.len()` (the last character changes fastest).
#[derive(Clone)]
pub struct Mask {
    pub charset: Vec<u8>,
    pub min: usize,
    pub max: usize,
}

impl Mask {
    /// One HMAC key block; also the limit of the GPU kernels.
    pub const MAX_LEN: usize = 64;

    pub fn total(&self) -> u128 {
        (self.min..=self.max).map(|n| self.count(n)).sum()
    }

    /// `total()`, or `None` if it does not fit in a u128 (then nothing else works).
    pub fn checked_total(&self) -> Option<u128> {
        let base = self.charset.len() as u128;
        (self.min..=self.max).try_fold(0u128, |sum, len| sum.checked_add(base.checked_pow(len as u32)?))
    }

    pub fn count(&self, len: usize) -> u128 {
        (self.charset.len() as u128).pow(len as u32)
    }

    /// The keyspace in search order as (candidates, cost of one), length by length.
    pub fn workload(&self, cost_of_length: impl Fn(usize) -> f64) -> Vec<(u128, f64)> {
        (self.min..=self.max).map(|len| (self.count(len), cost_of_length(len))).collect()
    }

    pub fn write(&self, len: usize, idx: u128, buf: &mut [u8]) -> usize {
        let mut digits = [0usize; Self::MAX_LEN];
        self.digits(len, idx, &mut digits);
        for (b, &d) in buf[..len].iter_mut().zip(&digits[..len]) {
            *b = self.charset[d];
        }
        len
    }

    fn digits(&self, len: usize, mut idx: u128, digits: &mut [usize]) {
        let base = self.charset.len() as u128;
        for d in digits[..len].iter_mut().rev() {
            *d = (idx % base) as usize;
            idx /= base;
        }
    }

    /// Calls `test` on `n` consecutive candidates of length `len`, starting at
    /// `start`, until it returns true. Only the first index is converted with
    /// divisions; the rest are an odometer increment.
    pub fn find<F: FnMut(&[u8]) -> bool>(&self, len: usize, start: u128, n: u64, mut test: F) -> Option<Vec<u8>> {
        let mut digits = [0usize; Self::MAX_LEN];
        let mut pw = [0u8; Self::MAX_LEN];
        self.digits(len, start, &mut digits);
        for i in 0..len {
            pw[i] = self.charset[digits[i]];
        }
        for _ in 0..n {
            if test(&pw[..len]) {
                return Some(pw[..len].to_vec());
            }
            for i in (0..len).rev() {
                digits[i] += 1;
                if digits[i] < self.charset.len() {
                    pw[i] = self.charset[digits[i]];
                    break;
                }
                digits[i] = 0;
                pw[i] = self.charset[0];
            }
        }
        None
    }
}

/// Dictionary rules modeled on best64 (but kept small, so as not to blow up the search space).
pub struct Dict {
    pub words: Vec<Vec<u8>>,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Copy)]
pub enum Rule {
    AsIs,
    Lower,
    Upper,
    Capitalize,
    ToggleFirst,
    Reverse,
    Duplicate,
    Append(u8),
    Prepend(u8),
    Append2(u8, u8),
    AppendYear(u16),
    Leet,
}

impl Dict {
    pub fn total(&self) -> u128 {
        self.words.len() as u128 * self.rules.len() as u128
    }

    pub fn apply(word: &[u8], rule: Rule, out: &mut Vec<u8>) {
        out.clear();
        match rule {
            Rule::AsIs => out.extend_from_slice(word),
            Rule::Lower => out.extend(word.iter().map(|c| c.to_ascii_lowercase())),
            Rule::Upper => out.extend(word.iter().map(|c| c.to_ascii_uppercase())),
            Rule::Capitalize => {
                out.extend(word.iter().map(|c| c.to_ascii_lowercase()));
                if let Some(c) = out.first_mut() {
                    c.make_ascii_uppercase();
                }
            }
            Rule::ToggleFirst => {
                out.extend_from_slice(word);
                if let Some(c) = out.first_mut() {
                    *c ^= 0x20;
                }
            }
            Rule::Reverse => out.extend(word.iter().rev()),
            Rule::Duplicate => {
                out.extend_from_slice(word);
                out.extend_from_slice(word);
            }
            Rule::Append(a) => {
                out.extend_from_slice(word);
                out.push(a);
            }
            Rule::Prepend(a) => {
                out.push(a);
                out.extend_from_slice(word);
            }
            Rule::Append2(a, b) => {
                out.extend_from_slice(word);
                out.push(a);
                out.push(b);
            }
            Rule::AppendYear(y) => {
                out.extend_from_slice(word);
                out.extend_from_slice(y.to_string().as_bytes());
            }
            Rule::Leet => out.extend(word.iter().map(|&c| match c.to_ascii_lowercase() {
                b'a' => b'@',
                b'e' => b'3',
                b'i' => b'1',
                b'o' => b'0',
                b's' => b'$',
                b't' => b'7',
                _ => c,
            })),
        }
    }
}

pub fn default_rules() -> Vec<Rule> {
    let mut r = vec![
        Rule::AsIs,
        Rule::Lower,
        Rule::Upper,
        Rule::Capitalize,
        Rule::ToggleFirst,
        Rule::Reverse,
        Rule::Duplicate,
        Rule::Leet,
    ];
    for d in b'0'..=b'9' {
        r.push(Rule::Append(d));
        r.push(Rule::Prepend(d));
    }
    for &s in b"!?.@#_*" {
        r.push(Rule::Append(s));
    }
    for (a, b) in [(b'1', b'2'), (b'2', b'3'), (b'0', b'0'), (b'1', b'1'), (b'2', b'1'), (b'6', b'9'), (b'7', b'7'), (b'1', b'!')] {
        r.push(Rule::Append2(a, b));
    }
    for y in 1970..=2030 {
        r.push(Rule::AppendYear(y));
    }
    r
}

pub fn load_words(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let raw = fs::read(path).map_err(|e| format!("cannot read dictionary: {e}"))?;
    let words: Vec<Vec<u8>> = raw
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line).to_vec())
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return Err("the dictionary is empty".into());
    }
    Ok(words)
}

// ------------------------------------------------------------------ jobs

/// A keyspace split into consecutive jobs of at most `batch` candidates.
pub trait Jobs: Sync {
    fn count(&self) -> u64;
    /// Number of candidates in all jobs before `job`.
    fn candidates_before(&self, job: u64) -> u128;
    /// Tests the candidates of `job` in order; returns the first that passes.
    fn find<F: FnMut(&[u8]) -> bool>(&self, job: u64, test: F) -> Option<Vec<u8>>;
    fn resume_point(&self, job: u64) -> Resume;
    /// The job containing `resume` (so resuming may repeat part of one job, never skip).
    fn job_of(&self, resume: Resume) -> u64;
}

struct LengthSpan {
    len: usize,
    first_job: u64,
    count: u128,
    candidates_before: u128,
}

pub struct MaskJobs<'a> {
    mask: &'a Mask,
    batch: u64,
    spans: Vec<LengthSpan>,
}

impl<'a> MaskJobs<'a> {
    pub fn new(mask: &'a Mask, batch: u64) -> Self {
        let mut spans = vec![];
        let (mut first_job, mut candidates_before) = (0u64, 0u128);
        for len in mask.min..=mask.max {
            let count = mask.count(len);
            spans.push(LengthSpan { len, first_job, count, candidates_before });
            first_job += count.div_ceil(batch as u128) as u64;
            candidates_before += count;
        }
        spans.push(LengthSpan { len: mask.max + 1, first_job, count: 0, candidates_before });
        MaskJobs { mask, batch, spans }
    }

    fn span_of(&self, job: u64) -> &LengthSpan {
        self.spans.iter().rfind(|s| job >= s.first_job).unwrap()
    }

    /// Offset of `job` inside its length.
    fn offset(&self, span: &LengthSpan, job: u64) -> u128 {
        ((job - span.first_job) as u128 * self.batch as u128).min(span.count)
    }
}

impl Jobs for MaskJobs<'_> {
    fn count(&self) -> u64 {
        self.spans.last().unwrap().first_job
    }

    fn candidates_before(&self, job: u64) -> u128 {
        let s = self.span_of(job);
        s.candidates_before + self.offset(s, job)
    }

    fn find<F: FnMut(&[u8]) -> bool>(&self, job: u64, test: F) -> Option<Vec<u8>> {
        let s = self.span_of(job);
        let start = self.offset(s, job);
        let n = (self.batch as u128).min(s.count - start) as u64;
        self.mask.find(s.len, start, n, test)
    }

    fn resume_point(&self, job: u64) -> Resume {
        let s = self.span_of(job);
        Resume { len: s.len, idx: self.offset(s, job) }
    }

    fn job_of(&self, resume: Resume) -> u64 {
        match self.spans.iter().find(|s| s.len == resume.len) {
            Some(s) => s.first_job + (resume.idx.min(s.count) / self.batch as u128) as u64,
            None => 0,
        }
    }
}

/// Dictionary jobs: candidate `i` is word `i / rules` with rule `i % rules`.
pub struct DictJobs<'a> {
    dict: &'a Dict,
    batch: u64,
}

impl<'a> DictJobs<'a> {
    pub fn new(dict: &'a Dict, batch: u64) -> Self {
        DictJobs { dict, batch }
    }
}

impl Jobs for DictJobs<'_> {
    fn count(&self) -> u64 {
        self.dict.total().div_ceil(self.batch as u128) as u64
    }

    fn candidates_before(&self, job: u64) -> u128 {
        (job as u128 * self.batch as u128).min(self.dict.total())
    }

    fn find<F: FnMut(&[u8]) -> bool>(&self, job: u64, mut test: F) -> Option<Vec<u8>> {
        let rules = self.dict.rules.len() as u128;
        let mut out = Vec::with_capacity(64);
        for i in self.candidates_before(job)..self.candidates_before(job + 1) {
            Dict::apply(&self.dict.words[(i / rules) as usize], self.dict.rules[(i % rules) as usize], &mut out);
            if !out.is_empty() && test(&out) {
                return Some(out);
            }
        }
        None
    }

    fn resume_point(&self, job: u64) -> Resume {
        Resume { len: 0, idx: self.candidates_before(job) }
    }

    fn job_of(&self, resume: Resume) -> u64 {
        (resume.idx / self.batch as u128).min(self.count() as u128) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_jobs_enumerate_every_candidate_once() {
        let mask = Mask { charset: b"abc".to_vec(), min: 1, max: 3 };
        let jobs = MaskJobs::new(&mask, 4);
        let mut seen = vec![];
        for j in 0..jobs.count() {
            assert_eq!(jobs.candidates_before(j), seen.len() as u128);
            jobs.find(j, |pw| {
                seen.push(pw.to_vec());
                false
            });
        }
        assert_eq!(seen.len() as u128, mask.total());
        let mut expected = vec![];
        for len in 1..=3 {
            for i in 0..mask.count(len) {
                let mut buf = [0u8; 8];
                let l = mask.write(len, i, &mut buf);
                expected.push(buf[..l].to_vec());
            }
        }
        assert_eq!(seen, expected);
    }

    #[test]
    fn mask_resume_round_trips() {
        let mask = Mask { charset: b"abcd".to_vec(), min: 2, max: 4 };
        let jobs = MaskJobs::new(&mask, 5);
        for j in 0..=jobs.count() {
            assert_eq!(jobs.job_of(jobs.resume_point(j)), j);
        }
    }
}
