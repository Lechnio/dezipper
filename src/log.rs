// Author: Lechnio (https://github.com/Lechnio)
//! Console logging: `HH:MM:SS [LEVEL] message`.

use std::collections::VecDeque;
use std::time::Instant;

pub fn emit(level: &str, msg: String) {
    let ts = chrono::Local::now().format("%H:%M:%S");
    println!("{ts} [{level}] {msg}");
}

#[macro_export]
macro_rules! info { ($($t:tt)*) => { $crate::log::emit("INFO", format!($($t)*)) } }
#[macro_export]
macro_rules! warn { ($($t:tt)*) => { $crate::log::emit("WARN", format!($($t)*)) } }
#[macro_export]
macro_rules! error { ($($t:tt)*) => { $crate::log::emit("ERROR", format!($($t)*)) } }

/// Groups digits by thousands: 1234567 -> "1 234 567".
pub fn num(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

pub fn dur(sec: f64) -> String {
    if !sec.is_finite() {
        return "?".into();
    }
    for (unit, div) in [("y", 31_536_000.0), ("d", 86_400.0), ("h", 3_600.0), ("min", 60.0)] {
        if sec >= div {
            return format!("{:.1} {unit}", sec / div);
        }
    }
    format!("{sec:.0} s")
}

/// Periodic progress line. The speed is that of the last minute, not an
/// average since the start; the remaining time weighs each candidate by its
/// cost, as longer passwords are slower for some formats.
pub struct Progress {
    /// The keyspace in search order: (candidates, cost of one).
    workload: Vec<(u128, f64)>,
    total: u128,
    skipped: u128,
    started: Instant,
    last_report: f64,
    /// Earlier reports within the window: (seconds, done).
    history: VecDeque<(f64, u128)>,
}

impl Progress {
    const INTERVAL_S: f64 = 5.0;
    const WINDOW_S: f64 = 60.0;

    pub fn new(workload: Vec<(u128, f64)>, skipped: u128) -> Self {
        let total = workload.iter().map(|&(n, _)| n).sum();
        Progress { workload, total, skipped, started: Instant::now(), last_report: 0.0, history: VecDeque::new() }
    }

    /// The cost of the first `done` candidates.
    fn work(&self, done: u128) -> f64 {
        let mut left = done;
        let mut work = 0.0;
        for &(n, cost) in &self.workload {
            let here = left.min(n);
            work += here as f64 * cost;
            left -= here;
        }
        work
    }

    /// `done` = all candidates behind us, including the skipped ones.
    pub fn update(&mut self, done: u128) {
        let now = self.started.elapsed().as_secs_f64();
        if now - self.last_report < Self::INTERVAL_S || done <= self.skipped {
            return;
        }
        self.last_report = now;
        while self.history.front().is_some_and(|&(t, _)| now - t > Self::WINDOW_S) {
            self.history.pop_front();
        }
        let (since, done_then) = self.history.front().copied().unwrap_or((0.0, self.skipped));
        self.history.push_back((now, done));

        let seconds = now - since;
        let speed = (done - done_then) as f64 / seconds;
        let work_speed = (self.work(done) - self.work(done_then)) / seconds;
        crate::info!(
            "Progress: {} / {} ({:.3}%), {} H/s, remaining ~{}",
            num(done),
            num(self.total),
            100.0 * done as f64 / self.total as f64,
            num(speed as u128),
            dur((self.work(self.total) - self.work(done)) / work_speed)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_weighs_each_candidate_by_its_cost() {
        let p = Progress::new(vec![(10, 1.0), (100, 3.0)], 0);
        assert_eq!(p.total, 110);
        assert_eq!(p.work(0), 0.0);
        assert_eq!(p.work(10), 10.0);
        assert_eq!(p.work(20), 40.0);
        assert_eq!(p.work(110), 310.0);
    }
}
