// Author: Lechnio (https://github.com/Lechnio)
//! Console logging: `HH:MM:SS [LEVEL] message`.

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

/// Periodic progress line; the speed counts only candidates tested in this run.
pub struct Progress {
    total: u128,
    skipped: u128,
    started: Instant,
    last_report: f64,
}

impl Progress {
    const INTERVAL_S: f64 = 5.0;

    pub fn new(total: u128, skipped: u128) -> Self {
        Progress { total, skipped, started: Instant::now(), last_report: 0.0 }
    }

    /// `done` = all candidates behind us, including the skipped ones.
    pub fn update(&mut self, done: u128) {
        let elapsed = self.started.elapsed().as_secs_f64();
        if elapsed - self.last_report < Self::INTERVAL_S || done <= self.skipped {
            return;
        }
        self.last_report = elapsed;
        let speed = (done - self.skipped) as f64 / elapsed;
        crate::info!(
            "Progress: {} / {} ({:.3}%), {} H/s, remaining ~{}",
            num(done),
            num(self.total),
            100.0 * done as f64 / self.total as f64,
            num(speed as u128),
            dur(self.total.saturating_sub(done) as f64 / speed)
        );
    }
}
