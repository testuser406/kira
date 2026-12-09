//! In-memory timings of recent report builds (shown on the System page), so slow reports can be diagnosed
//! without database access. Lost on restart by design.
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

const KEEP: usize = 100;

struct Entry {
    at: DateTime<Utc>,
    report: String,
    span_days: f64,
    ms: u64,
}

static LOG: OnceLock<Mutex<VecDeque<Entry>>> = OnceLock::new();

fn log() -> &'static Mutex<VecDeque<Entry>> {
    LOG.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// Records the time from creation to drop (also when the build fails).
pub struct Timer {
    start: Instant,
    report: String,
    span_days: f64,
}

impl Timer {
    pub fn new(report: &str, from: DateTime<Utc>, to: DateTime<Utc>) -> Self {
        Self {
            start: Instant::now(),
            report: report.to_string(),
            span_days: (to - from).num_minutes() as f64 / 1440.0,
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        record(
            &self.report,
            self.span_days,
            self.start.elapsed().as_millis() as u64,
        );
    }
}

fn record(report: &str, span_days: f64, ms: u64) {
    if let Ok(mut q) = log().lock() {
        if q.len() >= KEEP {
            q.pop_front();
        }
        q.push_back(Entry {
            at: Utc::now(),
            report: report.to_string(),
            span_days,
            ms,
        });
    }
}

/// Newest first, plus per report type: count, average and slowest.
pub fn snapshot() -> Value {
    let q = log()
        .lock()
        .map(|g| {
            g.iter()
                .map(|e| (e.at, e.report.clone(), e.span_days, e.ms))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut by: std::collections::BTreeMap<String, (u64, u64, u64)> = Default::default();
    for (_, r, _, ms) in &q {
        let e = by.entry(r.clone()).or_default();
        e.0 += 1;
        e.1 += ms;
        e.2 = e.2.max(*ms);
    }
    json!({
        "recent": q.iter().rev().take(30).map(|(at, r, d, ms)| json!({"at": at, "report": r, "span_days": (d * 10.0).round() / 10.0, "ms": ms})).collect::<Vec<_>>(),
        "by_report": by.iter().map(|(r, (n, sum, max))| json!({"report": r, "count": n, "avg_ms": sum / n.max(&1), "max_ms": max})).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn records_and_summarises() {
        super::record("t-report", 2.0, 100);
        super::record("t-report", 30.0, 300);
        let v = super::snapshot();
        let row = v["by_report"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["report"] == "t-report")
            .unwrap();
        assert_eq!(row["count"], 2);
        assert_eq!(row["avg_ms"], 200);
        assert_eq!(row["max_ms"], 300);
    }
}
