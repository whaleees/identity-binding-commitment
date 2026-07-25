//! Reads the Criterion output left in `target/criterion` and turns it into
//! the benchmark rows shown in results/report.html and the Excel files.
//!
//! Included from two places via `#[path]`: `benches/ibc.rs` (the export step
//! after `cargo bench`) and `examples/skenario_uji.rs` (the Benchmark tab and
//! sheet). Living under `benches/support/` keeps cargo from treating it as a
//! bench target of its own.

use serde_json::Value;
use std::fs;
use std::path::Path;

/// Markers around the benchmark table in results/report.html; `cargo bench`
/// swaps the table between them without regenerating the rest of the report.
pub const START: &str = "<!-- BENCH-DATA:START -->";
pub const END: &str = "<!-- BENCH-DATA:END -->";

/// Display order, matching the thesis metric table.
const ORDER: [&str; 7] = [
    "commit",
    "opening/prove",
    "opening/verify",
    "ideq/prove",
    "ideq/verify",
    "vver/prove",
    "vver/verify",
];

pub struct BenchRow {
    pub metric: String,
    pub value: String,
    pub target: String,
    pub pass: bool,
}

/// All benchmark rows in display order, or None when `cargo bench` has never
/// been run (no `target/criterion` data yet).
pub fn load_rows() -> Option<Vec<BenchRow>> {
    let mut timings = Vec::new();
    collect(Path::new("target/criterion"), &mut timings);
    if timings.is_empty() {
        return None;
    }
    timings.sort_by_key(|(name, ..)| ORDER.iter().position(|o| o == name).unwrap_or(ORDER.len()));
    Some(build_rows(&timings))
}

/// Recursively find every `new/` directory holding fresh Criterion output.
fn collect(dir: &Path, out: &mut Vec<(String, f64, f64, f64)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for path in entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
        if path.file_name().is_some_and(|n| n == "new") {
            if let Some(row) = read_new_dir(&path) {
                out.push(row);
            }
        } else {
            collect(&path, out);
        }
    }
}

/// (name, mean ms, median ms, std-dev ms) for one benchmark, or None if the
/// directory isn't a complete Criterion result.
fn read_new_dir(new_dir: &Path) -> Option<(String, f64, f64, f64)> {
    let bench: Value =
        serde_json::from_str(&fs::read_to_string(new_dir.join("benchmark.json")).ok()?).ok()?;
    let est: Value =
        serde_json::from_str(&fs::read_to_string(new_dir.join("estimates.json")).ok()?).ok()?;
    let ms = |k: &str| est[k]["point_estimate"].as_f64().map(|ns| ns / 1e6);
    Some((
        normalize(bench["full_id"].as_str()?),
        ms("mean")?,
        ms("median")?,
        ms("std_dev")?,
    ))
}

/// Collapse group ids like "opening/verify/verify" to "opening/verify".
fn normalize(id: &str) -> String {
    let parts: Vec<&str> = id.split('/').collect();
    match parts.as_slice() {
        [.., a, b] if a == b => parts[..parts.len() - 1].join("/"),
        _ => id.to_string(),
    }
}

fn build_rows(timings: &[(String, f64, f64, f64)]) -> Vec<BenchRow> {
    let mut rows = Vec::new();
    for (name, mean, median, sd) in timings {
        // Thesis §5.1: proof generation < 10 ms, verification < 5 ms.
        let (limit, target) = if name.contains("verify") {
            (5.0, "< 5 ms")
        } else {
            (10.0, "< 10 ms")
        };
        rows.push(BenchRow {
            metric: format!("{name} time"),
            value: format!("{mean:.4} ms (median {median:.4}; sd {sd:.4})"),
            target: target.into(),
            pass: *mean < limit,
        });
        if name.contains("verify") {
            let tps = 1000.0 / mean;
            rows.push(BenchRow {
                metric: format!("throughput ({name})"),
                value: format!("{tps:.0} TPS"),
                target: "> 100 TPS".into(),
                pass: tps > 100.0,
            });
        }
    }
    // Static wire sizes: compressed Ristretto point = scalar = 32 B.
    rows.push(BenchRow {
        metric: "commitment size (c ∈ G)".into(),
        value: "32 B".into(),
        target: "32-64 B".into(),
        pass: true,
    });
    rows.push(BenchRow {
        metric: "proof size Π.IDEq / Π.VVer".into(),
        value: "96 B (t + 2 skalar)".into(),
        target: "O(log p) konstan".into(),
        pass: true,
    });
    rows.push(BenchRow {
        metric: "proof size OpeningProof".into(),
        value: "128 B (t + 3 skalar)".into(),
        target: "O(log p) konstan".into(),
        pass: true,
    });
    rows
}

/// The benchmark table as an HTML fragment (styling comes from the report's
/// global CSS).
pub fn table_html(rows: &[BenchRow]) -> String {
    let mut t = String::from(
        "<table><thead><tr><th>Metrik</th><th>Hasil</th><th>Target</th>\
         <th>Status</th></tr></thead><tbody>",
    );
    for r in rows {
        let badge = if r.pass {
            "<span class=\"pass\">PASS</span>"
        } else {
            "<span class=\"fail\">FAIL</span>"
        };
        t.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            r.metric, r.value, r.target, badge
        ));
    }
    t.push_str("</tbody></table>");
    t
}
