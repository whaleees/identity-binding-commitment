//! Criterion benchmarks for the IBC performance metrics (thesis §5.1).
//!
//! Run with `cargo bench`; HTML report at `target/criterion/report/index.html`.
//! Afterwards the results are exported to `results/bench.xlsx` and injected
//! into the "Benchmark" tab of `results/report.html` (if it exists).

use criterion::{Criterion, Throughput, criterion_group};
use std::hint::black_box;

use identity_binding_commitment::{
    IdEqProof, OpeningProof, PublicParams, Transcript, VVerProof, commit, hash_identity,
    random_blinding, value_to_scalar,
};

/// Fresh transcript per proof — matches how the protocols are actually run.
fn transcript() -> Transcript {
    Transcript::new(b"ibc-bench")
}

fn bench_commit(c: &mut Criterion) {
    let pp = PublicParams::setup();
    let id = hash_identity(b"user_42");
    let v = value_to_scalar(1_500);
    let r = random_blinding();

    c.bench_function("commit", |b| {
        b.iter(|| commit(black_box(&pp), black_box(id), black_box(v), black_box(r)))
    });
}

fn bench_opening(c: &mut Criterion) {
    let pp = PublicParams::setup();
    let id = hash_identity(b"user_42");
    let v = value_to_scalar(1_500);
    let r = random_blinding();
    let cmt = commit(&pp, id, v, r);
    let proof = OpeningProof::prove(&pp, &cmt, id, v, r, &mut transcript());

    c.bench_function("opening/prove", |b| {
        b.iter(|| OpeningProof::prove(&pp, &cmt, id, v, r, &mut transcript()))
    });

    let mut g = c.benchmark_group("opening/verify");
    g.throughput(Throughput::Elements(1));
    g.bench_function("verify", |b| {
        b.iter(|| proof.verify(&pp, &cmt, &mut transcript()))
    });
    g.finish();
}

fn bench_ideq(c: &mut Criterion) {
    let pp = PublicParams::setup();
    let id = hash_identity(b"user_42"); // same identity in both commitments
    let (v0, r0) = (value_to_scalar(1_500), random_blinding());
    let (v1, r1) = (value_to_scalar(900), random_blinding());
    let c0 = commit(&pp, id, v0, r0);
    let c1 = commit(&pp, id, v1, r1);
    let proof = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut transcript());

    c.bench_function("ideq/prove", |b| {
        b.iter(|| IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut transcript()))
    });

    let mut g = c.benchmark_group("ideq/verify");
    g.throughput(Throughput::Elements(1));
    g.bench_function("verify", |b| {
        b.iter(|| proof.verify(&pp, &c0, &c1, &mut transcript()))
    });
    g.finish();
}

fn bench_vver(c: &mut Criterion) {
    let pp = PublicParams::setup();
    let id = hash_identity(b"user_42");
    let v = value_to_scalar(1_500);
    let r = random_blinding();
    let cmt = commit(&pp, id, v, r);
    let proof = VVerProof::prove(&pp, &cmt, v, id, r, &mut transcript());

    c.bench_function("vver/prove", |b| {
        b.iter(|| VVerProof::prove(&pp, &cmt, v, id, r, &mut transcript()))
    });

    let mut g = c.benchmark_group("vver/verify");
    g.throughput(Throughput::Elements(1));
    g.bench_function("verify", |b| {
        b.iter(|| proof.verify(&pp, &cmt, v, &mut transcript()))
    });
    g.finish();
}

/// Print the deterministic size metrics once (not timed).
///
/// Compressed Ristretto points and scalars are both 32 B on the wire; each
/// proof is one point `t` plus its response scalars.
fn report_sizes() {
    const POINT: usize = 32;
    const SCALAR: usize = 32;

    eprintln!("\n=== Static size metrics (thesis §5.1) ===");
    eprintln!("Commitment size (c ∈ G):        {POINT} B   (target 32–64 B)");
    eprintln!(
        "OpeningProof wire size:         {} B",
        POINT + 3 * SCALAR // t, z1, z2, z3
    );
    eprintln!(
        "Π.IDEq proof wire size:         {} B",
        POINT + 2 * SCALAR // t, z_val, z_ran
    );
    eprintln!(
        "Π.VVer proof wire size:         {} B",
        POINT + 2 * SCALAR // t, z_iden, z_ran
    );
    eprintln!("=========================================\n");
}

fn benches(c: &mut Criterion) {
    report_sizes();
    bench_commit(c);
    bench_opening(c);
    bench_ideq(c);
    bench_vver(c);
}

criterion_group!(ibc, benches);

#[path = "support/bench_data.rs"]
mod bench_data;

/// Like `criterion_main!`, plus the export step once all benches finished.
fn main() {
    ibc();
    Criterion::default().configure_from_args().final_summary();
    if let Err(e) = export::run() {
        eprintln!("Export hasil bench GAGAL: {e}");
    }
}

/// Post-processing: baca statistik Criterion, tulis results/bench.xlsx, lalu
/// segarkan tab "Benchmark" di results/report.html (kalau file-nya sudah ada).
mod export {
    use crate::bench_data::{self, BenchRow};
    use rust_xlsxwriter::{Color, Format, FormatAlign, FormatBorder, Workbook, XlsxError};
    use std::fs;
    use std::path::Path;

    type BoxErr = Box<dyn std::error::Error>;

    pub fn run() -> Result<(), BoxErr> {
        let rows = bench_data::load_rows()
            .ok_or("tidak ada data di target/criterion (bench belum pernah jalan?)")?;
        fs::create_dir_all("results")?;
        match write_xlsx(&rows) {
            Ok(()) => println!("Excel benchmark: results/bench.xlsx"),
            Err(e) => println!(
                "GAGAL menulis results/bench.xlsx ({e}). Kalau file-nya sedang terbuka \
                 di Excel, tutup dulu lalu jalankan ulang."
            ),
        }
        inject_html(&rows);
        Ok(())
    }

    fn write_xlsx(rows: &[BenchRow]) -> Result<(), XlsxError> {
        let mut wb = Workbook::new();
        let title = Format::new().set_bold().set_font_size(13);
        let para = Format::new().set_text_wrap().set_align(FormatAlign::Top);
        let head = Format::new()
            .set_bold()
            .set_background_color(Color::RGB(0xEFEFEF))
            .set_border(FormatBorder::Thin);
        let cell = Format::new()
            .set_border(FormatBorder::Thin)
            .set_align(FormatAlign::Top)
            .set_text_wrap();
        let pass = Format::new()
            .set_bold()
            .set_font_color(Color::RGB(0x1A7F37))
            .set_border(FormatBorder::Thin);
        let fail = Format::new()
            .set_bold()
            .set_font_color(Color::RGB(0xC62828))
            .set_border(FormatBorder::Thin);

        let ws = wb.add_worksheet();
        ws.set_name("Benchmark")?;
        for (c, w) in [(0u16, 34.0), (1u16, 42.0), (2u16, 20.0), (3u16, 10.0)] {
            ws.set_column_width(c, w)?;
        }
        ws.write_string_with_format(0, 0, "Benchmark presisi (cargo bench / Criterion)", &title)?;
        let paragraphs = [
            "Angka di sheet ini berasal dari cargo bench. Criterion memanaskan CPU dulu, \
             mengulang tiap operasi ribuan kali, membuang outlier, baru melaporkan mean dan \
             median. Pengukuran seperti inilah yang dimaksud kolom \"Cara Ukur\" di tabel \
             metrik (rata-rata 1000 eksekusi).",
            "Targetnya dari tabel metrik: proof generation di bawah 10 ms, verification di \
             bawah 5 ms, throughput di atas 100 TPS (dihitung dari 1000 / mean verify), dan \
             commitment 32 sampai 64 byte.",
            "Plot lengkap per benchmark ada di target/criterion/report/index.html.",
        ];
        let mut row = 2u32;
        for p in paragraphs {
            let lines = (p.chars().count() as f64 / 100.0).ceil().max(1.0);
            ws.set_row_height(row, lines * 15.0)?;
            ws.merge_range(row, 0, row, 3, p, &para)?;
            row += 1;
        }
        row += 1;
        for (c, h) in ["Metrik", "Hasil", "Target", "Status"].iter().enumerate() {
            ws.write_string_with_format(row, c as u16, *h, &head)?;
        }
        row += 1;
        for r in rows {
            ws.write_string_with_format(row, 0, &r.metric, &cell)?;
            ws.write_string_with_format(row, 1, &r.value, &cell)?;
            ws.write_string_with_format(row, 2, &r.target, &cell)?;
            let (txt, fmt) = if r.pass {
                ("PASS", &pass)
            } else {
                ("FAIL", &fail)
            };
            ws.write_string_with_format(row, 3, txt, fmt)?;
            row += 1;
        }
        wb.save("results/bench.xlsx")
    }

    /// Replace the table between the markers in results/report.html, if present.
    fn inject_html(rows: &[BenchRow]) {
        let path = Path::new("results/report.html");
        let Ok(html) = fs::read_to_string(path) else {
            println!(
                "results/report.html belum ada. Jalankan `cargo run --release --example \
                 skenario_uji`; tab Benchmark akan otomatis terisi dari data Criterion."
            );
            return;
        };
        let (Some(s), Some(e)) = (html.find(bench_data::START), html.find(bench_data::END)) else {
            println!(
                "results/report.html versi lama (belum punya tab Benchmark). Jalankan ulang \
                 `cargo run --release --example skenario_uji` untuk menambahkannya."
            );
            return;
        };
        let updated = format!(
            "{}{}\n{}\n{}",
            &html[..s],
            bench_data::START,
            bench_data::table_html(rows),
            &html[e..]
        );
        if fs::write(path, updated).is_ok() {
            println!("results/report.html: tab Benchmark diperbarui.");
        }
    }
}
