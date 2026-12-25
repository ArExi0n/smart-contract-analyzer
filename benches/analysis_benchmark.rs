use std::hint::black_box;
use std::path::Path;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use smartcontract_analyzer::ast::parse_solidity;
use smartcontract_analyzer::context::WorkspaceContext;
use smartcontract_analyzer::detectors::DetectorRegistry;

fn sample_sources() -> Vec<(&'static str, &'static str)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vulnerable");
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            if !e.path().extension().map(|x| x == "sol").unwrap_or(false) {
                continue;
            }
            if let Ok(src) = std::fs::read_to_string(e.path()) {
                let name: &'static str = Box::leak(
                    e.file_name()
                        .to_string_lossy()
                        .into_owned()
                        .into_boxed_str(),
                );
                let src: &'static str = Box::leak(src.into_boxed_str());
                out.push((name, src));
            }
        }
    }
    out
}

fn bench_parse(c: &mut Criterion) {
    let mut g = c.benchmark_group("parse");
    for (name, src) in sample_sources() {
        g.bench_function(BenchmarkId::new("solang", name), |b| {
            b.iter(|| parse_solidity(black_box(src), Path::new("bench.sol")))
        });
    }
    g.finish();
}

fn bench_full_analysis(c: &mut Criterion) {
    let sources: Vec<_> = sample_sources()
        .iter()
        .filter_map(|(name, src)| parse_solidity(src, Path::new(name)).ok())
        .collect();
    let registry = {
        let mut r = DetectorRegistry::new();
        r.register_defaults();
        r
    };
    c.bench_function("analyze_all_detectors", |b| {
        b.iter(|| {
            let ctx = WorkspaceContext::from_parsed_sources(black_box(&sources));
            black_box(registry.run_all(&ctx)).len()
        })
    });
    c.bench_function("context_build", |b| {
        b.iter(|| {
            black_box(WorkspaceContext::from_parsed_sources(&sources))
                .contracts
                .len()
        })
    });
}

criterion_group!(benches, bench_parse, bench_full_analysis);
criterion_main!(benches);
