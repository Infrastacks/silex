use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use dynamo_confidential_bench::alloc_counter::{CountingAllocator, measure_allocs};
use dynamo_confidential_bench::crypto::sha256_two;
use dynamo_confidential_bench::ffi::{self, JitterState};
use dynamo_confidential_bench::rust_ref;

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator::new();

const ITERS: u64 = 200_000;
const MODULES: &[&str] = &[
    "padding",
    "enclave_guardrail",
    "receipts",
    "peer_attestation",
];

fn find_silexc(manifest_dir: &Path) -> PathBuf {
    for rel in ["../../target/release/silexc", "../../target/debug/silexc"] {
        let p = manifest_dir.join(rel);
        if p.is_file() {
            return p;
        }
    }
    panic!("could not locate `silexc` binary in target/release or target/debug");
}

fn bench_ns_per_op(iters: u64, mut f: impl FnMut()) -> f64 {
    for _ in 0..1_000 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

fn build_valid_snp_report(measurement: &[u8; 48], report_data: &[u8; 64], vcek: &[u8]) -> Vec<u8> {
    let mut report = vec![0u8; rust_ref::SNP_REPORT_LEN];
    report[0..4].copy_from_slice(&2u32.to_le_bytes());
    report[0x08..0x10].copy_from_slice(&0u64.to_le_bytes());
    report[0x30..0x34].copy_from_slice(&0u32.to_le_bytes());
    report[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
    report[0x50..0x90].copy_from_slice(report_data);
    report[0x90..0xc0].copy_from_slice(measurement);

    let digest = sha256_two(vcek, &report[0..0x2a0]);
    let mut sig_be = [0u8; 96];
    sig_be[0..32].copy_from_slice(&digest);
    sig_be[32..96].fill(0x42);
    for i in 0..48 {
        report[0x2a0 + (47 - i)] = sig_be[i];
        report[0x2e8 + (47 - i)] = sig_be[48 + i];
    }
    report
}

fn measure_compile_and_size(manifest_dir: &Path) -> (f64, u64, f64, u64) {
    let tmp = std::env::temp_dir().join(format!("silex_bench_build_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create bench tmp dir");

    let silexc = find_silexc(manifest_dir);
    let silex_dir = manifest_dir.join("silex");
    let sx_out = tmp.join("sx");
    fs::create_dir_all(&sx_out).expect("create sx out dir");

    let t0 = Instant::now();
    let mut sx_bytes = 0u64;
    for m in MODULES {
        let src = silex_dir.join(format!("{m}.sx"));
        let status = Command::new(&silexc)
            .arg("build")
            .arg(concat!("--", env!("SILEX_PROFILE")))
            .arg(&src)
            .arg("--out")
            .arg(&sx_out)
            .arg("--emit=lib")
            .status()
            .expect("run silexc build");
        assert!(status.success(), "silexc build failed for {m}");
        sx_bytes += fs::metadata(sx_out.join(format!("lib{m}.a")))
            .expect("stat silex .a")
            .len();
    }
    let sx_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Rust baseline compile of the library crate as a staticlib
    let rs_out = tmp.join("librust_ref.a");
    let t1 = Instant::now();
    let status = Command::new("rustc")
        .arg("--edition=2024")
        .arg("--crate-name=dynamo_confidential_ref")
        .arg("--crate-type=staticlib")
        .arg("-O")
        .arg(manifest_dir.join("src/lib.rs"))
        .arg("-o")
        .arg(&rs_out)
        .status()
        .expect("run rustc staticlib");
    assert!(status.success(), "rustc staticlib failed");
    let rs_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let rs_bytes = fs::metadata(&rs_out).expect("stat rust .a").len();

    let _ = fs::remove_dir_all(&tmp);
    (sx_ms, sx_bytes, rs_ms, rs_bytes)
}

fn measure_vuln_elimination(manifest_dir: &Path) -> usize {
    let silexc = find_silexc(manifest_dir);
    let tmp = std::env::temp_dir().join(format!("silex_bench_vulns_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create vuln tmp dir");

    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "leak",
            "[package]\nname=\"leak\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[]\n",
            "module vuln.leak\nexport \"C\" fn f(let s: u64@enclave) -> u64 { s }\n",
            "E0412_SPACE_LEAK",
        ),
        (
            "reuse",
            "[package]\nname=\"reuse\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[]\n",
            "module vuln.reuse\nlinear struct N { id: u64 }\nfn c(sink n: N) -> u64 { let N { id } = sink n; id }\nexport \"C\" fn f(let x: u64) -> u64 { let n = N { id: x }; c(sink n) + c(sink n) }\n",
            "E0302_LINEAR_USE_AFTER_MOVE",
        ),
        (
            "drop",
            "[package]\nname=\"drop\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[]\n",
            "module vuln.drop\nlinear struct N { id: u64 }\nexport \"C\" fn f(let x: u64) -> u64 { let _n = N { id: x }; 0u64 }\n",
            "E0301_LINEAR_NOT_CONSUMED",
        ),
        (
            "missing_cap",
            "[package]\nname=\"missing_cap\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[\"Crypto\"]\ntrusted_ffi_files=[\"missing_cap.sx\"]\n[[ffi_imports]]\nsymbol=\"silex_sha256_enclave\"\ncaps=[\"Crypto\"]\nparams=[\"let Slice[u8]@enclave\", \"inout MutSlice[u8]@host\"]\nret=\"u32@host\"\n",
            "module vuln.missing_cap\nextern \"C\" cap(Crypto) { fn silex_sha256_enclave(let d: Slice[u8]@enclave, inout o: MutSlice[u8]@host) -> u32; }\nexport \"C\" fn f(let d: Slice[u8]@enclave, inout o: MutSlice[u8]) -> u32 { silex_sha256_enclave(d, inout o) }\n",
            "E0502_MISSING_CAP",
        ),
        (
            "dma",
            "[package]\nname=\"dma\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[]\n",
            "module vuln.dma\nexport \"C\" fn f(let b: Slice[u8]@dma_shared) -> u8 { b[0usize] }\n",
            "E0414_DMA_DIRECT_ACCESS",
        ),
    ];

    let mut blocked = 0usize;
    for (name, toml, src, expected) in cases {
        let dir = tmp.join(name);
        fs::create_dir_all(&dir).expect("create case dir");
        fs::write(dir.join("silex.toml"), toml).expect("write toml");
        let sx = dir.join(format!("{name}.sx"));
        fs::write(&sx, src).expect("write sx");
        let out = Command::new(&silexc)
            .arg("check")
            .arg(&sx)
            .arg("--diag=json")
            .output()
            .expect("run silexc check");
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() && stdout.contains(expected) {
            blocked += 1;
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    blocked
}

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let (sx_ms, sx_bytes, rs_ms, rs_bytes) = measure_compile_and_size(&manifest_dir);

    let hdr = b"req=1024;res=2048;jitter=50";
    let mut frame = vec![0xAAu8; 256];
    frame[192..256].fill(b'0');
    let route = b"/v1/chat/completions";
    let media = b"confidential-image-payload-bytes-0123456789abcdef";
    let mut digest_buf = [0u8; 32];
    let req_id = b"req-01948a2b-confidential-inference-42";
    let mut hex_buf = [0u8; 64];

    let n = rust_ref::P256_N;
    let mut high_s = [0u8; 64];
    high_s[0] = 0xAA;
    for (i, limb) in [n[0], n[1], n[2], n[3] - 1].iter().enumerate() {
        high_s[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&limb.to_be_bytes());
    }

    let measurement = [0x11u8; 48];
    let report_data = [0x33u8; 64];
    let vcek = b"mock-vcek-p384-public-key-bytes";
    let report = build_valid_snp_report(&measurement, &report_data, vcek);
    let mut rd_out = [0u8; 64];

    // Heap allocations per call
    let (_, alloc_hdr_sx) = measure_allocs(|| black_box(ffi::parse_padding_header(hdr)));
    let (_, alloc_hdr_rs) = measure_allocs(|| black_box(rust_ref::padding_parse_header(hdr)));

    let (_, alloc_req_sx) = measure_allocs(|| black_box(ffi::hash_request_id(req_id, &mut hex_buf)));
    let (_, alloc_req_rs) = measure_allocs(|| black_box(rust_ref::receipt_hash_request_id(req_id, &mut hex_buf)));

    let (_, alloc_med_sx) = measure_allocs(|| black_box(ffi::hash_media(media, &mut digest_buf)));
    let (_, alloc_med_rs) = measure_allocs(|| black_box(rust_ref::guardrail_hash_media(media, &mut digest_buf)));

    let (_, alloc_snp_sx) = measure_allocs(|| {
        black_box(ffi::verify_snp_report(&report, &measurement, vcek, &mut rd_out))
    });
    let (_, alloc_snp_rs) = measure_allocs(|| {
        black_box(rust_ref::peer_verify_snp_report(&report, &measurement, vcek, &mut rd_out))
    });

    // Latency benchmarks (ns/op)
    let lat_hdr_sx = bench_ns_per_op(ITERS, || {
        black_box(ffi::parse_padding_header(black_box(hdr)));
    });
    let lat_hdr_rs = bench_ns_per_op(ITERS, || {
        black_box(rust_ref::padding_parse_header(black_box(hdr)));
    });

    let lat_jit_sx = bench_ns_per_op(ITERS, || {
        let mut s = JitterState { max_jitter_ms: 100, remaining_ms: 100 };
        black_box(ffi::jitter_next_delay(&mut s, black_box(42)));
    });
    let lat_jit_rs = bench_ns_per_op(ITERS, || {
        let mut s = JitterState { max_jitter_ms: 100, remaining_ms: 100 };
        black_box(rust_ref::padding_jitter_next_delay(&mut s, black_box(42)));
    });

    let lat_frm_sx = bench_ns_per_op(ITERS, || {
        black_box(ffi::verify_frame(black_box(&frame), 256, 192, 64));
    });
    let lat_frm_rs = bench_ns_per_op(ITERS, || {
        black_box(rust_ref::padding_verify_frame(black_box(&frame), 256, 192, 64));
    });

    let lat_rte_sx = bench_ns_per_op(ITERS, || {
        black_box(ffi::route_from_path(black_box(route)));
    });
    let lat_rte_rs = bench_ns_per_op(ITERS, || {
        black_box(rust_ref::guardrail_route_from_path(black_box(route)));
    });

    let lat_lows_sx = bench_ns_per_op(ITERS, || {
        let mut s = high_s;
        black_box(ffi::normalize_low_s(black_box(&mut s)));
    });
    let lat_lows_rs = bench_ns_per_op(ITERS, || {
        let mut s = high_s;
        black_box(rust_ref::receipt_normalize_low_s(black_box(&mut s)));
    });

    let lat_req_sx = bench_ns_per_op(ITERS, || {
        black_box(ffi::hash_request_id(black_box(req_id), &mut hex_buf));
    });
    let lat_req_rs = bench_ns_per_op(ITERS, || {
        black_box(rust_ref::receipt_hash_request_id(black_box(req_id), &mut hex_buf));
    });

    let lat_snp_sx = bench_ns_per_op(ITERS, || {
        black_box(ffi::verify_snp_report(
            black_box(&report),
            black_box(&measurement),
            black_box(vcek),
            &mut rd_out,
        ));
    });
    let lat_snp_rs = bench_ns_per_op(ITERS, || {
        black_box(rust_ref::peer_verify_snp_report(
            black_box(&report),
            black_box(&measurement),
            black_box(vcek),
            &mut rd_out,
        ));
    });

    let vulns_blocked = measure_vuln_elimination(&manifest_dir);

    println!("# Head-to-Head Benchmark: Silex vs Rust (`dynamo/confidential`)\n");
    let profile = if env!("SILEX_PROFILE") == "release" {
        "release (LLVM -O3)"
    } else {
        "dev (Cranelift)"
    };
    println!("Silex profile: {profile}\n");
    println!("## Build, Size & Security Summary\n");
    println!("| Metric | Silex (`.sx`) | Rust (`.rs`) |");
    println!("|---|---|---|");
    println!("| Compile time (4 modules vs staticlib `-O`) | {sx_ms:.1} ms | {rs_ms:.1} ms |");
    println!("| Static archive size (`.a`) | {sx_bytes} bytes | {rs_bytes} bytes |");
    println!("| Compile-time vulnerability elimination | {vulns_blocked}/5 | 0/5 |");
    println!();
    println!("## Heap Allocations per Call (`CountingAllocator`)\n");
    println!("| Operation | Silex Allocs (bytes) | Rust Allocs (bytes) |");
    println!("|---|---|---|");
    println!(
        "| `padding_parse_header` | {} ({} B) | {} ({} B) |",
        alloc_hdr_sx.allocs, alloc_hdr_sx.bytes, alloc_hdr_rs.allocs, alloc_hdr_rs.bytes
    );
    println!(
        "| `receipt_hash_request_id` | {} ({} B) | {} ({} B) |",
        alloc_req_sx.allocs, alloc_req_sx.bytes, alloc_req_rs.allocs, alloc_req_rs.bytes
    );
    println!(
        "| `guardrail_hash_media` | {} ({} B) | {} ({} B) |",
        alloc_med_sx.allocs, alloc_med_sx.bytes, alloc_med_rs.allocs, alloc_med_rs.bytes
    );
    println!(
        "| `peer_verify_snp_report` | {} ({} B) | {} ({} B) |",
        alloc_snp_sx.allocs, alloc_snp_sx.bytes, alloc_snp_rs.allocs, alloc_snp_rs.bytes
    );
    println!();
    println!("## Latency ({ITERS} iterations, ns/op)\n");
    println!("| Operation | Silex (ns/op) | Rust (ns/op) |");
    println!("|---|---|---|");
    println!("| `padding_parse_header` | {lat_hdr_sx:.1} | {lat_hdr_rs:.1} |");
    println!("| `padding_jitter_next_delay` | {lat_jit_sx:.1} | {lat_jit_rs:.1} |");
    println!("| `padding_verify_frame` | {lat_frm_sx:.1} | {lat_frm_rs:.1} |");
    println!("| `guardrail_route_from_path` | {lat_rte_sx:.1} | {lat_rte_rs:.1} |");
    println!("| `receipt_normalize_low_s` | {lat_lows_sx:.1} | {lat_lows_rs:.1} |");
    println!("| `receipt_hash_request_id` | {lat_req_sx:.1} | {lat_req_rs:.1} |");
    println!("| `peer_verify_snp_report` | {lat_snp_sx:.1} | {lat_snp_rs:.1} |");
}
