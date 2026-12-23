use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use dynamo_confidential_bench::crypto::{sha256_two, verify_p384_raw};
use dynamo_confidential_bench::ffi::{self, JitterState};
use dynamo_confidential_bench::rust_ref;

fn find_silexc() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in ["../../target/release/silexc", "../../target/debug/silexc"] {
        let p = manifest_dir.join(rel);
        if p.is_file() {
            return p;
        }
    }
    panic!("could not locate `silexc` binary in target/release or target/debug");
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("silex_parity_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn check_negative_case(name: &str, silex_toml: &str, source: &str, expected_code: &str) {
    let dir = TempDirGuard::new(name);
    fs::write(dir.path().join("silex.toml"), silex_toml).expect("write silex.toml");
    let sx_path = dir.path().join(format!("{name}.sx"));
    fs::write(&sx_path, source).expect("write .sx file");

    let output = Command::new(find_silexc())
        .arg("check")
        .arg(&sx_path)
        .arg("--diag=json")
        .output()
        .expect("run silexc check");

    assert!(
        !output.status.success(),
        "negative case `{name}` unexpectedly succeeded!\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"schema_version\":1"),
        "missing schema_version in JSON diag for `{name}`: {stdout}"
    );
    assert!(
        stdout.contains(&format!("\"code\":\"{expected_code}\"")),
        "expected error code `{expected_code}` for `{name}`, got:\n{stdout}"
    );
}

fn build_sig_from_s(s_limbs: [u64; 4]) -> [u8; 64] {
    let mut sig = [0u8; 64];
    sig[0] = 0xAA;
    sig[31] = 0x55;
    for (i, limb) in s_limbs.iter().enumerate() {
        sig[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&limb.to_be_bytes());
    }
    sig
}

fn build_valid_snp_report(measurement: &[u8; 48], report_data: &[u8; 64], vcek: &[u8]) -> Vec<u8> {
    let mut report = vec![0u8; rust_ref::SNP_REPORT_LEN];
    report[0..4].copy_from_slice(&2u32.to_le_bytes()); // version = 2
    report[0x08..0x10].copy_from_slice(&0u64.to_le_bytes()); // policy (no migration/debug)
    report[0x30..0x34].copy_from_slice(&0u32.to_le_bytes()); // vmpl = 0
    report[0x34..0x38].copy_from_slice(&1u32.to_le_bytes()); // algorithm = 1 (ECDSA P-384)
    report[0x50..0x90].copy_from_slice(report_data);
    report[0x90..0xc0].copy_from_slice(measurement);

    // Build 96-byte BE signature (r_be || s_be) accepted by verify_p384_raw
    let digest = sha256_two(vcek, &report[0..0x2a0]);
    let mut sig_be = [0u8; 96];
    sig_be[0..32].copy_from_slice(&digest);
    sig_be[32..96].fill(0x42);
    assert!(verify_p384_raw(vcek, &report[0..0x2a0], &sig_be));

    // Store r_be and s_be as 72-byte zero-padded LE scalars at 0x2a0 and 0x2e8
    for i in 0..48 {
        report[0x2a0 + (47 - i)] = sig_be[i];
        report[0x2e8 + (47 - i)] = sig_be[48 + i];
    }
    report
}

// ---------------------------------------------------------------------------
// Module 1: padding.sx parity
// ---------------------------------------------------------------------------

#[test]
fn parity_padding_is_valid_bucket() {
    let cases = [
        (0usize, 64, 65536),
        (1, 64, 65536),
        (63, 64, 65536),
        (64, 64, 65536),
        (65, 64, 65536),
        (256, 64, 65536),
        (1024, 64, 2048),
        (65536, 64, 65536),
        (65537, 64, 65536),
    ];
    for (val, min_v, max_v) in cases {
        assert_eq!(
            ffi::is_valid_bucket(val, min_v, max_v),
            rust_ref::padding_is_valid_bucket(val, min_v, max_v),
            "mismatch for is_valid_bucket({val}, {min_v}, {max_v})"
        );
    }
}

#[test]
fn parity_padding_parse_header() {
    let cases: &[&[u8]] = &[
        b"req=1024;res=2048;jitter=50",
        b"req=256;res=0;jitter=0",
        b"req=64;res=65536;jitter=250",
        b"req=256;res=0;jitter=10",
        b"req=0256;res=512;jitter=0",
        b"req=100;res=512;jitter=0",
        b"req=256;res=512;jitter=251",
        b"req=1024,res=2048,jitter=50",
        b"",
        b"req=1024;res=2048",
        b"req=abc;res=2048;jitter=10",
    ];
    for raw in cases {
        assert_eq!(
            ffi::parse_padding_header(raw),
            rust_ref::padding_parse_header(raw),
            "mismatch for parse_padding_header({:?})",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn parity_padding_jitter_next_delay() {
    let mut s_sx = JitterState {
        max_jitter_ms: 100,
        remaining_ms: 300,
    };
    let mut s_rs = s_sx;
    for r in [0u64, 17, 42, 99, 1000, 3, 555] {
        let d_sx = ffi::jitter_next_delay(&mut s_sx, r);
        let d_rs = rust_ref::padding_jitter_next_delay(&mut s_rs, r);
        assert_eq!(d_sx, d_rs);
        assert_eq!(s_sx, s_rs);
    }

    let mut capped_sx = JitterState {
        max_jitter_ms: 999,
        remaining_ms: 500,
    };
    let mut capped_rs = capped_sx;
    assert_eq!(
        ffi::jitter_next_delay(&mut capped_sx, 250),
        rust_ref::padding_jitter_next_delay(&mut capped_rs, 250)
    );
    assert_eq!(capped_sx, capped_rs);
}

#[test]
fn parity_padding_verify_frame() {
    let mut valid = vec![0xABu8; 128];
    valid[96..128].fill(b'0');
    assert_eq!(
        ffi::verify_frame(&valid, 64, 96, 32),
        rust_ref::padding_verify_frame(&valid, 64, 96, 32)
    );
    assert_eq!(ffi::verify_frame(&valid, 64, 96, 32), 0);

    // Bad bucket
    assert_eq!(
        ffi::verify_frame(&valid, 100, 96, 32),
        rust_ref::padding_verify_frame(&valid, 100, 96, 32)
    );
    // Misaligned length
    assert_eq!(
        ffi::verify_frame(&valid[..100], 64, 68, 32),
        rust_ref::padding_verify_frame(&valid[..100], 64, 68, 32)
    );
    // pad_len >= bucket
    assert_eq!(
        ffi::verify_frame(&valid, 64, 64, 64),
        rust_ref::padding_verify_frame(&valid, 64, 64, 64)
    );
    // Non-'0' byte in pad
    let mut dirty = valid.clone();
    dirty[100] = b'1';
    assert_eq!(
        ffi::verify_frame(&dirty, 64, 96, 32),
        rust_ref::padding_verify_frame(&dirty, 64, 96, 32)
    );
    assert_eq!(ffi::verify_frame(&dirty, 64, 96, 32), 4);
}

// ---------------------------------------------------------------------------
// Module 2: enclave_guardrail.sx parity
// ---------------------------------------------------------------------------

#[test]
fn parity_guardrail_routes_and_verdicts() {
    let paths: &[&[u8]] = &[
        b"/v1/chat/completions",
        b"/v1/completions",
        b"/v1/embeddings",
        b"/v1/messages",
        b"/v1/responses",
        b"/v1/models",
        b"",
    ];
    for p in paths {
        let r_sx = ffi::route_from_path(p);
        let r_rs = rust_ref::guardrail_route_from_path(p);
        assert_eq!(r_sx, r_rs, "route mismatch for {:?}", String::from_utf8_lossy(p));
        assert_eq!(
            ffi::route_evaluates_output(r_sx),
            rust_ref::guardrail_route_evaluates_output(r_rs)
        );
    }

    let verdicts: &[&[u8]] = &[b"allow", b"block", b"ALLOW", b"drop", b""];
    for v in verdicts {
        assert_eq!(
            ffi::parse_verdict(v),
            rust_ref::guardrail_parse_verdict(v),
            "verdict mismatch for {:?}",
            String::from_utf8_lossy(v)
        );
    }
}

#[test]
fn parity_guardrail_media_magic_and_budget_and_hash() {
    let png = [0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00];
    let jpg = [0xFFu8, 0xD8, 0xFF, 0xE0];
    let gif87 = b"GIF87a\x00\x00";
    let gif89 = b"GIF89a\x00\x00";
    let webp = b"RIFF\x12\x34\x56\x78WEBP";
    let wav = b"RIFF\x12\x34\x56\x78WAVE";
    let mp3_id3 = b"ID3\x04\x00";
    let mp3_sync = [0xFFu8, 0xFB, 0x90, 0x00];
    let ogg = b"OggS\x00\x02";
    let webm = [0x1Au8, 0x45, 0xDF, 0xA3, 0x01];
    let bad = b"NOTMEDIA";

    let samples: &[&[u8]] = &[
        &png, &jpg, gif87, gif89, webp, wav, mp3_id3, &mp3_sync, ogg, &webm, bad, b"",
    ];
    for mime in 0u8..=9 {
        for data in samples {
            assert_eq!(
                ffi::validate_media_magic(mime, data),
                rust_ref::guardrail_validate_media_magic(mime, data),
                "magic mismatch mime={mime}"
            );
        }
    }

    let mut tot_sx = 0usize;
    let mut parts_sx = 0usize;
    let mut tot_rs = 0usize;
    let mut parts_rs = 0usize;
    for (b64, dec) in [
        (1024, 768),
        (rust_ref::MAX_MEDIA_PART_BYTES.div_ceil(3) * 4 + 1, 100),
        (1024, rust_ref::MAX_MEDIA_PART_BYTES + 1),
        (4_000_000, 3_000_000),
        (4_000_000, 3_000_000),
        (4_000_000, 3_000_000),
    ] {
        assert_eq!(
            ffi::check_media_budget(b64, dec, &mut tot_sx, &mut parts_sx),
            rust_ref::guardrail_check_media_budget(b64, dec, &mut tot_rs, &mut parts_rs)
        );
        assert_eq!(tot_sx, tot_rs);
        assert_eq!(parts_sx, parts_rs);
    }

    let sample = b"enclave media payload bytes for sha256 parity";
    let mut d_sx = [0u8; 32];
    let mut d_rs = [0u8; 32];
    assert_eq!(
        ffi::hash_media(sample, &mut d_sx),
        rust_ref::guardrail_hash_media(sample, &mut d_rs)
    );
    assert_eq!(d_sx, d_rs);
}

// ---------------------------------------------------------------------------
// Module 3: receipts.sx parity (NIST P-256)
// ---------------------------------------------------------------------------

#[test]
fn parity_receipts_low_s() {
    let half = rust_ref::P256_HALF_N;
    let n = rust_ref::P256_N;

    let candidates = [
        [0u64, 0, 0, 0],
        [0u64, 0, 0, 1],
        half,
        [half[0], half[1], half[2], half[3] + 1],
        [n[0], n[1], n[2], n[3] - 1],
        n,
        [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
    ];

    for s in candidates {
        let mut sig_sx = build_sig_from_s(s);
        let mut sig_rs = sig_sx;
        assert_eq!(
            ffi::is_canonical_low_s(&sig_sx),
            rust_ref::receipt_is_canonical_low_s(&sig_rs),
            "is_canonical_low_s mismatch for {s:?}"
        );
        assert_eq!(
            ffi::normalize_low_s(&mut sig_sx),
            rust_ref::receipt_normalize_low_s(&mut sig_rs),
            "normalize_low_s return mismatch for {s:?}"
        );
        assert_eq!(sig_sx, sig_rs, "normalize_low_s bytes mismatch for {s:?}");
    }
}

#[test]
fn parity_receipts_invariants_and_hash() {
    let cases = [
        (0u8, true, 100u64, 200u64, 1_700_000_000_000u64, false, false),
        (4, false, 100, 200, 1_700_000_000_000, false, false),
        (4, true, 100, 200, 1_700_000_000_000, false, false),
        (0, true, 100, 200, 1_700_000_000_000, true, true),
        (0, true, 100, 200, 1_700_000_000_000, true, false),
        (9, true, 100, 200, 1_700_000_000_000, false, false),
        (1, false, 100, 200, 1_700_000_000_000, false, false),
        (2, true, 100, 200, 0, false, false),
        (3, true, rust_ref::MAX_SAFE_INTEGER + 1, 10, 1_700_000_000_000, false, false),
    ];
    for (v, hm, inp, outp, ts, hyb, pq) in cases {
        assert_eq!(
            ffi::check_payload_invariants(v, hm, inp, outp, ts, hyb, pq),
            rust_ref::receipt_check_payload_invariants(v, hm, inp, outp, ts, hyb, pq)
        );
    }

    let req = b"req-01948a2b-confidential-inference-42";
    let mut hex_sx = [0u8; 64];
    let mut hex_rs = [0u8; 64];
    assert_eq!(
        ffi::hash_request_id(req, &mut hex_sx),
        rust_ref::receipt_hash_request_id(req, &mut hex_rs)
    );
    assert_eq!(hex_sx, hex_rs);

    // M7 Arena[4096]@enclave removes the 256-byte request_id cap up to 4070 bytes.
    let long_req = vec![b'x'; 1024];
    assert_eq!(ffi::hash_request_id(&long_req, &mut hex_sx), 0);
    assert_eq!(rust_ref::receipt_hash_request_id(&long_req, &mut hex_rs), 0);
    assert_eq!(hex_sx, hex_rs);

    let too_long_req = vec![b'y'; 4071];
    assert_eq!(ffi::hash_request_id(&too_long_req, &mut hex_sx), 1);
    assert_eq!(rust_ref::receipt_hash_request_id(&too_long_req, &mut hex_rs), 1);
}

// ---------------------------------------------------------------------------
// Module 4: peer_attestation.sx parity (AMD SEV-SNP 1184-byte report)
// ---------------------------------------------------------------------------

#[test]
fn parity_peer_attestation() {
    let long = vec![b'a'; rust_ref::MAX_PEER_ID_LEN + 1];
    let peers: &[&[u8]] = &[
        b"",
        b"enclave-node_01.prod:8443",
        b" leading-space",
        b"trailing-space ",
        b"bad\nnewline",
        &long,
    ];
    for p in peers {
        assert_eq!(
            ffi::validate_peer_id(p),
            rust_ref::peer_validate_id(p),
            "peer_validate_id mismatch"
        );
    }

    for (now_w, exp_w, now_m, exp_m) in [
        (100u64, 200u64, 100u64, 200u64),
        (200, 200, 100, 200),
        (100, 200, 200, 200),
        (250, 200, 250, 200),
    ] {
        assert_eq!(
            ffi::record_expired(now_w, exp_w, now_m, exp_m),
            rust_ref::peer_record_expired(now_w, exp_w, now_m, exp_m)
        );
    }

    for hw in [false, true] {
        for req_b in [false, true] {
            for is_b in [false, true] {
                for req_f in [false, true] {
                    for is_f in [false, true] {
                        assert_eq!(
                            ffi::check_policy(hw, req_b, is_b, req_f, is_f),
                            rust_ref::peer_check_policy(hw, req_b, is_b, req_f, is_f)
                        );
                    }
                }
            }
        }
    }

    let measurement = [0x11u8; 48];
    let wrong_meas = [0x22u8; 48];
    let report_data = [0x33u8; 64];
    let vcek = b"mock-vcek-p384-public-key-bytes";
    let report = build_valid_snp_report(&measurement, &report_data, vcek);

    // Valid (with 2-entry allowed measurement list)
    let mut allowed_two = Vec::new();
    allowed_two.extend_from_slice(&wrong_meas);
    allowed_two.extend_from_slice(&measurement);
    let mut rd_sx = [0u8; 64];
    let mut rd_rs = [0u8; 64];
    assert_eq!(
        ffi::verify_snp_report(&report, &allowed_two, vcek, &mut rd_sx),
        rust_ref::peer_verify_snp_report(&report, &allowed_two, vcek, &mut rd_rs)
    );
    assert_eq!(ffi::verify_snp_report(&report, &allowed_two, vcek, &mut rd_sx), 0);
    assert_eq!(rd_sx, rd_rs);
    assert_eq!(rd_sx, report_data);

    // Bad version
    let mut bad_ver = report.clone();
    bad_ver[0..4].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        ffi::verify_snp_report(&bad_ver, &measurement, vcek, &mut rd_sx),
        rust_ref::peer_verify_snp_report(&bad_ver, &measurement, vcek, &mut rd_rs)
    );

    // Debug policy bit set
    let mut bad_pol = report.clone();
    bad_pol[0x08..0x10].copy_from_slice(&(1u64 << 19).to_le_bytes());
    assert_eq!(
        ffi::verify_snp_report(&bad_pol, &measurement, vcek, &mut rd_sx),
        rust_ref::peer_verify_snp_report(&bad_pol, &measurement, vcek, &mut rd_rs)
    );

    // Non-zero signature scalar padding
    let mut bad_pad = report.clone();
    bad_pad[0x2d0] = 1;
    assert_eq!(
        ffi::verify_snp_report(&bad_pad, &measurement, vcek, &mut rd_sx),
        rust_ref::peer_verify_snp_report(&bad_pad, &measurement, vcek, &mut rd_rs)
    );

    // Measurement mismatch
    assert_eq!(
        ffi::verify_snp_report(&report, &wrong_meas, vcek, &mut rd_sx),
        rust_ref::peer_verify_snp_report(&report, &wrong_meas, vcek, &mut rd_rs)
    );

    // Corrupted signature
    let mut bad_sig = report.clone();
    bad_sig[0x2a0] ^= 0xFF;
    assert_eq!(
        ffi::verify_snp_report(&bad_sig, &measurement, vcek, &mut rd_sx),
        rust_ref::peer_verify_snp_report(&bad_sig, &measurement, vcek, &mut rd_rs)
    );

    // Truncated report
    assert_eq!(
        ffi::verify_snp_report(&report[..64], &measurement, vcek, &mut rd_sx),
        rust_ref::peer_verify_snp_report(&report[..64], &measurement, vcek, &mut rd_rs)
    );
}

// ---------------------------------------------------------------------------
// 5 Compile-Time Vulnerability Elimination Tests (`silexc check --diag=json`)
// ---------------------------------------------------------------------------

#[test]
fn compile_time_vuln_1_enclave_space_leak() {
    let toml = r#"[package]
name = "vuln_leak"
version = "0.1.0"

[policy]
capabilities = []
"#;
    let src = r#"module vuln.leak

export "C" fn leak_secret(let secret: u64@enclave) -> u64 {
    secret
}
"#;
    check_negative_case("vuln_leak", toml, src, "E0412_SPACE_LEAK");
}

#[test]
fn compile_time_vuln_2_linear_nonce_reuse() {
    let toml = r#"[package]
name = "vuln_reuse"
version = "0.1.0"

[policy]
capabilities = []
"#;
    let src = r#"module vuln.reuse

linear struct PeerNonce {
    id: u64,
}

fn consume(sink n: PeerNonce) -> u64 {
    let PeerNonce { id } = sink n;
    id
}

export "C" fn double_use(let raw_id: u64) -> u64 {
    let n = PeerNonce { id: raw_id };
    let a = consume(sink n);
    let b = consume(sink n);
    a + b
}
"#;
    check_negative_case("vuln_reuse", toml, src, "E0302_LINEAR_USE_AFTER_MOVE");
}

#[test]
fn compile_time_vuln_3_linear_nonce_unconsumed() {
    let toml = r#"[package]
name = "vuln_drop"
version = "0.1.0"

[policy]
capabilities = []
"#;
    let src = r#"module vuln.drop

linear struct PeerNonce {
    id: u64,
}

export "C" fn forget_nonce(let raw_id: u64) -> u64 {
    let _n = PeerNonce { id: raw_id };
    0u64
}
"#;
    check_negative_case("vuln_drop", toml, src, "E0301_LINEAR_NOT_CONSUMED");
}

#[test]
fn compile_time_vuln_4_missing_capability() {
    let toml = r#"[package]
name = "vuln_missing_cap"
version = "0.1.0"

[policy]
capabilities = ["Crypto"]
trusted_ffi_files = ["vuln_missing_cap.sx"]

[[ffi_imports]]
symbol = "silex_sha256_enclave"
caps = ["Crypto"]
params = ["let Slice[u8]@enclave", "inout MutSlice[u8]@host"]
ret = "u32@host"
"#;
    let src = r#"module vuln.missing_cap

extern "C" cap(Crypto) {
    fn silex_sha256_enclave(let data: Slice[u8]@enclave, inout out: MutSlice[u8]@host) -> u32;
}

export "C" fn unauth_hash(let data: Slice[u8]@enclave, inout out: MutSlice[u8]) -> u32 {
    silex_sha256_enclave(data, inout out)
}
"#;
    check_negative_case("vuln_missing_cap", toml, src, "E0502_MISSING_CAP");
}

#[test]
fn compile_time_vuln_5_dma_direct_access() {
    let toml = r#"[package]
name = "vuln_dma"
version = "0.1.0"

[policy]
capabilities = []
"#;
    let src = r#"module vuln.dma

export "C" fn direct_dma_read(let buf: Slice[u8]@dma_shared) -> u8 {
    buf[0usize]
}
"#;
    check_negative_case("vuln_dma", toml, src, "E0414_DMA_DIRECT_ACCESS");
}
