//! Milestone 5 — Phase 0 Exit Integration Suite.
//!
//! Verifies all four realistic Phase 0 fixture programs with `silexc check --diag=json`,
//! asserts check latency `< 200ms`, validates negative soundness diagnostics against exact
//! `E0xxx` error codes, and provides an ignored native execution harness for M4 `silexc build`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn silexc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_silexc"))
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn fixture_path(rel: &str) -> PathBuf {
    workspace_root().join("tests").join("fixtures").join("phase0").join(rel)
}

fn run_silexc(args: &[&str]) -> Output {
    Command::new(silexc_bin())
        .args(args)
        .output()
        .expect("failed to execute silexc")
}

fn make_temp_dir(label: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "silex_phase0_exit_{label}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Minimal structural check that `s` is a valid JSON object matching our diagnostic schema.
fn assert_valid_diag_json(stdout: &str) {
    let trimmed = stdout.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "expected JSON object from --diag=json, got:\n{stdout}"
    );
    assert!(
        trimmed.contains("\"schema_version\": 1") || trimmed.contains("\"schema_version\":1"),
        "missing schema_version in JSON output:\n{stdout}"
    );
    assert!(
        trimmed.contains("\"diagnostics\""),
        "missing diagnostics array in JSON output:\n{stdout}"
    );

    // Verify balanced braces and brackets outside strings.
    let mut braces: i32 = 0;
    let mut brackets: i32 = 0;
    let mut in_str = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => braces += 1,
            '}' => braces -= 1,
            '[' => brackets += 1,
            ']' => brackets -= 1,
            _ => {}
        }
        assert!(braces >= 0 && brackets >= 0, "unbalanced JSON:\n{stdout}");
    }
    assert!(!in_str && braces == 0 && brackets == 0, "unclosed JSON:\n{stdout}");
}

fn check_negative_case(name: &str, manifest: &str, source: &str, expected_code: &str) {
    let dir = make_temp_dir(name);
    let sx_path = dir.join(format!("{name}.sx"));
    fs::write(dir.join("silex.toml"), manifest).expect("write silex.toml");
    fs::write(&sx_path, source).expect("write .sx");

    let out = run_silexc(&["check", sx_path.to_str().unwrap(), "--diag=json"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    let _ = fs::remove_dir_all(&dir);

    assert!(
        !out.status.success(),
        "case `{name}` unexpectedly passed silexc check\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_valid_diag_json(&stdout);
    let needle = format!("\"code\": \"{expected_code}\"");
    let needle_compact = format!("\"code\":\"{expected_code}\"");
    assert!(
        stdout.contains(&needle) || stdout.contains(&needle_compact),
        "case `{name}` expected error code `{expected_code}`, got:\n{stdout}"
    );
}

#[test]
fn valid_phase0_fixtures_pass_check_under_200ms() {
    let fixtures = [
        "low_s/low_s.sx",
        "linear_nonce/linear_nonce.sx",
        "enclave_non_leakage/enclave_non_leakage.sx",
        "canonical_json/canonical_json.sx",
    ];

    for rel in fixtures {
        let path = fixture_path(rel);
        assert!(path.is_file(), "fixture missing: {}", path.display());

        let start = Instant::now();
        let out = run_silexc(&["check", path.to_str().unwrap(), "--diag=json"]);
        let elapsed = start.elapsed();

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);

        assert!(
            out.status.success(),
            "fixture `{rel}` failed check ({elapsed:?})\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_valid_diag_json(&stdout);
        assert!(
            stdout.contains("\"error_count\": 0") || stdout.contains("\"error_count\":0"),
            "fixture `{rel}` reported errors:\n{stdout}"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "fixture `{rel}` took {elapsed:?} (limit: 200ms)"
        );
    }
}

#[test]
fn negative_linear_nonce_cases() {
    let manifest = r#"[package]
name = "neg_linear"
version = "0.1.0"

[policy]
capabilities = []
trusted_ffi_files = []
"#;

    // 1. Double-use after move (E0302_LINEAR_USE_AFTER_MOVE)
    check_negative_case(
        "linear_double_use",
        manifest,
        r"module neg.nonce
linear struct PeerNonce { id: u64 }
fn admit_nonce(sink n: PeerNonce) -> u64 {
    let PeerNonce { id } = sink n;
    id
}
fn bad(sink n: PeerNonce) -> u64 {
    let a = admit_nonce(sink n);
    let b = admit_nonce(sink n);
    a + b
}
",
        "E0302_LINEAR_USE_AFTER_MOVE",
    );

    // 2. Dropped / unconsumed PeerNonce (E0301_LINEAR_NOT_CONSUMED)
    check_negative_case(
        "linear_dropped",
        manifest,
        r"module neg.nonce
linear struct PeerNonce { id: u64 }
fn bad(sink n: PeerNonce) -> u64 {
    0u64
}
",
        "E0301_LINEAR_NOT_CONSUMED",
    );

    // 3. Branch mismatch consuming PeerNonce in only one arm (E0304_LINEAR_BRANCH_MISMATCH)
    check_negative_case(
        "linear_branch_mismatch",
        manifest,
        r"module neg.nonce
linear struct PeerNonce { id: u64 }
fn admit_nonce(sink n: PeerNonce) -> u64 {
    let PeerNonce { id } = sink n;
    id
}
fn bad(sink n: PeerNonce, copy flag: bool) -> u64 {
    if flag {
        admit_nonce(sink n);
    }
    0u64
}
",
        "E0304_LINEAR_BRANCH_MISMATCH",
    );

    // 4. In-flight linear temporary dropped on `?` early return (E0301_LINEAR_NOT_CONSUMED)
    check_negative_case(
        "linear_pending_try_drop",
        manifest,
        r"module neg.nonce
linear struct PeerNonce { id: u64 }
fn admit_with_byte(sink n: PeerNonce, copy b: u8) -> u64 {
    let PeerNonce { id } = sink n;
    id + (b as u64)
}
fn bad(sink n: PeerNonce, let opt: Option[u8]) -> Option[u64] {
    Option::Some(admit_with_byte(sink n, opt?))
}
",
        "E0301_LINEAR_NOT_CONSUMED",
    );
}

#[test]
fn negative_enclave_non_leakage_cases() {
    let base_manifest = r#"[package]
name = "neg_enclave"
version = "0.1.0"

[policy]
capabilities = ["Crypto", "Declassify"]
trusted_ffi_files = ["enclave_missing_cap.sx"]

[[ffi_imports]]
symbol = "sha256_enclave"
caps = ["Crypto"]
params = ["let Slice[u8]@enclave", "inout MutSlice[u8]@host"]
ret = "u32@host"
"#;

    // 1. Returning @enclave directly as @host (E0412_SPACE_LEAK)
    check_negative_case(
        "enclave_return_host",
        base_manifest,
        r"module neg.enclave
fn bad(let secret: u64@enclave) -> u64 {
    secret
}
",
        "E0412_SPACE_LEAK",
    );

    // 2. Copying @enclave to @dma_shared via copy_to_dma (E0412_SPACE_LEAK)
    check_negative_case(
        "enclave_copy_to_dma",
        base_manifest,
        r"module neg.enclave
fn bad(let secret: Slice[u8]@enclave, inout dma: MutSlice[u8]@dma_shared) {
    copy_to_dma(secret, inout dma);
}
",
        "E0412_SPACE_LEAK",
    );

    // 3. Calling sha256_enclave without cap Crypto (E0502_MISSING_CAP)
    check_negative_case(
        "enclave_missing_cap",
        base_manifest,
        r#"module neg.enclave
extern "C" cap(Crypto) {
    fn sha256_enclave(let secret: Slice[u8]@enclave, inout out: MutSlice[u8]@host) -> u32;
}
export "C" fn bad(let secret: Slice[u8]@enclave, inout out: MutSlice[u8]) -> u32 {
    sha256_enclave(secret, inout out)
}
"#,
        "E0502_MISSING_CAP",
    );

    // 4. Secret-indexed write into @host array (E0412_SPACE_LEAK)
    check_negative_case(
        "enclave_secret_index_write",
        base_manifest,
        r"module neg.enclave
fn bad(inout table: [u8; 16], let secret_idx: usize@enclave) {
    table[secret_idx] = 1u8;
}
",
        "E0412_SPACE_LEAK",
    );
}

#[test]
fn test_phase0_native_execution_low_s_and_json() {
    let out_dir = make_temp_dir("native_exec");

    let low_s_sx = fixture_path("low_s/low_s.sx");
    let json_sx = fixture_path("canonical_json/canonical_json.sx");
    let enclave_sx = fixture_path("enclave_non_leakage/enclave_non_leakage.sx");

    for sx in [&low_s_sx, &json_sx, &enclave_sx] {
        let out = run_silexc(&[
            "build",
            sx.to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--emit=obj,lib,header,caps",
        ]);
        assert!(
            out.status.success(),
            "silexc build failed for {}\nstdout:\n{}\nstderr:\n{}",
            sx.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    // Verify .caps.json for enclave_non_leakage.sx lists Crypto.
    let caps_path = out_dir.join("enclave_non_leakage.caps.json");
    let caps_json = fs::read_to_string(&caps_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", caps_path.display()));
    assert!(
        caps_json.contains("Crypto"),
        "expected Crypto in {}:\n{caps_json}",
        caps_path.display()
    );

    let harness_c = out_dir.join("harness.c");
    let harness_bin = out_dir.join("harness");
    fs::write(
        &harness_c,
        r#"#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern bool is_low_s(const uint8_t* ptr, size_t len);
extern bool normalize_low_s(uint8_t* ptr, size_t len);
extern uint32_t validate_canonical_json(const uint8_t* ptr, size_t len);

static void test_low_s(void) {
    /* Low-S value: 1 */
    uint8_t one[32] = {0};
    one[31] = 1;
    assert(is_low_s(one, 32) == true);

    /* Exact N/2 boundary */
    uint8_t half_n[32] = {
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D,
        0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0
    };
    assert(is_low_s(half_n, 32) == true);
    uint8_t half_copy[32];
    memcpy(half_copy, half_n, 32);
    assert(normalize_low_s(half_copy, 32) == true);
    assert(memcmp(half_copy, half_n, 32) == 0);

    /* N/2 + 1 (high-S) normalizes to N - (N/2 + 1) == N/2 */
    uint8_t high_s[32];
    memcpy(high_s, half_n, 32);
    high_s[31] = 0xA1;
    assert(is_low_s(high_s, 32) == false);
    assert(normalize_low_s(high_s, 32) == true);
    assert(memcmp(high_s, half_n, 32) == 0);

    /* Zero rejected */
    uint8_t zero[32] = {0};
    assert(is_low_s(zero, 32) == false);
    assert(normalize_low_s(zero, 32) == false);

    /* Wrong length rejected */
    assert(is_low_s(one, 31) == false);
    assert(normalize_low_s(one, 31) == false);
}

static void test_json(void) {
    const char* flat = "{\"a\":1,\"b\":true,\"c\":null,\"d\":[1,-2.5e+3,\"hi\\n\"]}";
    assert(validate_canonical_json((const uint8_t*)flat, strlen(flat)) == 0);

    /* Valid nested depth 10 */
    const char* nested10 = "[[[[[[[[[[1]]]]]]]]]]";
    assert(validate_canonical_json((const uint8_t*)nested10, strlen(nested10)) == 0);

    /* Depth 65 rejected (code 3) */
    uint8_t depth65[131];
    memset(depth65, '[', 65);
    depth65[65] = '0';
    memset(depth65 + 66, ']', 65);
    assert(validate_canonical_json(depth65, 131) != 0);

    /* Invalid syntax rejected */
    const char* bad = "{\"a\":}";
    assert(validate_canonical_json((const uint8_t*)bad, strlen(bad)) != 0);

    /* Trailing garbage rejected */
    const char* trailing = "{}junk";
    assert(validate_canonical_json((const uint8_t*)trailing, strlen(trailing)) != 0);
}

int main(void) {
    test_low_s();
    test_json();
    puts("phase0 native execution OK");
    return 0;
}
"#,
    )
    .expect("write harness.c");

    let cc_out = Command::new("cc")
        .args([
            "-std=c99",
            "-Wall",
            "-Werror",
            harness_c.to_str().unwrap(),
            out_dir.join("liblow_s.a").to_str().unwrap(),
            out_dir.join("libcanonical_json.a").to_str().unwrap(),
            "-o",
            harness_bin.to_str().unwrap(),
        ])
        .output()
        .expect("run cc");
    assert!(
        cc_out.status.success(),
        "cc failed:\n{}",
        String::from_utf8_lossy(&cc_out.stderr)
    );

    let run_out = Command::new(&harness_bin).output().expect("run harness");
    let _ = fs::remove_dir_all(&out_dir);
    assert!(
        run_out.status.success(),
        "harness failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}
