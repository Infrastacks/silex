#![forbid(unsafe_code)]
// This gate uses only a part of the shared gate, seed and evidence helpers.
#![allow(dead_code)]
//! Replay any lane with `SILEX_SIM_SEED` (decimal or hexadecimal).
//! Lane 1 covers the `@enclave` hashes, HKDF and AES-128-GCM of M152, lane 2 the
//! SEV-SNP certificate table verifiers of M153, and lane 3 the strict TLS client
//! and the server peer accessors of M154. Each lane compares seeded input with a
//! separate model, and must kill every named source mutant with one typed
//! failure. The other modules calibrate the stack budget, hold the stack ceilings
//! and pin the release. The tests are independent and run in no fixed order.
//!
//! OpenSSL 3 makes the synthetic digests, messages and certificates. No test uses
//! AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware, and no test runs a certificate
//! chain verifier inside a guest image.
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[path = "common/wasi.rs"]
mod wasi;

use std::{
    fs,
    io::{Read, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

const X86: &str = "x86_64-unknown-none-elf";
const MODES: [&str; 2] = ["--dev", "--release"];
const DEFAULT_SEED: u64 = 0x511e_7220;
const GATE: &str = "m155_v220_fuzz_gate";
include!("common/fuzz_gate.rs");
const STD_HASH: &str = include_str!("../std/crypto/hash.sx");
const STD_HKDF: &str = include_str!("../std/crypto/hkdf.sx");
const STD_AEAD: &str = include_str!("../std/crypto/aead.sx");
const STD_TLS: &str = include_str!("../std/tls.sx");

/// The OpenSSL 3 command. The macOS system tool is `LibreSSL`.
fn openssl_bin() -> &'static str {
    static BIN: std::sync::LazyLock<&str> = std::sync::LazyLock::new(|| {
        let brew = [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        ];
        let found = brew.into_iter().find(|p| std::path::Path::new(p).is_file());
        let bin = found.unwrap_or("openssl");
        let out = Command::new(bin).arg("version").output().unwrap();
        assert!(out.stdout.starts_with(b"OpenSSL 3."), "{bin}");
        bin
    });
    *BIN
}

/// One variant for each assertion that can kill a mutant.
#[derive(Debug, PartialEq, Eq)]
enum MutantFail {
    /// The call returned `got` and not the verdict of the model.
    Verdict {
        mode: &'static str,
        case: String,
        got: u32,
    },
    /// The probe could not do its own work, so the case tests nothing. No defect
    /// can expect this result, so it always fails the gate.
    Harness {
        mode: &'static str,
        case: String,
        code: u32,
    },
    /// The verdict is correct, but an output buffer has other bytes.
    Output { mode: &'static str, case: String },
    /// The call read a buffer whose length it must refuse.
    Overread { mode: &'static str, case: String },
    /// The call trapped on input that it must refuse with a result.
    Trap { mode: &'static str, case: String },
    /// A path to the return keeps this local secret of `size` bytes.
    LocalWipe {
        function: String,
        local: &'static str,
        size: u64,
    },
    /// A path that refuses the call leaves this output buffer as it was.
    BufferWipe {
        function: String,
        buffer: &'static str,
    },
    /// A path reaches `call` without a branch on a successful check.
    Unchecked { call: String },
    /// The result of `call` does not decide the result of its caller.
    Ignored { call: String },
}

const RUNTIME_LANES: &[&str] = &["--dev", "--release"];
const IR_LANES: &[&str] = &["the host", "x86_64-unknown-none-elf"];
type InventoryEntry = (&'static str, &'static [&'static str]);
/// The group, its exact lanes, and every pinned `(mutant, cases)` entry.
/// Replacing a case, dropping a mutant, or altering a lane fails the gate.
const INVENTORY: [(&str, &[&str], &[InventoryEntry]); 8] = [
    (
        "M155-01",
        RUNTIME_LANES,
        &[
            ("SHA-256: counter wraps", &["SHA-256: two bytes for one"]),
            (
                "SHA-256: no length check",
                &["SHA-256: first rejected byte"],
            ),
            (
                "SHA-256: padding charged to the counter",
                &["SHA-256: largest message"],
            ),
            (
                "SHA-256: stale block after the first padding block",
                &["SHA-256: stream of 63"],
            ),
            (
                "SHA-256: state over the limit not checked",
                &["SHA-256: state over the limit"],
            ),
            ("SHA-256: wipe keeps `block`", &["SHA-256: wiped state"]),
            ("SHA-256: wipe keeps `h`", &["SHA-256: wiped state"]),
            ("SHA-256: wipe keeps `size`", &["SHA-256: wiped state"]),
            ("SHA-384: counter wraps", &["SHA-384: two bytes for one"]),
            (
                "SHA-384: no length check",
                &["SHA-384: first rejected byte"],
            ),
            (
                "SHA-384: padding charged to the counter",
                &["SHA-384: largest message"],
            ),
            (
                "SHA-384: stale block after the first padding block",
                &["SHA-384: stream of 127"],
            ),
            ("SHA-384: wipe keeps `block`", &["SHA-384: wiped state"]),
            ("SHA-384: wipe keeps `h`", &["SHA-384: wiped state"]),
            ("SHA-384: wipe keeps `size`", &["SHA-384: wiped state"]),
            ("SHA-512: counter wraps", &["SHA-512: two bytes for one"]),
            (
                "SHA-512: no length check",
                &["SHA-512: first rejected byte"],
            ),
            (
                "SHA-512: padding charged to the counter",
                &["SHA-512: largest message"],
            ),
            (
                "SHA-512: stale block after the first padding block",
                &["SHA-512: stream of 127"],
            ),
            ("SHA-512: wipe keeps `block`", &["SHA-512: wiped state"]),
            ("SHA-512: wipe keeps `h`", &["SHA-512: wiped state"]),
            ("SHA-512: wipe keeps `size`", &["SHA-512: wiped state"]),
        ],
    ),
    (
        "M155-02",
        IR_LANES,
        &[
            ("sha256_enclave keeps `st`", &["LLVM IR"]),
            ("sha256_enclave_finalize keeps `bits`", &["LLVM IR"]),
            ("sha256_enclave_finalize keeps `st`", &["LLVM IR"]),
            ("sha256_enclave_finalize keeps `word`", &["LLVM IR"]),
            ("sha384_enclave keeps `st`", &["LLVM IR"]),
            ("sha384_enclave_finalize keeps `bits`", &["LLVM IR"]),
            ("sha384_enclave_finalize keeps `st`", &["LLVM IR"]),
            ("sha384_enclave_finalize keeps `word`", &["LLVM IR"]),
            ("sha512_enclave keeps `st`", &["LLVM IR"]),
            ("sha512_enclave_finalize keeps `bits`", &["LLVM IR"]),
            ("sha512_enclave_finalize keeps `st`", &["LLVM IR"]),
            ("sha512_enclave_finalize keeps `word`", &["LLVM IR"]),
        ],
    ),
    (
        "M155-03",
        RUNTIME_LANES,
        &[
            (
                "expand256 ignores a MAC failure",
                &["SHA-256: late MAC failure"],
            ),
            (
                "expand256 keeps the output after a MAC failure",
                &["SHA-256: late MAC failure"],
            ),
            (
                "expand256 keeps the output after a refusal",
                &["SHA-256: short PRK"],
            ),
            (
                "expand256 without hkdf_expand_work_ok",
                &["SHA-256: info over the budget"],
            ),
            (
                "expand384 ignores a MAC failure",
                &["SHA-384: late MAC failure"],
            ),
            (
                "expand384 keeps the output after a MAC failure",
                &["SHA-384: late MAC failure"],
            ),
            (
                "expand384 keeps the output after a refusal",
                &["SHA-384: short PRK"],
            ),
            (
                "expand384 without hkdf_expand_work_ok",
                &["SHA-384: info over the budget"],
            ),
            (
                "hkdf_expand_work_ok: `ok = first <= budget` off by one",
                &["SHA-256: one block, over budget"],
            ),
            (
                "hkdf_expand_work_ok: `ok = repeats <= (budget - first) / later` off by one",
                &["SHA-384: 255 blocks, over budget"],
            ),
            (
                "hkdf_sha256_input_ok: `key_len <= HKDF_MAX_INPUT_BYTES` off by one",
                &["SHA-256: key limit + 1"],
            ),
            (
                "hkdf_sha384_input_ok: `info_len <= HKDF_MAX_INPUT_BYTES` off by one",
                &["SHA-384: info limit + 1"],
            ),
            (
                "mac256 keeps the output after a refusal",
                &["SHA-256: short output"],
            ),
            (
                "mac256 without hkdf_sha256_input_ok",
                &["SHA-256: message over 64 MiB"],
            ),
            (
                "mac384 keeps the output after a refusal",
                &["SHA-384: short output"],
            ),
            (
                "mac384 without hkdf_sha384_input_ok",
                &["SHA-384: message over 64 MiB"],
            ),
        ],
    ),
    (
        "M155-04",
        IR_LANES,
        &[
            ("expand256 ignores a MAC failure", &["LLVM IR"]),
            (
                "expand256 keeps the output after a MAC failure",
                &["LLVM IR"],
            ),
            ("expand256 keeps the output after a refusal", &["LLVM IR"]),
            ("expand256 without hkdf_expand_work_ok", &["LLVM IR"]),
            ("expand384 ignores a MAC failure", &["LLVM IR"]),
            (
                "expand384 keeps the output after a MAC failure",
                &["LLVM IR"],
            ),
            ("expand384 keeps the output after a refusal", &["LLVM IR"]),
            ("expand384 without hkdf_expand_work_ok", &["LLVM IR"]),
            ("mac256 keeps the output after a refusal", &["LLVM IR"]),
            ("mac256 without hkdf_sha256_input_ok", &["LLVM IR"]),
            ("mac384 keeps the output after a refusal", &["LLVM IR"]),
            ("mac384 without hkdf_sha384_input_ok", &["LLVM IR"]),
        ],
    ),
    (
        "M155-05",
        RUNTIME_LANES,
        &[
            (
                "aes128_gcm open: key length not checked",
                &["open key of 17"],
            ),
            (
                "aes128_gcm open: last tag byte not checked",
                &["open last tag byte"],
            ),
            (
                "aes128_gcm open: no wipe after a bad length",
                &["open key of 17"],
            ),
            (
                "aes128_gcm open: no wipe after a bad tag",
                &["open last ciphertext byte"],
            ),
            (
                "aes128_gcm open: plaintext released after a bad tag",
                &["open first tag byte"],
            ),
            (
                "aes128_gcm seal: ciphertext not wiped",
                &["seal nonce of 13"],
            ),
            (
                "aes128_gcm seal: key length not checked",
                &["seal key of 17"],
            ),
            ("aes128_gcm seal: tag not wiped", &["seal nonce of 13"]),
        ],
    ),
    (
        "M155-06",
        IR_LANES,
        &[
            (
                "aes128_gcm open: decrypts before the tag check",
                &["LLVM IR"],
            ),
            ("aes128_gcm open: no wipe after a bad length", &["LLVM IR"]),
            ("aes128_gcm open: no wipe after a bad tag", &["LLVM IR"]),
            ("aes128_gcm seal: ciphertext not wiped", &["LLVM IR"]),
            ("aes128_gcm seal: tag not wiped", &["LLVM IR"]),
            ("aes128_gcm_open_enclave keeps `expected`", &["LLVM IR"]),
            ("aes128_gcm_open_enclave keeps `keys`", &["LLVM IR"]),
            ("aes128_gcm_seal_enclave keeps `expected`", &["LLVM IR"]),
            ("aes128_gcm_seal_enclave keeps `keys`", &["LLVM IR"]),
        ],
    ),
    (
        "M155-07",
        RUNTIME_LANES,
        &[
            ("VCEK table: VLEK entry accepted", &["VCEK both leaf types"]),
            ("VCEK table: empty CRL accepted", &["VCEK empty CRL"]),
            (
                "VCEK table: host ARK trusted",
                &["VCEK rogue chain with its ARK"],
            ),
            (
                "VCEK table: host CRL trusted",
                &["VCEK revoked issuer with a clean host CRL"],
            ),
            ("VLEK table: VCEK entry accepted", &["VLEK both leaf types"]),
            (
                "VLEK table: host ARK trusted",
                &["VLEK rogue chain with its ARK"],
            ),
            (
                "VLEK table: host CRL trusted",
                &["VLEK revoked issuer with a clean host CRL"],
            ),
        ],
    ),
    (
        "M155-08",
        RUNTIME_LANES,
        &[
            (
                "authenticated_server without the close check",
                &["peer closed"],
            ),
            (
                "authenticated_server without the open check",
                &["before CertificateVerify", "before Finished", "closing"],
            ),
            (
                "authenticated_server without the role check",
                &["server buffer"],
            ),
            ("server SPIFFE ID without strict EKU", &["default pinned"]),
            (
                "server SPIFFE ID without the anchor mask",
                &["empty mask", "mask of the other anchor"],
            ),
            (
                "tls_client_init_mtls_strict is not strict",
                &["strict mTLS with any EKU"],
            ),
            (
                "tls_client_init_pinned_strict is not strict",
                &["strict pinned without EKU"],
            ),
            ("verification mode has three values", &["commitments"]),
        ],
    ),
];
/// The 37 mutants that the release needs, by lane, and where each one is in
/// `INVENTORY`. An entry can stand for a runtime group and an LLVM IR group.
const FLOOR: [(&str, usize, &[&str]); 4] = [
    (
        "enclave hash",
        12,
        &[
            "SHA-256: no length check",
            "SHA-384: no length check",
            "SHA-512: no length check",
            "SHA-256: counter wraps",
            "SHA-384: counter wraps",
            "SHA-512: counter wraps",
            "SHA-256: padding charged to the counter",
            "SHA-384: padding charged to the counter",
            "SHA-512: padding charged to the counter",
            "sha256_enclave_finalize keeps `st`",
            "sha384_enclave_finalize keeps `st`",
            "sha512_enclave_finalize keeps `st`",
        ],
    ),
    (
        "enclave HKDF and AES-128-GCM",
        10,
        &[
            "mac256 without hkdf_sha256_input_ok",
            "mac384 without hkdf_sha384_input_ok",
            "expand256 without hkdf_expand_work_ok",
            "expand256 ignores a MAC failure",
            "expand384 ignores a MAC failure",
            "mac256 keeps the output after a refusal",
            "expand256 keeps the output after a refusal",
            "aes128_gcm open: no wipe after a bad tag",
            "aes128_gcm seal: ciphertext not wiped",
            "aes128_gcm open: decrypts before the tag check",
        ],
    ),
    (
        "SEV-SNP certificate table",
        7,
        &[
            "VCEK table: host ARK trusted",
            "VLEK table: host ARK trusted",
            "VCEK table: host CRL trusted",
            "VLEK table: host CRL trusted",
            "VCEK table: empty CRL accepted",
            "VCEK table: VLEK entry accepted",
            "VLEK table: VCEK entry accepted",
        ],
    ),
    (
        "strict TLS client and server SPIFFE ID",
        8,
        &[
            "tls_client_init_pinned_strict is not strict",
            "tls_client_init_mtls_strict is not strict",
            "verification mode has three values",
            "authenticated_server without the role check",
            "authenticated_server without the open check",
            "authenticated_server without the close check",
            "server SPIFFE ID without strict EKU",
            "server SPIFFE ID without the anchor mask",
        ],
    ),
];
/// The mutants of one group that the gate killed, checked against exact pinned
/// `(mutant, lane, case)` triples.
struct Runs {
    group: &'static str,
    lanes: &'static [&'static str],
    entries: Vec<(&'static str, &'static [&'static str])>,
    /// The mutant, the backend or target, and the case.
    done: Mutex<Vec<[String; 3]>>,
}
impl Runs {
    fn new(group: &str) -> Self {
        let found = INVENTORY.iter().find(|g| g.0 == group);
        let &(group, lanes, entries) = found.unwrap_or_else(|| panic!("{group}"));
        Self {
            group,
            lanes,
            entries: entries.to_vec(),
            done: Mutex::new(vec![]),
        }
    }
    fn with(
        group: &'static str,
        lanes: &'static [&'static str],
        names: &'static [&'static str],
        cases: &'static [&'static str],
    ) -> Self {
        Self {
            group,
            lanes,
            entries: names.iter().map(|&n| (n, cases)).collect(),
            done: Mutex::new(vec![]),
        }
    }
    /// Call this only after the mutant failed as expected.
    fn record(&self, what: &str, lane: &str, case: &str) {
        let run = [what, lane, case].map(str::to_owned);
        self.done.lock().unwrap().push(run);
    }
    /// The killed `(mutant, lane, case)` triples must equal the pinned inventory.
    fn finish(&self) {
        assert_eq!(self.complete(), Ok(()), "{}", self.group);
    }
    fn complete(&self) -> Result<(), String> {
        let mut expected: Vec<[String; 3]> = Vec::new();
        for &(what, cases) in &self.entries {
            if cases.is_empty() {
                return Err(format!("empty case list for {what}"));
            }
            for &lane in self.lanes {
                for &case in cases {
                    expected.push([what.to_owned(), lane.to_owned(), case.to_owned()]);
                }
            }
        }
        expected.sort_unstable();
        let before = expected.len();
        expected.dedup();
        if expected.len() != before {
            return Err(format!("duplicate expected triples in {}", self.group));
        }
        let mut done = self.done.lock().unwrap().clone();
        let total = done.len();
        done.sort_unstable();
        done.dedup();
        if total != expected.len() || done != expected {
            return Err(format!(
                "{total} runs ({} unique), expected {} exact triples",
                done.len(),
                expected.len()
            ));
        }
        Ok(())
    }
}
#[test]
fn mutant_inventory() {
    let _seed = Seed::new();
    let sizes = INVENTORY.map(|(_, lanes, entries)| {
        assert_eq!(lanes.len(), 2);
        let set: std::collections::BTreeSet<_> = entries.iter().map(|(n, _)| *n).collect();
        assert_eq!(set.len(), entries.len());
        for &(name, cases) in entries {
            let cset: std::collections::BTreeSet<_> = cases.iter().copied().collect();
            assert!(!cases.is_empty() && cset.len() == cases.len(), "{name}");
        }
        entries.len()
    });
    assert_eq!(sizes, [22, 12, 16, 12, 8, 9, 7, 8]);
    assert_eq!(sizes.iter().sum::<usize>(), 94);
    let total_triples: usize = INVENTORY
        .iter()
        .map(|(_, lanes, entries)| {
            entries
                .iter()
                .map(|(_, cases)| cases.len() * lanes.len())
                .sum::<usize>()
        })
        .sum();
    assert_eq!(total_triples, 194);
    // One defect can be in a runtime group and in an LLVM IR group.
    let names: std::collections::BTreeSet<_> = INVENTORY
        .iter()
        .flat_map(|g| g.2.iter().map(|e| e.0))
        .collect();
    assert_eq!(names.len(), 78);
    // The floor of the release: 12 + 10 + 7 + 8 distinct mutants.
    let mut floor = std::collections::BTreeSet::new();
    for (group, count, list) in FLOOR {
        assert_eq!(list.len(), count, "{group}");
        for name in list {
            assert!(names.contains(name) && floor.insert(*name), "{name}");
        }
    }
    assert_eq!(floor.len(), 37);
    // An empty, incomplete, repeated, wrong-case, or wrong-lane run must fail.
    let finish = |list: &[(&str, &str, &str)]| {
        let runs = Runs::with("control", &["1", "2"], &["a", "b"], &["case"]);
        for (what, lane, case) in list {
            runs.record(what, lane, case);
        }
        runs.complete().is_ok()
    };
    let full = [
        ("a", "1", "case"),
        ("a", "2", "case"),
        ("b", "1", "case"),
        ("b", "2", "case"),
    ];
    assert!(finish(&full));
    assert!(!finish(&[]) && !finish(&full[..2]) && !finish(&full[..3]));
    assert!(!finish(&[full[0], full[1], full[2], full[2]]));
    assert!(!finish(&[
        full[0],
        full[1],
        ("c", "1", "case"),
        ("c", "2", "case")
    ]));
    assert!(!finish(&[full[0], full[1], full[2], ("b", "2", "other")]));
    assert!(!finish(&[full[0], full[1], full[2], ("b", "3", "case")]));
}
/// Two mutants that each fail on the case of the other must not complete a group,
/// although every mutant and every case is there.
#[test]
fn swapped_cases_fail() {
    let _seed = Seed::new();
    let complete = |group: &str, triples: &[[&str; 3]]| {
        let runs = Runs::new(group);
        for [what, lane, case] in triples {
            runs.record(what, lane, case);
        }
        runs.complete().is_ok()
    };
    let mut swapped = 0;
    for (group, lanes, entries) in INVENTORY {
        let mut triples = vec![];
        for (what, cases) in entries {
            for lane in lanes {
                triples.extend(cases.iter().map(|case| [*what, *lane, *case]));
            }
        }
        assert!(complete(group, &triples), "{group}");
        for i in 1..triples.len() {
            let mut wrong = triples.clone();
            let ([a, _, x], [b, _, y]) = (triples[i - 1], triples[i]);
            if a == b || x == y {
                continue;
            }
            (wrong[i - 1][2], wrong[i][2]) = (y, x);
            assert!(!complete(group, &wrong), "{group}: {a} and {b}");
            swapped += 1;
        }
        // The LLVM IR groups have one case, so move a run to the other lane.
        let mut wrong = triples.clone();
        wrong[0][1] = lanes[1];
        assert!(!complete(group, &wrong), "{group}");
    }
    assert!(swapped > 40, "{swapped}");
}

/// Change text inside one function that shares it with other functions.
fn swap_in(text: &str, function: &str, from: &str, to: &str) -> String {
    let start = text.find(function).unwrap_or_else(|| panic!("{function}"));
    let len = text[start..].find("\n}\n").unwrap();
    let body = &text[start..start + len];
    swap(text, body, &swap(body, from, to))
}
/// Change text inside the last function of a file, which can end without a line
/// feed, or inside any other function.
fn alter(text: &str, function: &str, from: &str, to: &str) -> String {
    swap_in(&format!("{}\n", text.trim_end()), function, from, to)
}

/// The OpenSSL 3 process that answers each request before it reads the next one.
/// A request has an operation, the size of the answer and four fields.
struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    dir: wasi::Temp,
}
impl Oracle {
    const SOURCE: &str = r"
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#if OPENSSL_VERSION_MAJOR < 3
#error OpenSSL 3 required
#endif
static unsigned char f[4][1<<16],out[1<<16];
int main(void){
 uint32_t q[6];
 while(fread(q,1,sizeof q,stdin)==sizeof q){
  memset(out,0,sizeof out);
  assert(q[1]<=sizeof out);
  for(int i=0;i<4;i++)assert(q[i+2]<=sizeof f[i] && fread(f[i],1,q[i+2],stdin)==q[i+2]);
  int wide=q[0]%10!=0;
  const EVP_MD *md=wide?EVP_sha384():EVP_sha256();
  unsigned size=wide?48:32,done;
  uint64_t w[9];
  switch(q[0]/10){
  case 0:{
   // A hash from any chaining value: 0 is SHA-256, 1 is SHA-384 and 2 is SHA-512.
   memcpy(w,f[0],72);
   if(!wide){
    SHA256_CTX c;
    assert(SHA256_Init(&c));
    for(int i=0;i<8;i++)c.h[i]=(SHA_LONG)w[i];
    c.Nl=(SHA_LONG)(w[8]<<3);c.Nh=(SHA_LONG)(w[8]>>29);c.num=w[8]%64;
    memcpy(c.data,f[0]+72,64);
    assert(SHA256_Update(&c,f[1],q[3]));
    for(int i=0;i<8;i++)w[i]=c.h[i];
    memcpy(out+64,w,64);memcpy(out+128,c.data,c.num);
    assert(SHA256_Final(out,&c));
   }else{
    SHA512_CTX c;
    assert(q[0]==1?SHA384_Init(&c):SHA512_Init(&c));
    for(int i=0;i<8;i++)c.h[i]=w[i];
    c.Nl=w[8]<<3;c.Nh=w[8]>>61;c.num=w[8]%128;
    memcpy(c.u.p,f[0]+72,128);
    assert(SHA512_Update(&c,f[1],q[3]));
    for(int i=0;i<8;i++)w[i]=c.h[i];
    memcpy(out+64,w,64);memcpy(out+128,c.u.p,c.num);
    assert(SHA512_Final(out,&c));
   }
   break;}
  case 1:
   assert(HMAC(md,f[0],(int)q[2],f[1],q[3],out,NULL));
   break;
  case 2:{
   // RFC 5869 expand, one HMAC for each block.
   unsigned char t[64],text[1<<16];
   unsigned used=0,at=0;
   for(int k=1;at<q[1];k++){
    memcpy(text,t,used);memcpy(text+used,f[1],q[3]);text[used+q[3]]=(unsigned char)k;
    assert(k<256 && HMAC(md,f[0],(int)q[2],text,used+q[3]+1,t,&done) && done==size);
    used=size;
    for(unsigned i=0;i<size && at<q[1];i++)out[at++]=t[i];
   }
   break;}
  default:{
   int n=0,end=0;
   EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
   assert(q[2]==16 && q[3]==12 && c && EVP_EncryptInit_ex(c,EVP_aes_128_gcm(),NULL,f[0],f[1]));
   assert(EVP_EncryptUpdate(c,NULL,&n,f[2],(int)q[4]));
   assert(EVP_EncryptUpdate(c,out,&n,f[3],(int)q[5]) && n==(int)q[5]);
   assert(EVP_EncryptFinal_ex(c,out+n,&end) && end==0);
   assert(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_GET_TAG,16,out+n));
   EVP_CIPHER_CTX_free(c);
  }}
  assert(fwrite(out,1,q[1],stdout)==q[1] && fflush(stdout)==0);
 }
}";
    fn new() -> Self {
        let dir = wasi::temp();
        fs::write(dir.0.join("oracle.c"), Self::SOURCE).unwrap();
        let mut cc = Command::new("cc");
        // The library of the command that `openssl_bin` found.
        if let Some(root) = std::path::Path::new(openssl_bin()).ancestors().nth(2)
            && root.join("include").is_dir()
        {
            cc.arg(format!("-I{}/include", root.display()))
                .arg(format!("-L{}/lib", root.display()));
        }
        // The low-level hash state is deprecated, but its layout is public.
        let cc = cc.current_dir(&dir.0).args([
            "-Wno-deprecated-declarations",
            "oracle.c",
            "-lcrypto",
            "-o",
            "oracle",
        ]);
        assert!(cc.status().unwrap().success());
        let mut child = Command::new(dir.0.join("oracle"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            stdin: child.stdin.take(),
            stdout: child.stdout.take().unwrap(),
            child,
            dir,
        }
    }
    fn ask(&mut self, op: u32, size: usize, parts: [&[u8]; 4]) -> Bytes {
        let word = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
        let sizes = parts.map(|p| word(p.len())).concat();
        let head = [&op.to_le_bytes()[..], &word(size), &sizes].concat();
        let input = self.stdin.as_mut().unwrap();
        input.write_all(&[head, parts.concat()].concat()).unwrap();
        input.flush().unwrap();
        let mut out = vec![0; size];
        self.stdout.read_exact(&mut out).unwrap();
        out
    }
}
impl Drop for Oracle {
    fn drop(&mut self) {
        // The process ends at the end of its input.
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

type Bytes = Vec<u8>;
/// The third argument of a probe. A forged length comes with a pointer to memory
/// that nothing may read.
#[derive(Clone)]
enum Extra {
    Bytes(Bytes),
    Forged(u64),
}
/// One call and the result that the model expects.
#[derive(Clone)]
struct Case {
    name: String,
    op: u32,
    raw: Bytes,
    extra: Extra,
    verdict: u32,
    output: Bytes,
}
/// The byte that the driver leaves in unused output.
const FILL: u8 = 99;
/// The byte that a probe leaves in unused enclave memory.
const SECRET_FILL: u8 = 165;
const DRIVER: &str = r"
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
extern uint32_t probe(uint32_t,const uint8_t*,size_t,const uint8_t*,size_t,uint8_t*,size_t);
enum {GUARD=1<<20};
static uint8_t *guard;
static void trap(int s){(void)s;_exit(79);}
static void fault(int s,siginfo_t *info,void *u){
 (void)s;(void)u;
 uintptr_t at=(uintptr_t)info->si_addr-(uintptr_t)guard;
 _exit(at<GUARD?77:78);
}
int main(int argc,char **argv){
 if(argc!=2)return 1;
 size_t room=strtoul(argv[1],0,10);
 uint8_t *heap=malloc(room);
 // An export traps when its output overlaps an input. A forged length covers all
 // higher addresses, so the other buffers of that call are below the guard.
 uint8_t *low=mmap(0,2*GUARD,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
 if(low==MAP_FAILED || room>GUARD/2)return 2;
 guard=low+GUARD;
 struct sigaction a;
 memset(&a,0,sizeof a);
 a.sa_sigaction=fault;
 a.sa_flags=SA_SIGINFO;
 if(!heap || mprotect(guard,GUARD,PROT_NONE) || sigaction(SIGSEGV,&a,0) || sigaction(SIGBUS,&a,0))return 2;
 signal(SIGILL,trap);signal(SIGTRAP,trap);signal(SIGABRT,trap);
 uint64_t head[4];
 size_t n;
 while((n=fread(head,1,sizeof head,stdin))==sizeof head){
  // Exact allocations let a sanitizer find each read outside the input.
  uint8_t *raw=head[3]?low+GUARD/2:malloc(head[1]+1);
  uint8_t *extra=head[3]?guard:malloc(head[2]+1),*out=head[3]?low:heap;
  if(!raw || !extra || (head[3] && head[1]>GUARD/2))return 3;
  if(fread(raw,1,head[1],stdin)!=head[1])return 4;
  if(!head[3] && fread(extra,1,head[2],stdin)!=head[2])return 4;
  memset(out,99,room);
  uint32_t v=probe((uint32_t)head[0],raw,head[1],extra,head[2],out,room);
  if(!head[3]){free(raw);free(extra);}
  if(fwrite(&v,1,4,stdout)!=4 || fwrite(out,1,room,stdout)!=room)return 5;
 }
 return n!=0;
}";
/// Run all calls in one process. The error is its exit code.
fn drive(
    exe: &std::path::Path,
    room: usize,
    cases: &[&Case],
) -> Result<Vec<(u32, Bytes)>, Option<i32>> {
    let mut input = vec![];
    for c in cases {
        let (len, forged) = match &c.extra {
            Extra::Bytes(b) => (b.len() as u64, 0),
            Extra::Forged(n) => (*n, 1),
        };
        for word in [u64::from(c.op), c.raw.len() as u64, len, forged] {
            input.extend(word.to_le_bytes());
        }
        input.extend(&c.raw);
        if let Extra::Bytes(b) = &c.extra {
            input.extend(b);
        }
    }
    let mut child = Command::new(exe)
        .arg(room.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let out = std::thread::scope(|s| {
        // A probe that stops early closes the pipe. Its exit code reports it.
        s.spawn(move || drop(stdin.write_all(&input)));
        child.wait_with_output().unwrap()
    });
    if !out.status.success() {
        return Err(out.status.code());
    }
    let records = out.stdout.chunks_exact(4 + room);
    assert_eq!((records.len(), records.remainder().len()), (cases.len(), 0));
    Ok(records
        .map(|r| {
            (
                u32::from_le_bytes(r[..4].try_into().unwrap()),
                r[4..].to_vec(),
            )
        })
        .collect())
}
/// The results that a probe returns for an error of its own setup. No verdict of
/// a model or of a mutant has one of these values.
const HARNESS: std::ops::RangeInclusive<u32> = 100..=109;
/// The exit code of the driver for a read of the guard region.
const GUARD_READ: Option<i32> = Some(77);
/// The exit code of the driver for a trap in the probe.
const TRAPPED: Option<i32> = Some(79);
fn check(
    dir: &std::path::Path,
    probe: &str,
    mode: &'static str,
    cases: &[&Case],
) -> Result<(), MutantFail> {
    let exe = dir.join(probe);
    let forged = |c: &&Case| matches!(c.extra, Extra::Forged(_));
    let (single, batch): (Vec<_>, Vec<_>) = cases.iter().copied().partition(forged);
    let compare = |c: &Case, (verdict, output): (u32, Bytes)| {
        let case = c.name.clone();
        assert!(!HARNESS.contains(&c.verdict), "{case}");
        if HARNESS.contains(&verdict) {
            let code = verdict;
            return Err(MutantFail::Harness { mode, case, code });
        }
        if verdict != c.verdict {
            let got = verdict;
            return Err(MutantFail::Verdict { mode, case, got });
        }
        assert_eq!(output.len(), c.output.len(), "{case}");
        if output != c.output {
            return Err(MutantFail::Output { mode, case });
        }
        Ok(())
    };
    // A trap ends the process, so repeat the calls one at a time to find it.
    let mut single = single;
    match drive(&exe, cases[0].output.len(), &batch) {
        Ok(results) => {
            for (c, result) in batch.iter().zip(results) {
                compare(c, result)?;
            }
        }
        Err(TRAPPED) => single.extend(batch),
        Err(code) => panic!("{probe} stopped with {code:?}"),
    }
    for c in single {
        match drive(&exe, c.output.len(), &[c]) {
            Ok(mut result) => compare(c, result.remove(0))?,
            Err(GUARD_READ) => {
                let case = c.name.clone();
                return Err(MutantFail::Overread { mode, case });
            }
            Err(TRAPPED) => {
                let case = c.name.clone();
                return Err(MutantFail::Trap { mode, case });
            }
            Err(code) => panic!("{probe} {} stopped with {code:?}", c.name),
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Kind {
    /// The exact wrong verdict of the mutant.
    Verdict(u32),
    Output,
    Overread,
    Trap,
}
/// A defect, the changed library text, and the assertion that must find it in
/// each of the cases.
struct Defect<'a> {
    what: String,
    text: String,
    cases: Vec<&'a Case>,
    kind: Kind,
}
/// A library module, the text that the control uses for it, and the program that
/// calls it. The control can have a probe or an injected fault that the release
/// does not have, and every mutant starts from the same text.
struct Subject<'a> {
    module: &'a str,
    control: &'a str,
    program: &'a str,
}
impl Subject<'_> {
    /// Build the control and each named text in `dir` as `{name}{mode}`. Each
    /// text must change the object code of both backends.
    fn build(&self, dir: &std::path::Path, texts: &[(String, &str)]) {
        fs::write(dir.join("driver.c"), DRIVER).unwrap();
        let build = |name: &str, text: &str| {
            let objects = objects(self.program, &[(self.module, text)]);
            for (mode, objects) in MODES.iter().zip(&objects) {
                let mut cc = Command::new("cc");
                cc.current_dir(dir).arg("driver.c");
                for (i, object) in objects.iter().enumerate() {
                    let file = format!("{name}{mode}{i}.o");
                    fs::write(dir.join(&file), object).unwrap();
                    cc.arg(file);
                }
                let out = cc.args(["-o", &format!("{name}{mode}")]).output().unwrap();
                let error = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "{error}");
            }
            objects
        };
        let control = build("control", self.control);
        // Limit the number of concurrent builds.
        for part in texts.chunks(8) {
            let results = each(part, |(name, text)| build(name, text));
            for ((name, _), objects) in part.iter().zip(results) {
                for (good, bad) in control.iter().zip(&objects) {
                    assert!(good != bad, "{name} did not reach the object");
                }
            }
        }
    }
    /// The controls of both backends give the result of the model in each case.
    fn agrees(&self, cases: &[Case]) {
        let dir = wasi::temp();
        self.build(&dir.0, &[]);
        let jobs: Vec<_> = MODES
            .iter()
            .flat_map(|mode| {
                cases
                    .chunks(cases.len().div_ceil(4))
                    .map(move |c| (*mode, c))
            })
            .collect();
        each(&jobs, |(mode, part)| {
            let part: Vec<_> = part.iter().collect();
            let got = check(&dir.0, &format!("control{mode}"), mode, &part);
            assert_eq!(got, Ok(()));
        });
    }
}
/// The control passes `valid` and the case, and the mutant `name` fails on the
/// case. Only then record the run.
fn attempt(
    dir: &std::path::Path,
    prefix: &str,
    (mode, name, d, bad): (&'static str, &str, &Defect, &Case),
    valid: &[&Case],
    done: &Runs,
) {
    let case = bad.name.clone();
    let expected = match d.kind {
        Kind::Verdict(got) => {
            assert!(!HARNESS.contains(&got) && got != bad.verdict, "{}", d.what);
            MutantFail::Verdict { mode, case, got }
        }
        Kind::Output => MutantFail::Output { mode, case },
        Kind::Overread => MutantFail::Overread { mode, case },
        Kind::Trap => MutantFail::Trap { mode, case },
    };
    let cases = [valid, &[bad]].concat();
    killed(
        &format!("{prefix} {} ({}), {mode}", d.what, bad.name),
        &format!("control{mode}"),
        &format!("{name}{mode}"),
        |probe| check(dir, probe, mode, &cases),
        &expected,
    );
    done.record(&d.what, mode, &bad.name);
}
/// Build all mutants and make an `attempt` for each mode and case.
fn kill(prefix: &str, subject: &Subject, valid: &[&Case], defects: &[Defect], done: &Runs) {
    assert!(!valid.is_empty() && !defects.is_empty(), "{prefix}");
    for d in defects {
        assert!(!d.cases.is_empty(), "{prefix} {} has no case", d.what);
    }
    let texts: Vec<_> = defects
        .iter()
        .enumerate()
        .map(|(i, d)| (format!("m{i}"), d.text.as_str()))
        .collect();
    let dir = wasi::temp();
    subject.build(&dir.0, &texts);
    let mut runs = vec![];
    for mode in MODES {
        for ((name, _), d) in texts.iter().zip(defects) {
            runs.extend(d.cases.iter().map(|bad| (mode, name, d, *bad)));
        }
    }
    // The probes are independent processes. One slow verifier must not hold up
    // the others.
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                while let Some(&(mode, name, d, bad)) =
                    runs.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    attempt(&dir.0, prefix, (mode, name.as_str(), d, bad), valid, done);
                }
            });
        }
    });
}
fn find<'a>(cases: &'a [Case], name: &str) -> &'a Case {
    let found = cases.iter().find(|c| c.name == name);
    found.unwrap_or_else(|| panic!("{name}"))
}

/// Run `f` for each item on eight threads and keep the order. Most of the
/// time goes to child processes.
fn each<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let size = items.len().div_ceil(8);
    std::thread::scope(|scope| {
        let workers: Vec<_> = items
            .chunks(size)
            .map(|part| scope.spawn(|| part.iter().map(&f).collect::<Vec<_>>()))
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    })
}

/// Path queries on the LLVM IR of one release build. The IR is the input of
/// `clang`, so every volatile wipe in it reaches the machine code.
mod llvm {
    use super::{MutantFail, Runs, Subject, each, typed};
    use std::collections::{BTreeMap, BTreeSet};

    pub struct Program {
        text: String,
        /// The LLVM symbol of each source function.
        symbols: BTreeMap<String, String>,
    }
    impl Program {
        pub fn from_ir(text: &str, symbols: &[(&str, &str)]) -> Self {
            Self {
                text: text.to_owned(),
                symbols: symbols
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            }
        }
    }
    /// Emit `user` for the host or for a freestanding target.
    pub fn emit(user: &str, replaced: &[(&str, &str)], target: Option<&str>) -> Program {
        let mut d = silex_diag::DiagBag::new();
        let programs = typed(user, replaced, target, &mut d);
        let [program] = &programs[..] else {
            panic!("{} programs", programs.len())
        };
        let ir = silex_ir::lower_program(program, &mut d).unwrap();
        let emit = silex_codegen_mlir::emit_llvm_ir_with_mode;
        let functions = ir.functions.iter();
        Program {
            text: emit(&ir, target, target.is_some()).unwrap(),
            symbols: functions
                .map(|f| (f.source_name.clone(), f.name.clone()))
                .collect(),
        }
    }
    /// An offset from a stack slot or a pointer argument, or a constant. An
    /// address in a known object can have an unknown offset.
    type Term<'a> = (Option<&'a str>, Option<i64>);
    /// One edge of a conditional branch: its line, and 0 for the true edge.
    type Edges = BTreeSet<(usize, usize)>;
    /// An SSA value, or the byte at an offset of a stack slot.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Fact<'a> {
        Value(&'a str),
        Cell(&'a str, i64),
    }
    /// The known value of each fact.
    type Facts<'a> = BTreeMap<Fact<'a>, i64>;
    /// The number that a local byte array of a hash holds in big-endian form.
    pub enum Encoded {
        /// `size << 3`, with the counter at this offset of the state.
        Bits(i64),
        /// One word of the chaining value, which is at the start of the state.
        Word,
    }
    pub struct Function<'a> {
        program: &'a Program,
        lines: Vec<&'a str>,
        labels: BTreeMap<&'a str, usize>,
        /// The line that defines each SSA value.
        defs: BTreeMap<&'a str, usize>,
        /// The pointer arguments in order.
        params: Vec<&'a str>,
        /// The length argument after each pointer argument of a slice.
        lengths: BTreeMap<&'a str, &'a str>,
        terms: BTreeMap<&'a str, Term<'a>>,
        sizes: BTreeMap<&'a str, u64>,
        /// The stack slot, and the line after which a volatile write of
        /// `secure_zero` has cleared all of it. The wipe at the end of every
        /// function, which the compiler adds for enclave slots, has another form
        /// and is not here.
        wipes: Vec<(&'a str, usize)>,
        /// Each line that can write other data, and the object that it writes.
        /// `None` is an address that the scan cannot follow, so any object.
        writes: Vec<(usize, Option<&'a str>)>,
    }
    /// The word after `%` or `@`.
    fn names(text: &str, sigil: char) -> impl Iterator<Item = &str> {
        text.split(sigil).skip(1).map(|t| {
            let end = t.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.'));
            &t[..end.unwrap_or(t.len())]
        })
    }
    /// The type and the value of each argument of a call.
    fn arguments(line: &str) -> Vec<(&str, &str)> {
        let (_, tail) = line.split_once('@').unwrap();
        let list = &tail[tail.find('(').unwrap() + 1..tail.rfind(')').unwrap()];
        let list = list.split(", ").filter(|a| !a.is_empty());
        list.map(|a| {
            let ty = a.split(' ').next().unwrap();
            (ty, a.rsplit(' ').next().unwrap())
        })
        .collect()
    }
    /// The compiler hides a declassified value behind this empty assembly, which
    /// returns its input.
    const IDENTITY: &str = "call i8 asm sideeffect \"\", \"=r,0,~{memory}\"(i8 %";

    impl Program {
        pub fn function(&self, name: &str) -> Function<'_> {
            let symbol = &self.symbols[name];
            let head = format!("@{symbol}(");
            let mut lines = self
                .text
                .lines()
                .skip_while(|l| !l.starts_with("define ") || !l.contains(&head))
                .peekable();
            let head = *lines.peek().unwrap_or_else(|| panic!("{name}"));
            assert!(lines.any(|l| l.ends_with('{')), "{name}");
            let lines: Vec<_> = lines.take_while(|l| *l != "}").map(str::trim).collect();
            let labels = lines
                .iter()
                .enumerate()
                .filter_map(|(i, l)| Some((l.strip_suffix(':')?, i)))
                .collect();
            let defs = lines
                .iter()
                .enumerate()
                .filter_map(|(i, l)| Some((l.strip_prefix('%')?.split_once(" = ")?.0, i)))
                .collect();
            let args = arguments(head);
            let lengths = args
                .windows(2)
                .filter(|a| a[0].0 == "ptr" && a[1].0 == "i64")
                .map(|a| (&a[0].1[1..], a[1].1))
                .collect();
            let pointers = args.into_iter().filter(|a| a.0 == "ptr");
            let mut f = Function {
                program: self,
                lines,
                labels,
                defs,
                params: pointers.map(|a| &a.1[1..]).collect(),
                lengths,
                terms: BTreeMap::new(),
                sizes: BTreeMap::new(),
                wipes: vec![],
                writes: vec![],
            };
            // A later line can change a cell that an earlier line reads, so
            // repeat until no more cells are unknown.
            let mut unknown = BTreeSet::new();
            loop {
                let before = unknown.len();
                f.scan(&mut unknown);
                if unknown.len() == before {
                    break;
                }
            }
            f.events();
            f
        }
    }
    impl<'a> Function<'a> {
        fn term(&self, word: &str) -> Option<Term<'a>> {
            match word.strip_prefix('%') {
                Some(name) => self.terms.get(name).copied(),
                None => word.parse().ok().map(|n| (None, Some(n))),
            }
        }
        fn constant(&self, word: &str) -> Option<i64> {
            self.term(word).filter(|t| t.0.is_none())?.1
        }
        /// The right side of the definition of `%name`.
        fn def(&self, name: &str) -> Option<&'a str> {
            let line = self.lines[*self.defs.get(name)?];
            Some(line.split_once(" = ")?.1)
        }
        /// Follow the addresses and lengths of slices through their stack slots.
        /// A cell in `unknown` has more than one value, and offset `None` stands
        /// for the complete object.
        fn scan(&mut self, unknown: &mut BTreeSet<Term<'a>>) {
            self.terms = self
                .params
                .iter()
                .map(|p| (*p, (Some(*p), Some(0))))
                .collect();
            let mut memory: BTreeMap<Term, Term> = BTreeMap::new();
            for i in 0..self.lines.len() {
                let line = self.lines[i];
                let words: Vec<&str> = line.split([' ', ',']).filter(|w| !w.is_empty()).collect();
                if let ["store", ty, value, "ptr", to, ..] = words[..] {
                    if let Some(to) = self.term(to) {
                        match self.term(value) {
                            _ if ty != "i64" => {
                                unknown.insert((to.0, None));
                            }
                            Some(value) if to.1.is_some() => {
                                if memory.insert(to, value).is_some_and(|old| old != value) {
                                    unknown.insert(to);
                                }
                            }
                            _ => {
                                unknown.insert(to);
                            }
                        }
                    }
                    continue;
                }
                // A slot is empty after a wipe, so no address comes from it.
                for object in self.written(line).into_iter().flatten() {
                    unknown.insert((Some(object), None));
                }
                let [result, "=", op, rest @ ..] = &words[..] else {
                    continue;
                };
                let Some(name) = result.strip_prefix('%') else {
                    continue;
                };
                let sum = |f: &Self, a: &str, b: &str, sign: i64| match (f.term(a)?, f.term(b)) {
                    // Only the left side of a sum can be an address.
                    ((base, a), Some((None, b))) => {
                        Some((base, a.zip(b).map(|(a, b)| a + sign * b)))
                    }
                    ((Some(base), _), None) => Some((Some(base), None)),
                    _ => None,
                };
                let value = match (*op, rest) {
                    ("alloca", ["i8", "i64", n, ..]) => {
                        let n = n.parse().unwrap();
                        self.sizes.insert(name, n);
                        Some((Some(name), Some(0)))
                    }
                    ("ptrtoint", ["ptr", a, ..]) | ("inttoptr", ["i64", a, ..]) => self.term(a),
                    ("add", [_, a, b, ..]) | ("getelementptr", ["i8", "ptr", a, "i64", b, ..]) => {
                        sum(self, a, b, 1)
                    }
                    ("sub", [_, a, b, ..]) => sum(self, a, b, -1),
                    ("mul", [_, a, b, ..]) => match (self.constant(a), self.constant(b)) {
                        (Some(a), Some(b)) => Some((None, Some(a * b))),
                        _ => None,
                    },
                    ("load", ["i64", "ptr", a, ..]) => self
                        .term(a)
                        .filter(|a| !unknown.contains(a) && !unknown.contains(&(a.0, None)))
                        .and_then(|a| memory.get(&a).copied()),
                    _ => None,
                };
                if let Some(value) = value {
                    self.terms.insert(name, value);
                }
            }
        }
        /// The objects that a line other than a `store` can write. A callee can
        /// write through each address that it gets.
        fn written(&self, line: &str) -> Vec<Option<&'a str>> {
            if line.contains("cmpxchg ") || line.contains("atomicrmw ") {
                return vec![None];
            }
            if !line.contains("call ") {
                return vec![];
            }
            if line.contains(" asm ") {
                let empty = line.contains(" asm sideeffect \"\", ");
                return if empty { vec![] } else { vec![None] };
            }
            let args = arguments(line);
            let base = |a: &str| self.term(a).and_then(|t| t.0);
            if line.contains("@llvm.memset.") {
                return if args[1].1 == "0" {
                    vec![]
                } else {
                    vec![base(args[0].1)]
                };
            }
            if line.contains("@llvm.memmove.") || line.contains("@llvm.memcpy.") {
                return vec![base(args[0].1)];
            }
            args.iter()
                .map(|(ty, a)| (*ty, base(a)))
                .filter(|(ty, base)| *ty == "ptr" || base.is_some())
                .map(|(_, base)| base)
                .collect()
        }
        /// Find the volatile writes that clear a complete slot, and all other
        /// writes. A callee that receives a descriptor holding another object's
        /// address can write through that stored address.
        fn events(&mut self) {
            let mut holds: BTreeMap<&'a str, BTreeSet<&'a str>> = BTreeMap::new();
            let base = |a: &str| self.term(a).and_then(|t| t.0);
            for line in &self.lines {
                if let Some(store) = line.strip_prefix("store ") {
                    let (val_part, to) = store.split_once(", ptr ").unwrap();
                    let val = val_part.split_whitespace().last().unwrap();
                    let to = to.split(',').next().unwrap();
                    if let (Some(src), Some(dst)) = (base(val), base(to)) {
                        holds.entry(dst).or_default().insert(src);
                    }
                } else if line.contains("@llvm.memcpy.") || line.contains("@llvm.memmove.") {
                    let args = arguments(line);
                    if let (Some(dst), Some(src)) = (base(args[0].1), base(args[1].1)) {
                        holds.entry(dst).or_default().insert(src);
                    }
                }
            }
            for i in 0..self.lines.len() {
                let line = self.lines[i];
                if let Some(store) = line.strip_prefix("store ") {
                    let (_, to) = store.split_once(", ptr ").unwrap();
                    let to = to.split(',').next().unwrap();
                    let object = self.term(to).and_then(|t| t.0);
                    self.writes.push((i, object));
                    continue;
                }
                let written = self.written(line);
                let is_mem_intrinsic = line.contains("@llvm.memset.")
                    || line.contains("@llvm.memcpy.")
                    || line.contains("@llvm.memmove.");
                for w in written {
                    self.writes.push((i, w));
                    if !is_mem_intrinsic
                        && let Some(start) = w
                    {
                        let mut seen = BTreeSet::from([start]);
                        let mut work = vec![start];
                        while let Some(cur) = work.pop() {
                            if let Some(targets) = holds.get(cur) {
                                for &target in targets {
                                    if seen.insert(target) {
                                        self.writes.push((i, Some(target)));
                                        work.push(target);
                                    }
                                }
                            }
                        }
                    }
                }
                // The wipe of the compiler has `ptr align 1` here.
                if !line.starts_with("call void @llvm.memset.p0.i64(ptr %")
                    || !line.ends_with(", i1 true)")
                {
                    continue;
                }
                let args = arguments(line);
                assert_eq!(args[1].1, "0", "{line}");
                let (address, len, end) = if args[2].1 == "1" {
                    let found = self.byte_loop(i, args[0].1);
                    found.unwrap_or_else(|| panic!("{line}"))
                } else {
                    (args[0].1, args[2].1, i)
                };
                if let (Some((Some(slot), Some(0))), Some(len)) =
                    (self.term(address), self.constant(len))
                    && self.sizes.get(slot).copied() == u64::try_from(len).ok()
                {
                    self.wipes.push((slot, end));
                }
            }
        }
        /// The one-byte write at line `at` is in a loop over `0..len`. Return the
        /// address, `len` and the line of the branch that ends the loop.
        fn byte_loop(&self, at: usize, byte: &str) -> Option<(&'a str, &'a str, usize)> {
            let line = |i: usize| self.lines[i];
            let label = line(at - 3).strip_suffix(':')?;
            let index = line(at - 2).split_once(" = phi i64 [0, %")?.0;
            let address = line(at - 1).strip_prefix(&format!("{byte} = getelementptr i8, ptr "))?;
            let address = address.strip_suffix(&format!(", i64 {index}"))?;
            let next = line(at + 1).strip_suffix(&format!(" = add i64 {index}, 1"))?;
            let (end, len) = line(at + 2).split_once(&format!(" = icmp eq i64 {next}, "))?;
            let repeats = line(at - 2).matches('[').count() == 2
                && line(at - 2).ends_with(&format!(", [{next}, %{label}]"))
                && line(at + 3).starts_with(&format!("br i1 {end}, label %"))
                && line(at + 3).ends_with(&format!(", label %{label}"));
            repeats.then_some((address, len, at + 3))
        }
        /// Is there a path from `start` to a line in `to` that misses all of
        /// `avoid` and `cut`? The result of the last branch follows its value
        /// through the next `phi`, so a false part of `a && b` cannot enter the
        /// `if` body.
        fn reaches(&self, start: usize, avoid: &[usize], cut: &Edges, to: &[usize]) -> bool {
            type Known<'a> = Option<(&'a str, bool)>;
            let mut seen = BTreeSet::new();
            let mut todo: Vec<(usize, Known)> = vec![(start, None)];
            while let Some((i, known)) = todo.pop() {
                if !seen.insert((i, known)) {
                    continue;
                }
                if to.contains(&i) {
                    return true;
                }
                if avoid.contains(&i) {
                    continue;
                }
                let line = self.lines[i];
                assert!(!line.starts_with("switch "), "{line}");
                if line.starts_with("br ") {
                    let conditional = line.starts_with("br i1 ");
                    let flag = self.flag(i);
                    let decided = self.decided(i);
                    for (n, label) in self.targets(i).into_iter().enumerate() {
                        let taken = n == 0;
                        if cut.contains(&(i, n)) || decided == Some(!taken) {
                            continue;
                        }
                        let known = match flag {
                            Some(value) if known == Some((value, !taken)) => continue,
                            Some(value) => Some((value, taken)),
                            None if conditional => None,
                            None => known,
                        };
                        todo.push((self.labels[label], self.merge(i, label, known)));
                    }
                } else if !line.starts_with("ret ") && !line.starts_with("unreachable") {
                    todo.push((i + 1, known));
                }
            }
            false
        }
        /// The labels that the branch at a line can go to.
        fn targets(&self, at: usize) -> Vec<&'a str> {
            names(self.lines[at], '%')
                .filter(|n| self.labels.contains_key(n))
                .collect()
        }
        /// The definition of the condition of the branch at a line.
        fn condition(&self, at: usize) -> Option<&'a str> {
            let (condition, _) = self.lines[at].strip_prefix("br i1 %")?.split_once(',')?;
            self.def(condition)
        }
        /// The `i8` value that a branch compares with zero.
        fn flag(&self, at: usize) -> Option<&'a str> {
            let test = self.condition(at)?.strip_prefix("icmp ne i8 %")?;
            test.strip_suffix(", 0")
        }
        /// The result of the branch that skips a wipe of zero bytes, if the
        /// length is a constant.
        fn decided(&self, at: usize) -> Option<bool> {
            let test = self.condition(at)?.strip_prefix("icmp eq i64 ")?;
            Some(self.constant(test.strip_suffix(", 0")?)? == 0)
        }
        /// The name of a known value after the edge from line `at` to `label`.
        fn merge(
            &self,
            at: usize,
            label: &str,
            known: Option<(&'a str, bool)>,
        ) -> Option<(&'a str, bool)> {
            let (value, truth) = known?;
            let block = self.lines[..at]
                .iter()
                .rev()
                .find_map(|l| l.strip_suffix(':'))?;
            let edge = format!("[ %{value}, %{block} ]");
            let phis = self.lines[self.labels[label] + 1..].iter();
            phis.take_while(|l| l.contains(" = phi "))
                .find(|l| l.contains(&edge))
                .and_then(|l| Some((l.strip_prefix('%')?.split_once(' ')?.0, truth)))
                .or(known)
        }
        fn find(&self, test: impl Fn(&str) -> bool) -> Vec<usize> {
            let lines = 0..self.lines.len();
            lines.filter(|&i| test(self.lines[i])).collect()
        }
        fn calls(&self, callee: &str) -> Vec<usize> {
            let found = self.any_calls(callee);
            assert!(!found.is_empty(), "{callee}");
            found
        }
        fn any_calls(&self, callee: &str) -> Vec<usize> {
            let symbol = self.program.symbols[callee].as_str();
            self.find(|l| l.contains("call ") && names(l, '@').any(|n| n == symbol))
        }
        /// The name of the value that a line defines.
        fn result(&self, at: usize) -> &'a str {
            let named = self.lines[at].strip_prefix('%').unwrap();
            named.split_once(" = ").unwrap().0
        }
        /// The edges that a run can take only if a call of `callee` returned
        /// true. There are none if the function has no such call.
        fn accepted(&self, callee: &str) -> Edges {
            let results = self.any_calls(callee);
            let results: Vec<_> = results.into_iter().map(|at| self.result(at)).collect();
            self.edges(&|value, truth| truth && results.contains(&value))
        }
        /// The address in one pointer argument of the only call of `callee`.
        fn pointer(&self, callee: &str, index: usize) -> Term<'a> {
            let [call] = self.calls(callee)[..] else {
                panic!("calls of {callee}")
            };
            let mut args = arguments(self.lines[call]).into_iter();
            let word = args.by_ref().filter(|a| a.0 == "ptr").nth(index).unwrap().1;
            self.term(word)
                .unwrap_or_else(|| panic!("argument {index} of {callee}"))
        }
        /// The stack slot of a buffer. Two buffers of one size have two slots.
        fn slot(&self, buffer: &Buffer) -> &'a str {
            let &(local, callee, index, size) = buffer;
            let slot = self.pointer(callee, index).0.unwrap();
            assert_eq!(self.sizes.get(slot), Some(&size), "{local}");
            slot
        }
        /// The number of `secure_zero` calls that clear a complete slot of `size`
        /// bytes. Each one has a short and a long form in the IR.
        pub fn wipes_of(&self, size: u64) -> usize {
            let found = self.wipes.iter().filter(|w| self.sizes[w.0] == size);
            found.count() / 2
        }
        /// Every path from every write to `slot` reachable from `start` (or
        /// function entry `0` when `None`) to any return has a volatile write
        /// that clears the complete slot.
        fn wiped(&self, slot: &str, start: Option<usize>) -> bool {
            let none = Edges::new();
            let returns = self.find(|l| l.starts_with("ret "));
            let same = self.wipes.iter().filter(|w| w.0 == slot);
            let wipes: Vec<_> = same.map(|w| w.1).collect();
            let origin = start.unwrap_or(0);
            let writes: Vec<usize> = self
                .writes
                .iter()
                .filter(|w| w.1.is_none_or(|object| object == slot))
                .map(|w| w.0)
                .filter(|&at| self.reaches(origin, &[], &none, &[at]))
                .collect();
            if let Some(at) = start {
                assert!(self.reaches(at, &[], &none, &returns));
                if self.reaches(at, &wipes, &none, &returns) {
                    return false;
                }
            } else {
                assert!(!writes.is_empty(), "no writes to {slot}");
            }
            !writes
                .into_iter()
                .any(|at| self.reaches(at + 1, &wipes, &none, &returns))
        }
        /// `call` runs only if `ct_eq_enclave` accepted the tag: its operands are
        /// the output of `tag` and the tag of the caller (pointer argument 4), a
        /// branch on its result leads to `call`, and no path leads from the other
        /// side of such a branch to `call`.
        pub fn tag_checked(&self, tag: &str, call: &str) -> Result<(), MutantFail> {
            let check = "ct_eq_enclave";
            let checks = self.calls(check);
            let computed = self.pointer(tag, 4);
            assert_eq!(self.sizes[computed.0.unwrap()], 16);
            let whole = |at: usize| self.constant(arguments(self.lines[at])[1].1) == Some(16);
            let operands = self.pointer(check, 0) == computed
                && self.pointer(check, 1) == (Some(self.params[4]), Some(0))
                && checks.iter().all(|&at| whole(at))
                && !self.reaches(0, &self.calls(tag), &Edges::new(), &checks);
            if !operands {
                return Err(MutantFail::Unchecked { call: call.into() });
            }
            self.guarded(check, call)?;
            let calls = self.calls(call);
            for (at, n) in self.accepted(check) {
                let other = self.labels[self.targets(at)[1 - n]];
                if self.reaches(other, &[], &Edges::new(), &calls) {
                    return Err(MutantFail::Unchecked { call: call.into() });
                }
            }
            Ok(())
        }
        /// Every path to a call of `call` takes an edge that needs a true result
        /// of `check`.
        pub fn guarded(&self, check: &str, call: &str) -> Result<(), MutantFail> {
            let calls = self.calls(call);
            assert!(self.reaches(0, &[], &Edges::new(), &calls));
            if self.reaches(0, &[], &self.accepted(check), &calls) {
                return Err(MutantFail::Unchecked { call: call.into() });
            }
            Ok(())
        }
        /// The branch edges that a run can take only if a value had a truth that
        /// `holds` accepts. The second edge of a branch needs a false condition.
        fn edges(&self, holds: &dyn Fn(&str, bool) -> bool) -> Edges {
            let mut edges = Edges::new();
            loop {
                let before = edges.len();
                for i in 0..self.lines.len() {
                    let Some(value) = self.flag(i) else {
                        continue;
                    };
                    for (n, truth) in [(0, true), (1, false)] {
                        if !edges.contains(&(i, n))
                            && self.implies(value, truth, holds, &edges, &mut BTreeSet::new())
                        {
                            edges.insert((i, n));
                        }
                    }
                }
                if edges.len() == before {
                    return edges;
                }
            }
        }
        /// Can `value` be `truth` only if `holds` accepts a value that the run
        /// computed? Each edge in `edges` already has this property.
        fn implies(
            &self,
            value: &'a str,
            truth: bool,
            holds: &dyn Fn(&str, bool) -> bool,
            edges: &Edges,
            seen: &mut BTreeSet<(&'a str, bool)>,
        ) -> bool {
            if holds(value, truth) {
                return true;
            }
            let (true, Some(def)) = (seen.insert((value, truth)), self.def(value)) else {
                return false;
            };
            if let Some(input) = def.strip_prefix(IDENTITY) {
                return self.implies(input.strip_suffix(')').unwrap(), truth, holds, edges, seen);
            }
            // `x != 0` and `!x`, which is `x == 0`.
            if let Some(bit) = def
                .strip_prefix("zext i1 %")
                .and_then(|d| d.strip_suffix(" to i8"))
            {
                let test = self.def(bit).unwrap_or_default();
                let (same, operands) = match (
                    test.strip_prefix("icmp ne i8 %"),
                    test.strip_prefix("icmp eq i8 %"),
                ) {
                    (Some(operands), _) => (true, operands),
                    (_, Some(operands)) => (false, operands),
                    _ => return false,
                };
                let (input, zero) = operands.split_once(", ").unwrap();
                return self.constant(zero) == Some(0)
                    && self.implies(input, truth == same, holds, edges, seen);
            }
            if let Some(list) = def.strip_prefix("phi i8 ") {
                let own = self.lines[..self.defs[value]].iter().rev();
                let own = own.clone().find_map(|l| l.strip_suffix(':')).unwrap();
                let mut arms = 0usize;
                let mut rest = list;
                while let Some(open) = rest.find('[') {
                    let after_open = &rest[open + 1..];
                    let Some(close) = after_open.find(']') else {
                        return false;
                    };
                    let arm = after_open[..close].trim();
                    rest = &after_open[close + 1..];
                    let Some((val_raw, blk_raw)) = arm.split_once(',') else {
                        return false;
                    };
                    let val = val_raw.trim();
                    let Some(blk_name) = blk_raw.trim().strip_prefix('%') else {
                        return false;
                    };
                    let Some(&block) = self.labels.get(blk_name) else {
                        return false;
                    };
                    arms += 1;
                    if !self.reaches(0, &[], edges, &[block]) {
                        continue;
                    }
                    if let Some(constant) = self.constant(val) {
                        if (constant != 0) == truth {
                            return false;
                        }
                        continue;
                    }
                    let Some(input) = val.strip_prefix('%') else {
                        // `undef` and `poison` fail closed.
                        return false;
                    };
                    let tail = self.lines[block..].iter();
                    let branch = block + tail.take_while(|l| !l.starts_with("br ")).count();
                    // `a && b` takes the value of `a` on its false edge, and
                    // `a || b` takes it on its true edge.
                    let known = match self.targets(branch)[..] {
                        [yes, no] if self.flag(branch) == Some(input) && yes != no => {
                            Some(yes == own)
                        }
                        _ => None,
                    };
                    if known != Some(!truth) && !self.implies(input, truth, holds, edges, seen) {
                        return false;
                    }
                }
                return arms > 0 && !rest.contains('[');
            }
            // A local `bool`: each value that the function stores must qualify.
            let Some(address) = def.strip_prefix("load i8, ptr ") else {
                return false;
            };
            let address = address.split(',').next().unwrap();
            let Some(cell @ (Some(slot), Some(_))) = self.term(address) else {
                return false;
            };
            if !self.sizes.contains_key(slot) {
                return false;
            }
            let writes = self.writes.iter();
            let mut writes = writes.filter(|w| w.1.is_none_or(|object| object == slot));
            writes.clone().count() > 0
                && writes.all(|&(at, _)| {
                    if self.wipes_slot(at) {
                        return true;
                    }
                    let Some((stored, to)) = self.byte_store(at) else {
                        return false;
                    };
                    to == cell
                        && match self.constant(stored) {
                            Some(constant) => (constant != 0) != truth,
                            None => self.implies(&stored[1..], truth, holds, edges, seen),
                        }
                })
        }
        /// The value and the address of a one-byte store.
        fn byte_store(&self, at: usize) -> Option<(&'a str, Term<'a>)> {
            let (stored, to) = self.lines[at]
                .strip_prefix("store i8 ")?
                .split_once(", ptr ")?;
            Some((stored, self.term(to.split(',').next()?)?))
        }
        /// The wipe that the compiler adds for each enclave slot before a return.
        fn wipes_slot(&self, at: usize) -> bool {
            self.lines[at].starts_with("call void @llvm.memset.p0.i64(ptr align 1 %")
                && self.lines[at].contains(", i8 0, i64 ")
        }

        /// Is `word` the length of the slice argument `param`?
        fn is_length(&self, word: &str, param: &str) -> bool {
            let length = self.lengths[param];
            let follow = || {
                let def = self.def(word.strip_prefix('%')?)?;
                if let Some(product) = def.strip_prefix("mul i64 ") {
                    let (a, b) = product.split_once(", ")?;
                    return Some(self.constant(b) == Some(1) && self.is_length(a, param));
                }
                let from = def.strip_prefix("load i64, ptr ")?.split(',').next()?;
                let cell = self.term(from)?;
                // The function keeps the slice in a slot with the address at 0 and
                // the length at 8, and writes the slot once.
                let stores = self.find(|l| {
                    let store = l
                        .strip_prefix("store i64 ")
                        .and_then(|s| s.split_once(", ptr "));
                    store.is_some_and(|(_, to)| {
                        self.term(to.split(',').next().unwrap()) == Some((cell.0, Some(8)))
                    })
                });
                let [at] = stores[..] else {
                    return Some(false);
                };
                Some(
                    cell.1 == Some(8)
                        && self.lines[at].starts_with(&format!("store i64 {length}, ")),
                )
            };
            word == length || follow().unwrap_or(false)
        }
        /// The lines that end a volatile wipe of the complete slice `param`, and
        /// the edges that a run takes only if the slice is empty.
        fn slice_wipes(&self, param: &str) -> (Vec<usize>, Edges) {
            let mut wipes = vec![];
            let mut empty = Edges::new();
            for (i, line) in self.lines.iter().enumerate() {
                if line.starts_with("call void @llvm.memset.p0.i64(ptr %")
                    && line.ends_with(", i1 true)")
                {
                    let args = arguments(line);
                    let (address, len, end) = if args[2].1 == "1" {
                        self.byte_loop(i, args[0].1).unwrap()
                    } else {
                        (args[0].1, args[2].1, i)
                    };
                    if self.term(address) == Some((Some(param), Some(0)))
                        && args[1].1 == "0"
                        && self.is_length(len, param)
                    {
                        wipes.push(end);
                    }
                }
                if !line.starts_with("br i1 ") {
                    continue;
                }
                // The branch of the wipe itself, and `if out.len > 0`.
                let zero = |test: &str, op: &str| {
                    let operands = test.strip_prefix(op).and_then(|t| t.split_once(", "));
                    operands.is_some_and(|(len, zero)| {
                        self.constant(zero) == Some(0) && self.is_length(len, param)
                    })
                };
                if self
                    .condition(i)
                    .is_some_and(|test| zero(test, "icmp eq i64 "))
                {
                    empty.insert((i, 0));
                }
                let test = self.flag(i).and_then(|v| {
                    let bit = self.def(v)?.strip_prefix("zext i1 %")?;
                    self.def(bit.strip_suffix(" to i8")?)
                });
                if test.is_some_and(|test| zero(test, "icmp ugt i64 ")) {
                    empty.insert((i, 1));
                }
            }
            (wipes, empty)
        }
        /// Can a store or a call write to the slice `param`, or to an address that
        /// the scan cannot follow, on a path from `start` that has no later wipe
        /// before the return? The path takes no edge in `cut`, and it ends at a
        /// line in `stop`.
        fn rewritten(
            &self,
            start: usize,
            stop: &[usize],
            param: &str,
            wipes: &[usize],
            cut: &Edges,
        ) -> bool {
            let returns = self.find(|l| l.starts_with("ret "));
            let writes = self.writes.iter();
            let mut writes = writes.filter(|w| w.1.is_none_or(|object| object == param));
            writes.any(|&(at, _)| {
                !stop.contains(&at)
                    && self.reaches(start, stop, cut, &[at])
                    && self.reaches(at + 1, wipes, cut, &returns)
            })
        }
        /// Every path from the entry to a return clears all of the slice in
        /// pointer argument `index`, unless `check` accepted the call. Nothing
        /// writes to the slice after its last wipe.
        pub fn refusal_wipes(
            &self,
            function: &str,
            check: &Accept,
            index: usize,
            buffer: &'static str,
        ) -> Result<(), MutantFail> {
            let (mut done, mut cut) = self.slice_wipes(self.params[index]);
            match check {
                Accept::Result(check) => cut.extend(self.accepted(check)),
                Accept::Call(call) => done.extend(self.calls(call)),
            }
            let returns = self.find(|l| l.starts_with("ret "));
            let accepted = match check {
                Accept::Result(_) => vec![],
                Accept::Call(call) => self.calls(call),
            };
            if self.reaches(0, &done, &cut, &returns)
                || self.rewritten(0, &accepted, self.params[index], &done, &cut)
            {
                return Err(MutantFail::BufferWipe {
                    function: function.into(),
                    buffer,
                });
            }
            Ok(())
        }
        /// The value of each return that a run can reach from line `start` with
        /// zero in the one-byte slot `zero`. `None` is a value that can differ
        /// between runs. This is a constant propagation: nothing else is known at
        /// `start`, two paths that join keep only what both know, and a branch on
        /// a known value has one successor.
        fn returned(&self, start: usize, zero: &'a str) -> BTreeMap<usize, Option<i64>> {
            let mut before: BTreeMap<usize, Facts> = BTreeMap::new();
            let mut todo = vec![(start, Facts::from([(Fact::Cell(zero, 0), 0)]))];
            while let Some((i, mut facts)) = todo.pop() {
                if let Some(old) = before.get(&i) {
                    facts.retain(|fact, n| old.get(fact) == Some(n));
                    if facts == *old {
                        continue;
                    }
                }
                before.insert(i, facts.clone());
                let line = self.lines[i];
                assert!(!line.starts_with("switch "), "{line}");
                if line.starts_with("br ") {
                    let taken = line
                        .strip_prefix("br i1 ")
                        .and_then(|l| self.known(&facts, l.split_once(',')?.0));
                    for (n, label) in self.targets(i).into_iter().enumerate() {
                        if taken.is_none_or(|t| (t != 0) == (n == 0)) {
                            todo.push((self.labels[label], self.enter(&facts, i, label)));
                        }
                    }
                } else if !line.starts_with("ret ") && !line.starts_with("unreachable") {
                    self.step(&mut facts, i);
                    todo.push((i + 1, facts));
                }
            }
            let returns = before
                .into_iter()
                .filter_map(|(i, facts)| Some((i, self.lines[i].strip_prefix("ret ")?, facts)));
            returns
                .map(|(i, value, facts)| (i, self.known(&facts, value.rsplit(' ').next().unwrap())))
                .collect()
        }
        fn known(&self, facts: &Facts<'a>, word: &str) -> Option<i64> {
            let fact = word.strip_prefix('%').map(Fact::Value);
            let value = fact.and_then(|f| facts.get(&f).copied());
            value.or_else(|| self.constant(word))
        }
        /// The facts after the edge from the branch at line `at` to `label`. All
        /// `phi` nodes of the block take their values at the same time.
        fn enter(&self, facts: &Facts<'a>, at: usize, label: &str) -> Facts<'a> {
            let lines = self.lines[..at].iter().rev();
            let block = lines.clone().find_map(|l| l.strip_suffix(':')).unwrap();
            let mut out = facts.clone();
            let phis = self.lines[self.labels[label] + 1..].iter();
            for line in phis.take_while(|l| l.contains(" = phi ")) {
                let (name, arms) = line[1..].split_once(" = phi ").unwrap();
                let mut arms = arms.split('[').skip(1).map(|a| {
                    let (value, from) = a.split_once(']').unwrap().0.split_once(',').unwrap();
                    (value.trim(), from.trim())
                });
                let (value, _) = arms.find(|a| a.1[1..] == *block).unwrap();
                match self.known(facts, value) {
                    Some(n) => out.insert(Fact::Value(name), n),
                    None => out.remove(&Fact::Value(name)),
                };
            }
            out
        }
        /// Change the facts for a line that is not a branch or a return.
        fn step(&self, facts: &mut Facts<'a>, at: usize) {
            let line = self.lines[at];
            let forget = |facts: &mut Facts<'a>, object: Option<&str>| {
                facts.retain(|fact, _| match fact {
                    Fact::Value(_) => true,
                    Fact::Cell(slot, _) => object.is_some_and(|o| o != *slot),
                });
            };
            if line.starts_with("store ") {
                let to = line.split_once(", ptr ").unwrap().1;
                let to = self.term(to.split(',').next().unwrap());
                forget(facts, to.and_then(|t| t.0));
                if let Some((stored, (Some(slot), Some(offset)))) = self.byte_store(at)
                    && let Some(n) = self.known(facts, stored)
                {
                    facts.insert(Fact::Cell(slot, offset), n);
                }
                return;
            }
            for object in self.written(line) {
                forget(facts, object);
            }
            // `written` leaves out a clear, which also changes the cells.
            if line.contains("@llvm.memset.") {
                forget(facts, self.term(arguments(line)[0].1).and_then(|t| t.0));
            }
            let Some((name, def)) = line.strip_prefix('%').and_then(|l| l.split_once(" = ")) else {
                return;
            };
            if def.starts_with("phi ") {
                return; // `enter` did it.
            }
            let copied = def
                .strip_prefix(IDENTITY)
                .and_then(|d| d.strip_suffix(')'))
                .or_else(|| def.strip_prefix("zext i1 %")?.strip_suffix(" to i8"));
            let compared = |op: &str, equal: bool| {
                let (_, operands) = def.strip_prefix(op)?.split_once(' ')?;
                let (a, b) = operands.split_once(", ")?;
                let same = self.known(facts, a)? == self.known(facts, b)?;
                Some(i64::from(same == equal))
            };
            let loaded = || {
                let from = def.strip_prefix("load i8, ptr ")?.split(',').next()?;
                let (Some(slot), Some(offset)) = self.term(from)? else {
                    return None;
                };
                facts.get(&Fact::Cell(slot, offset)).copied()
            };
            let value = copied
                .and_then(|c| facts.get(&Fact::Value(c)).copied())
                .or_else(|| compared("icmp eq ", true))
                .or_else(|| compared("icmp ne ", false))
                .or_else(loaded);
            match value {
                Some(n) => facts.insert(Fact::Value(name), n),
                None => facts.remove(&Fact::Value(name)),
            };
        }
        /// A false result of the only call of `call`, which is in a loop, stays in
        /// a local `bool` until the return. Each return on that path gives `false`
        /// and leaves the slice in pointer argument `index` clear.
        pub fn failure_kept(
            &self,
            function: &str,
            call: &str,
            index: usize,
            buffer: &'static str,
        ) -> Result<(), MutantFail> {
            let ignored = || MutantFail::Ignored { call: call.into() };
            let [at] = self.calls(call)[..] else {
                panic!("calls of {call}")
            };
            let result = self.result(at);
            let returns = self.find(|l| l.starts_with("ret "));
            let next = [&returns[..], &[at]].concat();
            let failed = self.edges(&|value, truth| value == result && !truth);
            let passed = self.edges(&|value, truth| value == result && truth);
            let both = failed.union(&passed).copied().collect();
            // Each path from the call branches on its result.
            if failed.is_empty() || self.reaches(at + 1, &[], &both, &next) {
                return Err(ignored());
            }
            // The failed edge stores zero in one slot, and nothing sets it again.
            let holds = |slot: &str| {
                let writes = self.writes.iter().filter(|w| w.1 == Some(slot));
                let later: Vec<_> = writes
                    .map(|w| w.0)
                    .filter(|&w| self.reaches(at + 1, &[], &Edges::new(), &[w]))
                    .filter(|&w| !self.wipes_slot(w))
                    .collect();
                let zero = |w: &usize| {
                    self.byte_store(*w)
                        .is_some_and(|(v, to)| self.constant(v) == Some(0) && to.1 == Some(0))
                };
                let kept = !later.is_empty()
                    && later.iter().all(zero)
                    && failed.iter().all(|&(i, n)| {
                        let start = self.labels[self.targets(i)[n]];
                        !self.reaches(start, &later, &Edges::new(), &next)
                    });
                kept.then_some(later)
            };
            let bytes = self.sizes.iter().filter(|s| *s.1 == 1);
            let kept: Vec<_> = bytes
                .filter_map(|(slot, _)| Some((*slot, holds(slot)?)))
                .collect();
            let [(slot, stores)] = &kept[..] else {
                return Err(ignored());
            };
            // The slot is zero from here, so no path takes an edge that needs one.
            let set = self.edges(&|value, truth| {
                let from = self
                    .def(value)
                    .and_then(|d| d.strip_prefix("load i8, ptr "));
                let from = from.and_then(|a| self.term(a.split(',').next()?));
                truth && from == Some((Some(*slot), Some(0)))
            });
            let (wipes, empty) = self.slice_wipes(self.params[index]);
            let cut = set.union(&empty).copied().collect();
            for store in stores {
                assert!(self.reaches(store + 1, &[], &cut, &returns));
                // The caller must get `false`, and not only a clear output.
                let verdicts = self.returned(store + 1, slot);
                if verdicts.is_empty() || verdicts.values().any(|v| *v != Some(0)) {
                    return Err(ignored());
                }
                if self.reaches(store + 1, &wipes, &cut, &returns)
                    || self.rewritten(store + 1, &[], self.params[index], &wipes, &cut)
                {
                    return Err(MutantFail::BufferWipe {
                        function: function.into(),
                        buffer,
                    });
                }
            }
            Ok(())
        }
        /// The address in the first pointer argument of the call at a line.
        fn first(&self, at: usize) -> Option<Term<'a>> {
            let args = arguments(self.lines[at]);
            self.term(args.iter().find(|a| a.0 == "ptr").unwrap().1)
        }
        /// The slot of the local state, which is the first pointer argument of each
        /// call of `user`.
        fn state(&self, user: &str) -> &'a str {
            let users = self.calls(user);
            let state = self.first(users[0]);
            assert!(users.iter().all(|&at| self.first(at) == state));
            let Some((Some(slot), Some(0))) = state else {
                panic!("state for {user}")
            };
            slot
        }
        /// Each path from a write to the local state to a return calls `wipe` on
        /// it.
        pub fn state_wiped(
            &self,
            function: &str,
            user: &str,
            wipe: &str,
            size: u64,
        ) -> Result<(), MutantFail> {
            let slot = self.state(user);
            assert_eq!(self.sizes[slot], size);
            let calls = self.any_calls(wipe).into_iter();
            let wipes: Vec<_> = calls
                .filter(|&at| self.first(at) == Some((Some(slot), Some(0))))
                .collect();
            let returns = self.find(|l| l.starts_with("ret "));
            let writes = self.writes.iter();
            let mut writes = writes
                .filter(|w| w.1.is_none_or(|object| object == slot))
                .map(|w| w.0)
                .filter(|&at| !wipes.contains(&at) && !self.wipes_slot(at));
            if writes.any(|at| self.reaches(at + 1, &wipes, &Edges::new(), &returns)) {
                return Err(MutantFail::LocalWipe {
                    function: function.into(),
                    local: "st",
                    size,
                });
            }
            Ok(())
        }
        /// The address that a `load` with the result `word` reads.
        fn loaded(&self, word: &str) -> Option<Term<'a>> {
            let load = self.def(word.strip_prefix('%')?)?.strip_prefix("load i")?;
            self.term(load.split_once(", ptr ")?.1.split(',').next()?)
        }
        /// The slot of the local array with the bytes of `value`. The state is the
        /// argument of `user`. This looks only at the definition and the uses of
        /// the array, and not at its wipe: the function swaps the bytes of
        /// `value`, stores them, and copies them to the array. It then writes the
        /// bytes of the array to the padding or to the digest.
        fn encoded(&self, value: &Encoded, user: &str) -> &'a str {
            let state = self.state(user);
            let mut found = BTreeSet::new();
            for at in self.find(|l| l.contains(" = call i") && l.contains(" @llvm.bswap.i")) {
                let operand = arguments(self.lines[at])[0].1;
                let selected = match value {
                    Encoded::Bits(counter) => {
                        let def = self.def(&operand[1..]).unwrap();
                        def.strip_prefix("shl i64 ").is_some_and(|d| {
                            let (size, by) = d.split_once(", ").unwrap();
                            self.constant(by) == Some(3)
                                && self.loaded(size) == Some((Some(state), Some(*counter)))
                        })
                    }
                    // The index of the word is the variable of a loop.
                    Encoded::Word => self.loaded(operand) == Some((Some(state), None)),
                };
                if !selected {
                    continue;
                }
                let swapped = format!(" %{}, ptr ", self.result(at));
                let stores = self.find(|l| l.starts_with("store i") && l.contains(&swapped));
                let [store] = stores[..] else {
                    panic!("stores of {swapped}")
                };
                let to = self.lines[store].split_once(", ptr ").unwrap().1;
                let from = self.term(to.split(',').next().unwrap()).unwrap();
                assert!(from.0.is_some() && from.1 == Some(0), "{swapped}");
                let copies = self.find(|l| {
                    l.contains("@llvm.memmove.") && self.term(arguments(l)[1].1) == Some(from)
                });
                let [copy] = copies[..] else {
                    panic!("copies of {swapped}")
                };
                let args = arguments(self.lines[copy]);
                let Some((Some(slot), Some(0))) = self.term(args[0].1) else {
                    panic!("array for {swapped}")
                };
                let len = self.constant(args[2].1).unwrap();
                let sizes = [slot, from.0.unwrap()].map(|s| self.sizes[s]);
                assert_eq!(sizes, [u64::try_from(len).unwrap(); 2]);
                found.insert(slot);
            }
            let found: Vec<_> = found.into_iter().collect();
            let [slot] = found[..] else {
                panic!("arrays: {found:?}")
            };
            let reads = self.find(|l| {
                let name = l.split_once(" = load i8, ptr ").map(|l| l.0);
                name.is_some_and(|n| self.loaded(n).is_some_and(|t| t.0 == Some(slot)))
            });
            assert!(!reads.is_empty(), "no reads of {slot}");
            for read in reads {
                let byte = format!("store i8 %{}, ptr ", self.result(read));
                let stores = self.find(|l| l.starts_with(&byte));
                let [store] = stores[..] else {
                    panic!("uses of {byte}")
                };
                let to = self.byte_store(store).unwrap().1.0.unwrap();
                match value {
                    Encoded::Bits(_) => assert_eq!(to, state, "padding"),
                    // The function returns the local digest in its first argument.
                    Encoded::Word => {
                        let digest = self.find(|l| {
                            l.contains("@llvm.memmove.")
                                && self.term(arguments(l)[0].1)
                                    == Some((Some(self.params[0]), Some(0)))
                                && self.term(arguments(l)[1].1) == Some((Some(to), Some(0)))
                        });
                        assert_eq!(digest.len(), 1, "digest");
                    }
                }
            }
            slot
        }
        /// The two local arrays of a finalizer have a `secure_zero` on each path
        /// from a write to a return. `word` is the size of a word of the state.
        pub fn arrays_wiped(
            &self,
            function: &str,
            user: &str,
            counter: i64,
            word: u64,
        ) -> Result<(), MutantFail> {
            let arrays = [
                ("word", word, self.encoded(&Encoded::Word, user)),
                ("bits", 8, self.encoded(&Encoded::Bits(counter), user)),
            ];
            assert_ne!(arrays[0].2, arrays[1].2, "{function}");
            for (local, size, slot) in arrays {
                assert_eq!(self.sizes[slot], size, "{function} {local}");
                if !self.wiped(slot, None) {
                    return Err(MutantFail::LocalWipe {
                        function: function.into(),
                        local,
                        size,
                    });
                }
            }
            Ok(())
        }
    }
    /// What shows that a function did not refuse a call.
    pub enum Accept {
        /// A true result of this function.
        Result(&'static str),
        /// A call of this function.
        Call(&'static str),
    }
    /// The name of a local buffer, the call and the pointer argument that show
    /// its stack slot, and its size.
    pub type Buffer = (&'static str, &'static str, usize, u64);
    /// A function, the call that starts the secret part of it (or its entry),
    /// and the buffers that hold secrets after that point.
    pub type Contract = (&'static str, Option<&'static str>, &'static [Buffer]);
    pub fn local_wipes(program: &Program, contracts: &[Contract]) -> Result<(), MutantFail> {
        for &(function, after, buffers) in contracts {
            let f = program.function(function);
            let start = after.map(|callee| {
                let [call] = f.calls(callee)[..] else {
                    panic!("calls of {callee}")
                };
                call + 1
            });
            let slots: BTreeSet<_> = buffers.iter().map(|b| f.slot(b)).collect();
            assert_eq!(slots.len(), buffers.len(), "{function} shares a slot");
            for buffer in buffers {
                let &(local, _, _, size) = buffer;
                if !f.wiped(f.slot(buffer), start) {
                    return Err(MutantFail::LocalWipe {
                        function: function.into(),
                        local,
                        size,
                    });
                }
            }
        }
        Ok(())
    }
    /// A name, the changed library text and the failure that it must cause.
    pub type Mutant = (String, String, MutantFail);
    /// The release IR of the host and of the freestanding target must pass
    /// `check`, and each changed text of the module must fail in both.
    pub fn kill(
        prefix: &str,
        subject: &Subject,
        mutants: &[Mutant],
        runs: &Runs,
        check: impl Fn(&Program) -> Result<(), MutantFail> + Sync,
    ) {
        each(mutants, |(what, text, expected)| {
            for target in [None, Some(super::X86)] {
                let lane = target.unwrap_or("the host");
                super::killed(
                    &format!("{prefix} {what}, LLVM IR for {lane}"),
                    &subject.control,
                    &text.as_str(),
                    |text| check(&emit(subject.program, &[(subject.module, *text)], target)),
                    expected,
                );
                runs.record(what, lane, "LLVM IR");
            }
        });
    }
}

/// Lane 1: the streaming and one-shot `@enclave` hashes (M152).
mod hash {
    use super::{
        Bytes, Case, Defect, Extra, FILL, IR_LANES, Kind, MODES, MutantFail, Oracle, Runs,
        STD_HASH, Seed, Subject, alter, check, find, kill, llvm, wasi,
    };
    use std::fmt::Write;

    /// The digest, the chaining value, the counter and the block.
    const ROOM: usize = 264;
    const UPDATE: u32 = 0;
    const ONE_SHOT: u32 = 1;
    const WIPE: u32 = 2;
    const PROGRAM: &str = r#"module m
import std.crypto.hash {probe155}
export "C" fn probe(let d:cap Declassify,copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 probe155(op,raw,extra,inout out,d)
}"#;
    /// The state fields are private, so the control adds this probe to the module.
    const PROBE: &str = r"
fn load155(let raw:Slice[u8],copy i:usize)->u64{
 from_le_bytes_u64([raw[i],raw[i+1],raw[i+2],raw[i+3],raw[i+4],raw[i+5],raw[i+6],raw[i+7]])
}
fn store155(copy word:u64,inout out:MutSlice[u8]){
 let bytes=to_le_bytes_u64(word);
 for i in 0..8{out[i]=bytes[i];}
}
";
    const ALG: &str = r"
fn runNN(copy act:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8],let d:cap Declassify)->u32{
 if act==1u32{
  var h=shaNN_enclave(extra);
  for i in 0..DIGESTusize{out[i]=declassify(h[i],d);}
  secure_zero(inout h[..]);
  return 1u32;
 }
 var st=shaNN_enclave_init();
 for i in 0..8{st.h[i]=load155(raw,i*8) as WORD;}
 st.SIZE=load155(raw,64usize);
 for i in 0..BLOCKusize{st.block[i]=raw[72+i];}
 var ok=true;
 var seen=BLOCKusize;
 if act==0u32{
  ok=declassify(shaNN_enclave_update(inout st,extra),d);
  var h=shaNN_enclave_finalize(st);
  for i in 0..DIGESTusize{out[i]=declassify(h[i],d);}
  secure_zero(inout h[..]);
  if ok{seen=(declassify(st.SIZE,d) as usize)%BLOCKusize;}
 }else{
  shaNN_enclave_wipe(inout st);
 }
 for i in 0..8{
  let word=declassify(st.h[i],d) as u64;
  let at=64usize+i*8;
  store155(word,inout out[at..at+8]);
 }
 let size=declassify(st.SIZE,d);
 store155(size,inout out[128..136]);
 for i in 0..seen{out[136+i]=declassify(st.block[i],d);}
 if ok{1u32}else{0u32}
}
";
    const ENTRY: &str = r"
pub fn probe155(copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8],let d:cap Declassify)->u32{
 let act=op/3u32;
 if op%3u32==0u32{return run256(act,raw,extra,inout out,d);}
 if op%3u32==1u32{return run384(act,raw,extra,inout out,d);}
 run512(act,raw,extra,inout out,d)
}
";
    struct Alg {
        /// The position is also the number of the operation in the oracle.
        op: u32,
        bits: usize,
        block: usize,
        max: u64,
        /// The first chaining value.
        iv: [u64; 8],
        /// The digest of a synthetic transcript of the largest size. Its last
        /// partial block is zero except for A5 in the last byte. M152 derives
        /// these pins with a separate compression function.
        limit: &'static str,
    }
    const ALGS: [Alg; 3] = [
        Alg {
            op: 0,
            bits: 256,
            block: 64,
            max: (1 << 61) - 1,
            iv: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            limit: "b970f61c1bd08780fb8ead27795e4f598d294891c1d9db0e27cd7897ff69b93c",
        },
        Alg {
            op: 1,
            bits: 384,
            block: 128,
            max: u64::MAX,
            iv: [
                0xcbbb_9d5d_c105_9ed8,
                0x629a_292a_367c_d507,
                0x9159_015a_3070_dd17,
                0x152f_ecd8_f70e_5939,
                0x6733_2667_ffc0_0b31,
                0x8eb4_4a87_6858_1511,
                0xdb0c_2e0d_64f9_8fa7,
                0x47b5_481d_befa_4fa4,
            ],
            limit: "cad3c34eb1fc1983a8762bb9b903a4c1d3b5877c06ae909a002d16838d75dd022c2c27a517b0c34a016f4dc625bc8029",
        },
        Alg {
            op: 2,
            bits: 512,
            block: 128,
            max: u64::MAX,
            iv: [
                0x6a09_e667_f3bc_c908,
                0xbb67_ae85_84ca_a73b,
                0x3c6e_f372_fe94_f82b,
                0xa54f_f53a_5f1d_36f1,
                0x510e_527f_ade6_82d1,
                0x9b05_688c_2b3e_6c1f,
                0x1f83_d9ab_fb41_bd6b,
                0x5be0_cd19_137e_2179,
            ],
            limit: "9927a31ca664b9db712fe3d5e2fec991c94832edfa659238034026a5d0a987c7e567ca9de5bdb7af4619c4b9a379b46d30e0e53cf6e2020a2ceca718810e55ee",
        },
    ];
    impl Alg {
        fn digest(&self) -> usize {
            self.bits / 8
        }
        fn size(&self) -> &'static str {
            if self.bits == 384 { "size" } else { "size[0]" }
        }
        fn name(&self, what: &str) -> String {
            format!("SHA-{}: {what}", self.bits)
        }
        /// The probe of this algorithm.
        fn probe(&self) -> String {
            ALG.replace("NN", &self.bits.to_string())
                .replace("DIGEST", &self.digest().to_string())
                .replace("BLOCK", &self.block.to_string())
                .replace("SIZE", self.size())
                .replace("WORD", if self.bits == 256 { "u32" } else { "u64" })
        }
        /// Feed `input` to a state. The model refuses input that does not fit in
        /// the counter and then keeps the state.
        fn update(&self, oracle: &mut Oracle, name: &str, state: &State, input: &[u8]) -> Case {
            let len = input.len() as u64;
            let ok = state.size <= self.max && len <= self.max - state.size;
            let raw = state.raw();
            let input: Bytes = input.to_vec();
            let text = if ok { &input[..] } else { &[] };
            let answer = oracle.ask(self.op, 256, [&raw, text, &[], &[]]);
            let mut output = answer[..self.digest()].to_vec();
            output.resize(64, FILL);
            let (size, chain, block) = if ok {
                let size = state.size + len;
                let used = usize::try_from(size % self.block as u64).unwrap();
                (size, &answer[64..128], &answer[128..128 + used])
            } else {
                (state.size, &raw[..64], &raw[72..72 + self.block])
            };
            output.extend(chain);
            output.extend(size.to_le_bytes());
            output.extend(block);
            output.resize(ROOM, FILL);
            Case {
                name: self.name(name),
                op: self.op + 3 * UPDATE,
                raw,
                extra: Extra::Bytes(input),
                verdict: ok.into(),
                output,
            }
        }
        fn one_shot(&self, oracle: &mut Oracle, name: &str, input: &[u8]) -> Case {
            let empty = self.start().raw();
            let answer = oracle.ask(self.op, 256, [&empty, input, &[], &[]]);
            let mut output = answer[..self.digest()].to_vec();
            output.resize(ROOM, FILL);
            Case {
                name: self.name(name),
                op: self.op + 3 * ONE_SHOT,
                raw: vec![],
                extra: Extra::Bytes(input.to_vec()),
                verdict: 1,
                output,
            }
        }
        /// Every field of the state is zero after a wipe.
        fn wipe(&self, state: &State) -> Case {
            let mut output = vec![FILL; 64];
            output.resize(136 + self.block, 0);
            output.resize(ROOM, FILL);
            Case {
                name: self.name("wiped state"),
                op: self.op + 3 * WIPE,
                raw: state.raw(),
                extra: Extra::Bytes(vec![]),
                verdict: 1,
                output,
            }
        }
        fn start(&self) -> State {
            State {
                chain: self.iv,
                size: 0,
                block: [0; 128],
            }
        }
        /// A state from random words. The model does not need a message for it.
        fn random(&self, seed: &mut Seed, size: u64) -> State {
            let mask = if self.bits == 256 {
                u64::from(u32::MAX)
            } else {
                u64::MAX
            };
            let mut block = seed.bytes();
            block[self.block..].fill(0);
            State {
                chain: std::array::from_fn(|_| seed.next() & mask),
                size,
                block,
            }
        }
        /// The inputs at the limit of the counter, and ordinary ones.
        fn cases(&self, oracle: &mut Oracle, seed: &mut Seed) -> Vec<Case> {
            let mut pinned = self.start();
            pinned.size = self.max;
            pinned.block[self.block - 2] = 0xa5;
            let pin = self.update(oracle, "largest message", &pinned, &[]);
            let hex = pin.output[..self.digest()]
                .iter()
                .fold(String::new(), |mut s, b| {
                    write!(s, "{b:02x}").unwrap();
                    s
                });
            assert_eq!(hex, self.limit, "SHA-{}", self.bits);
            let near = |back: u64| self.max - back;
            let mut cases = vec![pin];
            for (name, back, len) in [
                ("last legal byte", 1, 1),
                ("first rejected byte", 0, 1),
                ("two bytes for one", 1, 2),
                ("empty input at the limit", 0, 0),
                ("a block for less", self.block as u64 - 1, self.block),
            ] {
                let state = self.random(seed, near(back));
                let input: Bytes = (0..len).map(|_| seed.byte()).collect();
                cases.push(self.update(oracle, name, &state, &input));
            }
            if self.max < u64::MAX {
                let state = self.random(seed, self.max + 1);
                cases.push(self.update(oracle, "state over the limit", &state, &[]));
            }
            let filled = self.random(seed, near(3));
            cases.push(self.wipe(&filled));
            // One padding block, two of them, and a complete block.
            let short = self.block - self.block / 8;
            for len in [0, 1, short - 1, short, self.block - 1, self.block, 200] {
                let input: Bytes = (0..len).map(|_| seed.byte()).collect();
                cases.push(self.one_shot(oracle, &format!("message of {len}"), &input));
                cases.push(self.update(oracle, &format!("stream of {len}"), &self.start(), &input));
            }
            cases
        }
    }
    /// The words of the state in the widest type of the three.
    struct State {
        chain: [u64; 8],
        size: u64,
        block: [u8; 128],
    }
    impl State {
        fn raw(&self) -> Bytes {
            let chain = self.chain.iter().flat_map(|w| w.to_le_bytes());
            let head = chain.chain(self.size.to_le_bytes());
            head.chain(self.block).collect()
        }
    }
    fn control() -> String {
        let probes: String = ALGS.iter().map(Alg::probe).collect();
        format!("{}\n{PROBE}{probes}{ENTRY}", STD_HASH.trim_end())
    }

    #[test]
    fn seeded_hash_states() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let mut cases = vec![];
        for alg in &ALGS {
            cases.extend(alg.cases(&mut oracle, &mut seed));
        }
        let fixed = cases.len();
        for trial in 0..240 {
            let alg = &ALGS[trial % 3];
            // Half of the counters are next to the limit.
            let back = seed.below(300);
            let any = seed.next();
            let size = seed.pick(&[alg.max - back, any & alg.max]);
            let state = alg.random(&mut seed, size);
            let len = seed.index(300);
            let input: Bytes = (0..len).map(|_| seed.byte()).collect();
            let name = format!("trial {trial}, {len} bytes after {size:#x}");
            cases.push(alg.update(&mut oracle, &name, &state, &input));
        }
        let accepted = cases[fixed..].iter().filter(|c| c.verdict == 1).count();
        eprintln!("{accepted} of 240 seeded updates accepted");
        assert!((120..=230).contains(&accepted), "{accepted}");
        let control = control();
        let subject = Subject {
            module: "std.crypto.hash",
            control: &control,
            program: PROGRAM,
        };
        let dir = wasi::temp();
        subject.build(&dir.0, &[]);
        let cases: Vec<_> = cases.iter().collect();
        for mode in MODES {
            let got = check(&dir.0, &format!("control{mode}"), mode, &cases);
            assert_eq!(got, Ok(()));
        }
    }

    /// The guard of an update, up to the first byte that it reads.
    fn guard(alg: &Alg) -> String {
        let limit = if alg.bits == 256 { "SHA256" } else { "SHA512" };
        format!(
            "    var ok = size <= {limit}_ENCLAVE_MAX_BYTES;\n    if ok {{\n        ok = (input.len as u64) <= {limit}_ENCLAVE_MAX_BYTES - size;\n    }}\n"
        )
    }
    /// Pad through `update`, as `core.hash` does. This is correct until the
    /// padding does not fit in the counter.
    fn charged(alg: &Alg) -> String {
        let (n, size, block) = (alg.bits, alg.size(), alg.block);
        let field = block / 8;
        let short = block - field;
        let high = if n == 256 {
            String::new()
        } else {
            format!("    pad[room + 7] = (st.{size} >> 61) as u8;\n")
        };
        format!(
            "    var bits = to_be_bytes_u64(st.{size} << 3);
    var pad: [u8; {}]@enclave = [0u8; {}];
    pad[0] = 128u8;
    var room = {short}usize - pos % {short}usize;
    if pos >= {short}usize {{
        room = {}usize - pos;
    }}
{high}    for i in 0..8 {{
        pad[room + {} + i] = bits[i];
    }}
    let charged = sha{n}_enclave_update(inout st, pad[..room + {field}]);
    secure_zero(inout pad[..]);
",
            2 * block,
            2 * block,
            block + short,
            field - 8,
        )
    }
    #[test]
    fn m155_01_hash_source_mutants() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let control = control();
        let mut cases = vec![];
        for alg in &ALGS {
            cases.extend(alg.cases(&mut oracle, &mut seed));
        }
        let mut defects = vec![];
        for alg in &ALGS {
            let (n, size) = (alg.bits, alg.size());
            let case = |name: &str| find(&cases, &alg.name(name));
            let update = format!("pub fn sha{n}_enclave_update(");
            let finalize = format!("pub fn sha{n}_enclave_finalize(");
            let wipe = format!("pub fn sha{n}_enclave_wipe(");
            let mut add = |what: &str, text: String, target: &str, kind| {
                defects.push(Defect {
                    what: alg.name(what),
                    text,
                    cases: vec![case(target)],
                    kind,
                });
            };
            // Without the guard, the checked `+` of a 64-bit counter still traps.
            // A trap is not the result that the caller must get.
            add(
                "no length check",
                alter(&control, &update, &guard(alg), "    let ok = true;\n"),
                "first rejected byte",
                if n == 256 {
                    Kind::Verdict(1)
                } else {
                    Kind::Trap
                },
            );
            let count = format!("        st.{size} = size + (input.len as u64);\n");
            let wraps = if n == 256 {
                "wrapping_add_u64(size, input.len as u64) & SHA256_ENCLAVE_MAX_BYTES"
            } else {
                "wrapping_add_u64(size, input.len as u64)"
            };
            let text = alter(&control, &update, &guard(alg), "    let ok = true;\n");
            add(
                "counter wraps",
                alter(
                    &text,
                    &update,
                    &count,
                    &format!("        st.{size} = {wraps};\n"),
                ),
                "two bytes for one",
                Kind::Verdict(1),
            );
            let start = control.find(&finalize).unwrap();
            let body = &control[start..];
            let from = body.find("    st.block[pos] = 128u8;").unwrap();
            let to = body.find("    var out: [u8;").unwrap();
            add(
                "padding charged to the counter",
                alter(&control, &finalize, &body[from..to], &charged(alg)),
                "largest message",
                Kind::Output,
            );
            // The block after `0x80` must be zero in the second padding block.
            add(
                "stale block after the first padding block",
                alter(
                    &control,
                    &finalize,
                    "        secure_zero(inout st.block[..]);\n",
                    "",
                ),
                &format!("stream of {}", alg.block - 1),
                Kind::Output,
            );
            for (field, line) in [
                ("h", "\n    secure_zero(inout st.h[..]);".to_owned()),
                ("block", "\n    secure_zero(inout st.block[..]);".to_owned()),
                (
                    "size",
                    if n == 384 {
                        "\n    st.size = 0u64;".to_owned()
                    } else {
                        "\n    secure_zero(inout st.size[..]);".to_owned()
                    },
                ),
            ] {
                add(
                    &format!("wipe keeps `{field}`"),
                    alter(&control, &wipe, &line, ""),
                    "wiped state",
                    Kind::Output,
                );
            }
        }
        // A state over the limit is only possible for SHA-256.
        defects.push(Defect {
            what: "SHA-256: state over the limit not checked".into(),
            text: alter(
                &control,
                "pub fn sha256_enclave_update(",
                "var ok = size <= SHA256_ENCLAVE_MAX_BYTES;",
                "var ok: bool@enclave = true;",
            ),
            cases: vec![find(&cases, "SHA-256: state over the limit")],
            kind: Kind::Trap,
        });
        let valid: Vec<_> = cases
            .iter()
            .filter(|c| {
                c.name.ends_with(" of 0")
                    || c.name.ends_with(" of 1")
                    || c.name.ends_with(" of 200")
            })
            .collect();
        assert_eq!(valid.len(), 18);
        let subject = Subject {
            module: "std.crypto.hash",
            control: &control,
            program: PROGRAM,
        };
        let runs = Runs::new("M155-01");
        kill("M155-01", &subject, &valid, &defects, &runs);
        runs.finish();
    }

    /// The size of the state, the offset of its counter and the size of a word.
    fn layout(n: usize) -> (u64, i64, u64) {
        if n == 256 {
            (104, 96, 4)
        } else {
            (200, 192, 8)
        }
    }
    fn contract(p: &llvm::Program) -> Result<(), MutantFail> {
        for alg in &ALGS {
            let n = alg.bits;
            let (size, counter, word) = layout(n);
            let compress = if n == 256 {
                "sha256_compress_enclave"
            } else {
                "sha512_compress_enclave"
            };
            let wipe = format!("sha{n}_enclave_wipe");
            let name = format!("sha{n}_enclave_finalize");
            let finalize = p.function(&name);
            finalize.state_wiped(&name, compress, &wipe, size)?;
            finalize.arrays_wiped(&name, compress, counter, word)?;
            let name = format!("sha{n}_enclave");
            let update = format!("{name}_update");
            p.function(&name).state_wiped(&name, &update, &wipe, size)?;
        }
        Ok(())
    }
    /// The arrays of a finalizer and the lines that wipe them.
    const ARRAYS: [(&str, &str); 2] = [
        ("word", "        secure_zero(inout word[..]);\n"),
        ("bits", "    secure_zero(inout bits[..]);\n"),
    ];
    /// The wipe of another local with the same size does not count. The number of
    /// wiped arrays of that size stays the same in each of these.
    #[test]
    fn wrong_slot_wipe_fails() {
        const CONTROLS: &[&str] = &[
            "SHA-256 wipes another array for `word`",
            "SHA-256 wipes another array for `bits`",
            "SHA-384 wipes another array for `word`",
            "SHA-384 wipes another array for `bits`",
            "SHA-512 wipes another array for `word`",
            "SHA-512 wipes another array for `bits`",
        ];
        let _seed = Seed::new();
        let control = control();
        let subject = Subject {
            module: "std.crypto.hash",
            control: &control,
            program: PROGRAM,
        };
        let edits = ALGS
            .iter()
            .flat_map(|alg| ARRAYS.map(|(local, line)| (alg.bits, local, line)));
        let mutants: Vec<_> = CONTROLS
            .iter()
            .zip(edits)
            .map(|(what, (n, local, line))| {
                assert!(what.contains(&n.to_string()) && what.contains(local));
                let function = format!("sha{n}_enclave_finalize");
                let size = if local == "word" { layout(n).2 } else { 8 };
                let indent = &line[..line.len() - line.trim_start().len()];
                let other = format!(
                    "{indent}var other: [u8; {size}]@enclave = [0u8; {size}];\n{}",
                    line.replace(local, "other")
                );
                let text = alter(&control, &format!("pub fn {function}("), line, &other);
                for target in [None, Some(super::X86)] {
                    let count = |text: &str| {
                        llvm::emit(PROGRAM, &[("std.crypto.hash", text)], target)
                            .function(&function)
                            .wipes_of(size)
                    };
                    assert_eq!(count(&control), count(&text), "{what}");
                }
                let fail = MutantFail::LocalWipe {
                    function,
                    local,
                    size,
                };
                ((*what).to_owned(), text, fail)
            })
            .collect();
        let runs = Runs::with("array controls", IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill("control", &subject, &mutants, &runs, contract);
        runs.finish();
    }
    /// The outputs cannot show a secret that stays on the stack.
    #[test]
    fn m155_02_hash_local_wipes() {
        let _seed = Seed::new();
        let control = control();
        let mut mutants = vec![];
        for alg in &ALGS {
            let n = alg.bits;
            let (size, _, word) = layout(n);
            let function = format!("sha{n}_enclave_finalize");
            let start = format!("pub fn {function}(");
            let state = format!("    sha{n}_enclave_wipe(inout st);\n");
            let mut add = |function: &str, what: &str, text: String, local, size| {
                let expected = MutantFail::LocalWipe {
                    function: function.into(),
                    local,
                    size,
                };
                mutants.push((format!("{function} keeps `{what}`"), text, expected));
            };
            add(
                &function,
                "st",
                alter(&control, &start, &state, ""),
                "st",
                size,
            );
            for (local, line, size) in ARRAYS.map(|(local, line)| {
                let size = if local == "word" { word } else { 8 };
                (local, line, size)
            }) {
                add(
                    &function,
                    local,
                    alter(&control, &start, line, ""),
                    local,
                    size,
                );
            }
            let function = format!("sha{n}_enclave");
            let last = format!("{state}    result\n");
            let start = format!("pub fn {function}(");
            let text = alter(&control, &start, last.trim_end(), "    result");
            add(&function, "st", text, "st", size);
        }
        let subject = Subject {
            module: "std.crypto.hash",
            control: &control,
            program: PROGRAM,
        };
        let runs = Runs::new("M155-02");
        llvm::kill("M155-02", &subject, &mutants, &runs, contract);
        runs.finish();
    }
}

/// Lane 1: HMAC and HKDF with `@enclave` messages (M152).
mod hkdf {
    use super::{
        Case, Defect, Extra, FILL, IR_LANES, Kind, MutantFail, Oracle, Runs, SECRET_FILL, STD_HKDF,
        Seed, Subject, alter, find, kill, llvm,
    };

    const ROOM: usize = 12_300;
    const PROGRAM: &str = r#"module m
import std.crypto.hkdf {hkdf_sha256_input_ok,hkdf_sha384_input_ok,hkdf_expand_work_ok,hmac_sha256_enclave,hmac_sha384_enclave,hkdf_expand_sha256_enclave,hkdf_expand_sha384_enclave}
fn word(let raw:Slice[u8],copy i:usize)->usize{
 from_le_bytes_u64([raw[i],raw[i+1],raw[i+2],raw[i+3],raw[i+4],raw[i+5],raw[i+6],raw[i+7]]) as usize
}
export "C" fn probe(let d:cap Declassify,copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 if op==4u32{
  let a=word(raw,0usize);let b=word(raw,8usize);let c=word(raw,16usize);let e=word(raw,24usize);
  var bits=0u32;
  if declassify(hkdf_sha256_input_ok(b,c,e),d){bits=bits|1u32;}
  if declassify(hkdf_sha384_input_ok(b,c,e),d){bits=bits|2u32;}
  if declassify(hkdf_expand_work_ok(a,b,c,e),d){bits=bits|4u32;}
  return bits;
 }
 let kl=raw.len-8usize;
 let ol=word(raw,0usize);
 var key:[u8;300]@enclave=[0u8;300];
 var okm:[u8;12300]@enclave=[165u8;12300];
 for i in 0..kl{key[i]=raw[8+i];}
 var ok=false;
 if op==0u32{ok=hmac_sha256_enclave(key[..kl],extra,inout okm[..ol],d);}
 if op==1u32{ok=hmac_sha384_enclave(key[..kl],extra,inout okm[..ol],d);}
 if op==2u32{ok=hkdf_expand_sha256_enclave(key[..kl],extra,inout okm[..ol],d);}
 if op==3u32{ok=hkdf_expand_sha384_enclave(key[..kl],extra,inout okm[..ol],d);}
 for i in 0..12300{out[i]=declassify(okm[i],d);}
 secure_zero(inout key[..]);
 secure_zero(inout okm[..]);
 if ok{1u32}else{0u32}
}"#;
    const PREDICATES: u32 = 4;
    const MAX: u64 = 64 << 20;
    #[derive(Clone, Copy)]
    struct Alg {
        op: u32,
        bits: usize,
        digest: u64,
        block: u64,
        /// The terminator and the length field, rounded for the block count.
        pad: u64,
    }
    const ALGS: [Alg; 2] = [
        Alg {
            op: 0,
            bits: 256,
            digest: 32,
            block: 64,
            pad: 72,
        },
        Alg {
            op: 1,
            bits: 384,
            digest: 48,
            block: 128,
            pad: 144,
        },
    ];
    impl Alg {
        /// Count the compressions of each HMAC in turn.
        fn work(&self, prk: u64, info: u64, okm: u64) -> bool {
            if prk < self.digest || prk > MAX || info > MAX || okm > 255 * self.digest {
                return false;
            }
            let blocks = |bytes: u64| (bytes + self.pad) / self.block;
            let total: u64 = (0..okm.div_ceil(self.digest))
                .map(|k| {
                    let previous = if k == 0 { 0 } else { self.digest };
                    let key = if prk > self.block { blocks(prk) } else { 0 };
                    let inner = blocks(self.block + previous + info + 1);
                    key + inner + blocks(self.block + self.digest)
                })
                .sum();
            total <= MAX / self.block
        }
        /// The first length of `info` that is too much work for a call.
        fn over(&self, prk: u64, okm: u64) -> u64 {
            let (mut low, mut high) = (0, MAX + 1);
            assert!(self.work(prk, low, okm) && !self.work(prk, high, okm));
            while high - low > 1 {
                let middle = u64::midpoint(low, high);
                if self.work(prk, middle, okm) {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            high
        }
        fn name(&self, what: &str) -> String {
            format!("SHA-{}: {what}", self.bits)
        }
        fn case(&self, expand: bool, name: &str, key: &[u8], extra: Extra, size: usize) -> Case {
            Case {
                name: self.name(name),
                op: self.op + 2 * u32::from(expand),
                raw: [&(size as u64).to_le_bytes()[..], key].concat(),
                extra,
                verdict: 0,
                output: [vec![0; size], vec![SECRET_FILL; ROOM - size]].concat(),
            }
        }
        /// A call that the model accepts.
        fn call(
            &self,
            oracle: &mut Oracle,
            expand: bool,
            name: &str,
            [key, text]: [&[u8]; 2],
            size: usize,
        ) -> Case {
            let mut case = self.case(expand, name, key, Extra::Bytes(text.into()), size);
            let op = if expand { 20 } else { 10 } + self.op;
            case.verdict = 1;
            case.output[..size].copy_from_slice(&oracle.ask(op, size, [key, text, &[], &[]]));
            case
        }
        /// The predicates with the hash length of this algorithm.
        fn predicates(&self, name: &str, prk: u64, info: u64, okm: u64) -> Case {
            // The input predicates get the last three words.
            let input = [prk, info, okm].iter().all(|n| *n <= MAX);
            let bits = (u32::from(input) * 3) | (u32::from(self.work(prk, info, okm)) << 2);
            let words = [self.digest, prk, info, okm];
            Case {
                name: self.name(name),
                op: PREDICATES,
                raw: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
                extra: Extra::Bytes(vec![]),
                verdict: bits,
                output: vec![FILL; ROOM],
            }
        }
        fn cases(&self, oracle: &mut Oracle, seed: &mut Seed) -> Vec<Case> {
            let digest = usize::try_from(self.digest).unwrap();
            let bytes: [u8; 300] = seed.bytes();
            let (key, text) = bytes.split_at(150);
            let prk = &key[..digest];
            let mut cases = vec![
                self.call(oracle, false, "valid HMAC", [prk, text], digest),
                self.call(oracle, false, "HMAC with a long key", [key, text], digest),
                self.call(oracle, false, "HMAC of nothing", [&[], &[]], digest),
                self.call(oracle, true, "valid block", [prk, text], digest),
                self.call(oracle, true, "part of a block", [prk, text], 7),
                self.call(oracle, true, "no output", [prk, text], 0),
                self.call(oracle, true, "five blocks", [prk, text], 4 * digest + 5),
                self.call(oracle, true, "long PRK", [key, text], 2 * digest),
                self.call(oracle, true, "255 blocks", [prk, text], 255 * digest),
            ];
            let text = || Extra::Bytes(text.into());
            cases.extend([
                self.case(false, "short output", prk, text(), digest - 1),
                self.case(false, "long output", prk, text(), digest + 1),
                self.case(true, "short PRK", &prk[1..], text(), digest),
                self.case(true, "256 blocks", prk, text(), 255 * digest + 1),
                self.case(
                    false,
                    "message over 64 MiB",
                    prk,
                    Extra::Forged(MAX + 1),
                    digest,
                ),
                self.case(
                    true,
                    "info over the budget",
                    prk,
                    Extra::Forged(self.over(self.digest, self.digest)),
                    digest,
                ),
            ]);
            for (name, prk, okm) in [
                ("one block", self.digest, self.digest),
                ("two blocks", self.digest, self.digest + 1),
                ("255 blocks", self.digest, 255 * self.digest),
                ("long PRK", self.block + 1, 3 * self.digest),
            ] {
                let over = self.over(prk, okm);
                cases.push(self.predicates(&format!("{name}, last budget"), prk, over - 1, okm));
                cases.push(self.predicates(&format!("{name}, over budget"), prk, over, okm));
            }
            for (name, prk, info, okm) in [
                ("largest inputs", MAX, MAX, 0),
                ("key limit + 1", MAX + 1, 0, 0),
                ("data limit + 1", MAX, MAX + 1, 0),
                ("info limit + 1", MAX, 0, MAX + 1),
                ("largest words", u64::MAX, u64::MAX, u64::MAX),
            ] {
                cases.push(self.predicates(name, prk, info, okm));
            }
            cases
        }
    }
    fn all_cases(oracle: &mut Oracle, seed: &mut Seed) -> Vec<Case> {
        // One HMAC block less than the budget, so this pins the exact boundary.
        assert_eq!(ALGS[0].over(32, 32), 67_108_663);
        ALGS.iter()
            .flat_map(|alg| alg.cases(oracle, seed))
            .collect()
    }
    fn subject(control: &str) -> Subject<'_> {
        Subject {
            module: "std.crypto.hkdf",
            control,
            program: PROGRAM,
        }
    }
    #[test]
    fn seeded_openssl_differential() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let mut cases = all_cases(&mut oracle, &mut seed);
        for trial in 0..160 {
            let alg = &ALGS[trial % 2];
            let digest = usize::try_from(alg.digest).unwrap();
            let bytes: [u8; 600] = seed.bytes();
            let (key, text) = bytes.split_at(300);
            let expand = seed.byte() & 1 == 0;
            let low = if expand { digest } else { 0 };
            let key = &key[..low + seed.index(300 - low)];
            let text = &text[..seed.index(300)];
            let size = if expand { seed.index(600) } else { digest };
            let name = format!(
                "trial {trial}, expand {expand}, {} and {} to {size}",
                key.len(),
                text.len()
            );
            cases.push(alg.call(&mut oracle, expand, &name, [key, text], size));
            let near = |seed: &mut Seed| MAX - 600 + seed.below(1_200);
            let words = [near(&mut seed), near(&mut seed), seed.below(16_000)];
            let prk = seed.pick(&[alg.digest, alg.block + 1, words[0]]);
            cases.push(alg.predicates(&format!("words {trial}"), prk, words[1], words[2]));
        }
        subject(STD_HKDF).agrees(&cases);
    }
    /// The library with a MAC that fails for the second block of an expansion. No
    /// input reaches this state, because the budget check comes first.
    fn late_failure() -> String {
        ALGS.iter().fold(STD_HKDF.to_owned(), |text, alg| {
            alter(
                &text,
                &format!("fn mac{}(", alg.bits),
                ") -> bool {\n",
                ") -> bool {\n    if declassify(counter == 2usize, d) {\n        secure_zero(inout out);\n        return false;\n    }\n",
            )
        })
    }
    struct Edit {
        what: String,
        text: String,
        target: &'static str,
        kind: Kind,
        fail: MutantFail,
    }
    /// The defects that both the outputs and the LLVM IR must show, in `base`.
    fn shared(base: &str, late: bool) -> Vec<Edit> {
        let mut out = vec![];
        for alg in &ALGS {
            let n = alg.bits;
            let digest = alg.digest;
            let (mac, expand) = (format!("mac{n}"), format!("expand{n}"));
            let mut add = |function: &str, what: &str, from: &str, to: &str, target, kind, fail| {
                out.push(Edit {
                    what: format!("{function} {what}"),
                    text: alter(base, &format!("fn {function}("), from, to),
                    target,
                    kind,
                    fail,
                });
            };
            let kept = |function: &str, buffer| MutantFail::BufferWipe {
                function: function.into(),
                buffer,
            };
            if late {
                add(
                    &expand,
                    "ignores a MAC failure",
                    &format!(
                        "        if !mac{n}(prk, prev[..used], info, k + 1, inout next[..], d) {{\n            good = false;\n        }}\n"
                    ),
                    &format!(
                        "        let _ = mac{n}(prk, prev[..used], info, k + 1, inout next[..], d);\n"
                    ),
                    "late MAC failure",
                    Kind::Verdict(1),
                    MutantFail::Ignored { call: mac.clone() },
                );
                add(
                    &expand,
                    "keeps the output after a MAC failure",
                    "    if !ok {\n        secure_zero(inout okm);\n    }\n",
                    "",
                    "late MAC failure",
                    Kind::Output,
                    kept(&expand, "okm"),
                );
                continue;
            }
            add(
                &mac,
                &format!("without hkdf_sha{n}_input_ok"),
                &format!(" && hkdf_sha{n}_input_ok(key.len, data.len, info.len)"),
                "",
                "message over 64 MiB",
                Kind::Overread,
                MutantFail::Unchecked {
                    call: format!("digest{n}"),
                },
            );
            add(
                &expand,
                "without hkdf_expand_work_ok",
                &format!("hkdf_expand_work_ok({digest}usize, prk.len, info.len, okm.len)"),
                &format!(
                    "prk.len >= {digest}usize && okm.len <= {}usize",
                    255 * digest
                ),
                "info over the budget",
                Kind::Overread,
                MutantFail::Unchecked { call: mac.clone() },
            );
            add(
                &mac,
                "keeps the output after a refusal",
                "        if out.len > 0usize {\n            secure_zero(inout out);\n        }\n",
                "",
                "short output",
                Kind::Output,
                kept(&mac, "out"),
            );
            add(
                &expand,
                "keeps the output after a refusal",
                "        if okm.len > 0usize {\n            secure_zero(inout okm);\n        }\n",
                "",
                "short PRK",
                Kind::Output,
                kept(&expand, "okm"),
            );
        }
        out
    }
    /// The algorithm of a mutant, from the number in the name of its function.
    fn target<'a>(cases: &'a [Case], edit: &Edit) -> &'a Case {
        let n = if edit.what.contains("256 ") { 256 } else { 384 };
        find(cases, &format!("SHA-{n}: {}", edit.target))
    }
    #[test]
    fn m155_03_hkdf_source_mutants() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let mut cases = all_cases(&mut oracle, &mut seed);
        for alg in &ALGS {
            let digest = usize::try_from(alg.digest).unwrap();
            // Three blocks, so the loop continues after the failure.
            let text = Extra::Bytes(seed.bytes::<20>().into());
            let key: [u8; 48] = seed.bytes();
            let bad = alg.case(true, "late MAC failure", &key, text, 3 * digest);
            cases.push(bad);
        }
        let runs = Runs::new("M155-03");
        // A bit for each of the three predicates. Without the first check of the
        // budget, `budget - first` traps.
        let limits = [
            (
                "hkdf_sha256_input_ok",
                "key_len <= HKDF_MAX_INPUT_BYTES",
                "SHA-256: key limit + 1",
                Kind::Verdict(1),
            ),
            (
                "hkdf_sha384_input_ok",
                "info_len <= HKDF_MAX_INPUT_BYTES",
                "SHA-384: info limit + 1",
                Kind::Verdict(2),
            ),
            (
                "hkdf_expand_work_ok",
                "ok = first <= budget",
                "SHA-256: one block, over budget",
                Kind::Trap,
            ),
            (
                "hkdf_expand_work_ok",
                "ok = repeats <= (budget - first) / later",
                "SHA-384: 255 blocks, over budget",
                Kind::Verdict(7),
            ),
        ];
        let late = late_failure();
        for (control, is_late) in [(STD_HKDF, false), (&late, true)] {
            let edits = shared(control, is_late);
            let mut defects: Vec<_> = edits
                .iter()
                .map(|e| Defect {
                    what: e.what.clone(),
                    text: e.text.clone(),
                    cases: vec![target(&cases, e)],
                    kind: e.kind,
                })
                .collect();
            if !is_late {
                defects.extend(limits.map(|(function, from, case, kind)| Defect {
                    what: format!("{function}: `{from}` off by one"),
                    text: alter(
                        control,
                        &format!("pub fn {function}("),
                        from,
                        &format!("{from} + 1usize"),
                    ),
                    cases: vec![find(&cases, case)],
                    kind,
                }));
            }
            // Only calls with one block work in both controls.
            let valid: Vec<_> = ["valid HMAC", "HMAC with a long key", "valid block"]
                .iter()
                .chain(&["part of a block", "no output", "one block, last budget"])
                .flat_map(|name| ["SHA-256", "SHA-384"].map(|alg| format!("{alg}: {name}")))
                .map(|name| find(&cases, &name))
                .collect();
            kill("M155-03", &subject(control), &valid, &defects, &runs);
        }
        runs.finish();
    }
    fn contract(p: &llvm::Program) -> Result<(), MutantFail> {
        for alg in &ALGS {
            let (work, input) = (
                "hkdf_expand_work_ok",
                if alg.bits == 256 {
                    "hkdf_sha256_input_ok"
                } else {
                    "hkdf_sha384_input_ok"
                },
            );
            let (mac, expand) = (format!("mac{}", alg.bits), format!("expand{}", alg.bits));
            let f = p.function(&mac);
            f.guarded(input, &format!("digest{}", alg.bits))?;
            f.refusal_wipes(&mac, &llvm::Accept::Result(input), 3, "out")?;
            let f = p.function(&expand);
            f.guarded(work, &mac)?;
            f.refusal_wipes(&expand, &llvm::Accept::Result(work), 2, "okm")?;
            f.failure_kept(&expand, &mac, 2, "okm")?;
        }
        Ok(())
    }
    #[test]
    fn m155_04_hkdf_guards_and_wipes() {
        let _seed = Seed::new();
        // The LLVM IR shows a dropped result without an injected fault.
        let mutants: Vec<_> = [false, true]
            .into_iter()
            .flat_map(|late| shared(STD_HKDF, late))
            .map(|e| (e.what, e.text, e.fail))
            .collect();
        let runs = Runs::new("M155-04");
        llvm::kill("M155-04", &subject(STD_HKDF), &mutants, &runs, contract);
        runs.finish();
    }
    /// The expansion still clears its output after a failed MAC, but it returns
    /// `true`.
    #[test]
    fn failed_mac_must_return_false() {
        const CONTROLS: &[&str] = &[
            "expand256 returns true after a MAC failure",
            "expand384 returns true after a MAC failure",
        ];
        let _seed = Seed::new();
        let last = "        secure_zero(inout okm);\n    }\n    ok";
        let mutants: Vec<_> = CONTROLS
            .iter()
            .zip(&ALGS)
            .map(|(what, alg)| {
                let start = format!("fn expand{}(", alg.bits);
                let to = format!("{}true", last.strip_suffix("ok").unwrap());
                let fail = MutantFail::Ignored {
                    call: format!("mac{}", alg.bits),
                };
                ((*what).to_owned(), alter(STD_HKDF, &start, last, &to), fail)
            })
            .collect();
        let runs = Runs::with("verdict controls", IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill("control", &subject(STD_HKDF), &mutants, &runs, contract);
        runs.finish();
    }
    /// The complete wipe is there, but a store or a call then writes to the output
    /// before the function returns `false`.
    #[test]
    fn write_after_wipe_fails() {
        const CONTROLS: &[&str] = &[
            "mac256 stores a byte after a refusal",
            "expand256 stores a byte after a refusal",
            "expand256 stores a byte after a MAC failure",
            "expand256 calls a hash after a MAC failure",
            "mac384 stores a byte after a refusal",
            "expand384 stores a byte after a refusal",
            "expand384 stores a byte after a MAC failure",
            "expand384 calls a hash after a MAC failure",
        ];
        let _seed = Seed::new();
        let refused = |buffer: &str| {
            let wipe = format!("            secure_zero(inout {buffer});\n");
            let store = format!("{wipe}            {buffer}[0] = 1u8;\n");
            (wipe, store)
        };
        let failed = "    if !ok {\n        secure_zero(inout okm);\n";
        let store = "        if okm.len > 0usize {\n            okm[0] = 1u8;\n        }\n";
        let edits = ALGS.iter().flat_map(|alg| {
            let n = alg.bits;
            let call = format!("        digest{n}(prk, info, info, 0usize, inout okm);\n");
            let after = |text: &str| (failed.to_owned(), format!("{failed}{text}"));
            [
                (format!("mac{n}"), "out", refused("out")),
                (format!("expand{n}"), "okm", refused("okm")),
                (format!("expand{n}"), "okm", after(store)),
                (format!("expand{n}"), "okm", after(&call)),
            ]
        });
        let mutants: Vec<_> = CONTROLS
            .iter()
            .zip(edits)
            .map(|(what, (function, buffer, (from, to)))| {
                assert!(what.starts_with(&function));
                let text = alter(STD_HKDF, &format!("fn {function}("), &from, &to);
                (
                    (*what).to_owned(),
                    text,
                    MutantFail::BufferWipe { function, buffer },
                )
            })
            .collect();
        let runs = Runs::with("write controls", IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill("control", &subject(STD_HKDF), &mutants, &runs, contract);
        runs.finish();
        // Descriptor-alias negative control: passing a local descriptor holding the
        // output address to a callee after the final wipe must still fail BufferWipe.
        let desc_ir = concat!(
            "define i8 @desc_probe(ptr %okm, i64 %len) {\n",
            "entry:\n",
            "  %desc = alloca i8, i64 16\n",
            "  store ptr %okm, ptr %desc\n",
            "  %ok = call i8 @check_input(i64 %len)\n",
            "  %ok1 = icmp ne i8 %ok, 0\n",
            "  br i1 %ok1, label %accept, label %refuse\n",
            "accept:\n",
            "  ret i8 1\n",
            "refuse:\n",
            "  %empty = icmp eq i64 %len, 0\n",
            "  br i1 %empty, label %done, label %wipe\n",
            "wipe:\n",
            "  %idx = phi i64 [0, %refuse], [%next, %wipe]\n",
            "  %p = getelementptr i8, ptr %okm, i64 %idx\n",
            "  call void @llvm.memset.p0.i64(ptr %p, i8 0, i64 1, i1 true)\n",
            "  %next = add i64 %idx, 1\n",
            "  %end = icmp eq i64 %next, %len\n",
            "  br i1 %end, label %after, label %wipe\n",
            "after:\n",
            "  call void @sneaky_desc_writer(ptr %desc)\n",
            "  br label %done\n",
            "done:\n",
            "  ret i8 0\n",
            "}\n",
        );
        let desc_prog = llvm::Program::from_ir(
            desc_ir,
            &[("desc_probe", "desc_probe"), ("check_input", "check_input")],
        );
        let desc_fn = desc_prog.function("desc_probe");
        assert_eq!(
            desc_fn.refusal_wipes("desc_probe", &llvm::Accept::Result("check_input"), 0, "okm"),
            Err(MutantFail::BufferWipe {
                function: "desc_probe".to_owned(),
                buffer: "okm",
            })
        );
        let clean_ir = desc_ir.replace("  call void @sneaky_desc_writer(ptr %desc)\n", "");
        let clean_prog = llvm::Program::from_ir(
            &clean_ir,
            &[("desc_probe", "desc_probe"), ("check_input", "check_input")],
        );
        let clean_fn = clean_prog.function("desc_probe");
        assert_eq!(
            clean_fn.refusal_wipes("desc_probe", &llvm::Accept::Result("check_input"), 0, "okm"),
            Ok(())
        );
    }
    /// The result of the MAC still reaches a branch in each of these, but it does
    /// not decide the result of the expansion.
    #[test]
    fn mac_result_must_reach_return() {
        const CONTROLS: &[&str] = &[
            "next block hides the failure",
            "success hides the failure",
            "failure is success",
            "last block only",
        ];
        let _seed = Seed::new();
        let start = "fn expand256(";
        let check = "        if !mac256(prk, prev[..used], info, k + 1, inout next[..], d) {\n            good = false;\n        }\n";
        let edits = [
            check.replace("        if !mac", "        good = true;\n        if !mac"),
            check.replace(
                "good = false;\n        }",
                "good = false;\n        } else {\n            good = true;\n        }",
            ),
            check.replace("if !mac", "if mac"),
            check.replace(
                "good = false;",
                "if k + 1 == (okm.len + 31) / 32 {\n                good = false;\n            }",
            ),
        ];
        let mutants: Vec<_> = CONTROLS
            .iter()
            .zip(edits)
            .map(|(what, to)| {
                let fail = MutantFail::Ignored {
                    call: "mac256".into(),
                };
                ((*what).to_owned(), alter(STD_HKDF, start, check, &to), fail)
            })
            .collect();
        let runs = Runs::with("MAC controls", IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill("control", &subject(STD_HKDF), &mutants, &runs, contract);
        runs.finish();
    }
}

/// Lane 1: AES-128-GCM with `@enclave` plaintext (M152).
mod aead {
    use super::{
        Bytes, Case, Defect, Extra, FILL, IR_LANES, Kind, MutantFail, Oracle, Runs, SECRET_FILL,
        STD_AEAD, Seed, Subject, alter, find, kill, llvm,
    };

    /// The longest text with room for one more byte on both sides.
    const TEXT: usize = 1_100;
    const ROOM: usize = TEXT + 24;
    const PROGRAM: &str = r#"module m
import std.crypto.aead {aes128_gcm_open_enclave,aes128_gcm_seal_enclave}
export "C" fn probe(let d:cap Declassify,copy op:u32,let raw:Slice[u8],let aad:Slice[u8],inout out:MutSlice[u8])->u32{
 let kl=raw[0] as usize;
 let nl=raw[1] as usize;
 let tl=raw[2] as usize;
 let cl=(raw[4] as usize)+(raw[5] as usize)*256;
 let pl=(raw[6] as usize)+(raw[7] as usize)*256;
 var key:[u8;64]@enclave=[0u8;64];
 var text:[u8;1100]@enclave=[165u8;1100];
 for i in 0..kl{key[i]=raw[i+8usize];}
 let head=kl+8usize;
 let at=head+nl;
 let nonce=raw[head..at];
 var ok=false;
 if op==1u32{
  ok=aes128_gcm_open_enclave(key[..kl],nonce,aad,raw[at+tl..at+tl+cl],raw[at..at+tl],inout text[..pl],d);
  for i in 0..1100{out[i]=declassify(text[i],d);}
 }else{
  for i in 0..pl{text[i]=raw[at+i];}
  var tag=[99u8;24];
  for i in 0..cl{out[i]=165u8;}
  for i in 0..tl{tag[i]=165u8;}
  ok=aes128_gcm_seal_enclave(key[..kl],nonce,aad,text[..pl],inout out[..cl],inout tag[..tl],d);
  for i in 0..24{out[i+1100usize]=tag[i];}
 }
 secure_zero(inout key[..]);
 secure_zero(inout text[..]);
 if ok{1u32}else{0u32}
}"#;
    const SUBJECT: Subject = Subject {
        module: "std.crypto.aead",
        control: STD_AEAD,
        program: PROGRAM,
    };
    /// One genuine message. Longer fields have a valid first part.
    #[derive(Clone)]
    struct Message {
        /// The key, the nonce, the tag, the AAD and the ciphertext.
        parts: [Bytes; 5],
        plain: Bytes,
    }
    impl Message {
        fn new(oracle: &mut Oracle, seed: &mut Seed, len: usize, aad: usize) -> Self {
            let (key, nonce) = (seed.bytes::<16>(), seed.bytes::<12>());
            let aad: Bytes = (0..aad).map(|_| seed.byte()).collect();
            let plain: Bytes = (0..len).map(|_| seed.byte()).collect();
            let mut cipher = oracle.ask(30, len + 16, [&key, &nonce, &aad, &plain]);
            let tag = cipher.split_off(len);
            Self {
                parts: [key.into(), nonce.into(), tag, aad, cipher],
                plain,
            }
        }
        fn raw(&self, sizes: [usize; 3], tail: [&[u8]; 2]) -> Bytes {
            let [tag, cipher, plain] = sizes;
            let byte = |n: usize| u8::try_from(n).unwrap();
            let half = |n: usize| u16::try_from(n).unwrap().to_le_bytes();
            let [key, nonce, ..] = &self.parts;
            let head = [byte(key.len()), byte(nonce.len()), byte(tag), 0];
            let sizes = [half(cipher), half(plain)].concat();
            [&head[..], &sizes, key, nonce, tail[0], tail[1]].concat()
        }
        /// `open` with a plaintext buffer of `len` bytes. A refused call clears
        /// that whole buffer and nothing after it.
        fn open(&self, name: &str, len: usize, ok: bool) -> Case {
            let [_, _, tag, aad, cipher] = &self.parts;
            let mut output = if ok { self.plain.clone() } else { vec![0; len] };
            output.resize(TEXT, SECRET_FILL);
            output.resize(ROOM, FILL);
            Case {
                name: format!("open {name}"),
                op: 1,
                raw: self.raw([tag.len(), cipher.len(), len], [tag, cipher]),
                extra: Extra::Bytes(aad.clone()),
                verdict: ok.into(),
                output,
            }
        }
        /// `seal` into `cipher` and `tag` bytes. A refused call clears both.
        fn seal(&self, name: &str, cipher: usize, tag: usize, ok: bool) -> Case {
            let [_, _, right, aad, text] = &self.parts;
            let mut output = if ok { text.clone() } else { vec![0; cipher] };
            output.resize(TEXT, FILL);
            output.extend(if ok { right.clone() } else { vec![0; tag] });
            output.resize(ROOM, FILL);
            Case {
                name: format!("seal {name}"),
                op: 0,
                raw: self.raw([tag, cipher, self.plain.len()], [&self.plain, &[]]),
                extra: Extra::Bytes(aad.clone()),
                verdict: ok.into(),
                output,
            }
        }
        fn valid(&self, name: &str) -> [Case; 2] {
            let n = self.plain.len();
            [self.open(name, n, true), self.seal(name, n, 16, true)]
        }
        fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
            let mut m = self.clone();
            change(&mut m);
            m
        }
    }
    /// Each refused length and each one-bit change, with its own name.
    fn named(m: &Message) -> Vec<Case> {
        let n = m.plain.len();
        let mut cases = vec![];
        for (field, name, size) in [(0, "key", 16), (1, "nonce", 12), (2, "tag", 16)] {
            for len in [0, size - 1, size + 1, 32] {
                let bad = m.with(|m| m.parts[field].resize(len, 1));
                let name = format!("{name} of {len}");
                // A longer tag does not fit in the output of `seal`.
                let tag = bad.parts[2].len();
                cases.push(bad.open(&name, n, false));
                if tag <= 24 {
                    cases.push(bad.seal(&name, n, tag, false));
                }
            }
        }
        for len in [n - 1, n + 1] {
            let name = format!("text of {len} for {n}");
            cases.push(m.open(&name, len, false));
            cases.push(m.seal(&name, len, 16, false));
        }
        for (field, name) in ["key", "nonce", "tag", "AAD", "ciphertext"]
            .into_iter()
            .enumerate()
        {
            for last in [false, true] {
                let bad = m.with(|m| {
                    let part = &mut m.parts[field];
                    let at = if last { part.len() - 1 } else { 0 };
                    part[at] ^= 1;
                });
                let name = format!("{} {name} byte", if last { "last" } else { "first" });
                cases.push(bad.open(&name, n, false));
            }
        }
        cases
    }
    #[test]
    fn seeded_openssl_differential() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let mut cases = vec![];
        for len in [0, 1, 15, 16, 17, 63, 64, 65, 1_024] {
            let aad = seed.index(80);
            let m = Message::new(&mut oracle, &mut seed, len, aad);
            cases.extend(m.valid(&format!("message of {len}")));
        }
        cases.extend(named(&Message::new(&mut oracle, &mut seed, 65, 19)));
        for trial in 0..200 {
            let len = 1 + seed.index(TEXT - 1);
            let aad = 1 + seed.index(200);
            let m = Message::new(&mut oracle, &mut seed, len, aad);
            let field = seed.index(5);
            let bad = m.with(|m| {
                let at = seed.index(m.parts[field].len());
                m.parts[field][at] ^= 1 << seed.below(8);
            });
            let name = format!("trial {trial}, {len} bytes, {aad} of AAD");
            cases.extend(m.valid(&name));
            cases.push(bad.open(&format!("{name}, field {field}"), len, false));
        }
        SUBJECT.agrees(&cases);
    }

    const OPEN: &str = "pub fn aes128_gcm_open_enclave(";
    const SEAL: &str = "pub fn aes128_gcm_seal_enclave(";
    const RELEASE: &str = "gcrypt_to_enclave(keys, 10usize, nonce, ciphertext, inout plaintext);";
    const VERDICT: &str = "    let ok = ct_eq_enclave(expected[..], tag, d);\n";
    /// The decryption before the tag check, with the wipe of the failed edge.
    fn early() -> String {
        let text = alter(STD_AEAD, OPEN, &format!("        {RELEASE}\n"), "");
        alter(&text, OPEN, VERDICT, &format!("    {RELEASE}\n{VERDICT}"))
    }
    /// Each wipe of an output buffer in a call that fails.
    fn wipes() -> [(&'static str, String, &'static str, MutantFail); 4] {
        let fail = |op: &str, buffer| MutantFail::BufferWipe {
            function: format!("aes128_gcm_{op}_enclave"),
            buffer,
        };
        [
            (
                "open: no wipe after a bad length",
                alter(
                    STD_AEAD,
                    OPEN,
                    "        secure_zero(inout plaintext);\n        return false;",
                    "        return false;",
                ),
                "open key of 17",
                fail("open", "plaintext"),
            ),
            (
                "open: no wipe after a bad tag",
                alter(
                    STD_AEAD,
                    OPEN,
                    "    } else {\n        secure_zero(inout plaintext);\n    }",
                    "    }",
                ),
                "open last ciphertext byte",
                fail("open", "plaintext"),
            ),
            (
                "seal: ciphertext not wiped",
                alter(
                    STD_AEAD,
                    SEAL,
                    "        secure_zero(inout ciphertext);\n",
                    "",
                ),
                "seal nonce of 13",
                fail("seal", "ciphertext"),
            ),
            (
                "seal: tag not wiped",
                alter(STD_AEAD, SEAL, "        secure_zero(inout tag);\n", ""),
                "seal nonce of 13",
                fail("seal", "tag"),
            ),
        ]
    }
    #[test]
    fn m155_05_aes128_gcm_source_mutants() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let m = Message::new(&mut oracle, &mut seed, 65, 19);
        let cases = named(&m);
        let mut defects: Vec<_> = wipes()
            .into_iter()
            .map(|(what, text, case, _)| (what, text, case, Kind::Output))
            .collect();
        let gate = format!(
            "    if ok {{\n        {RELEASE}\n    }} else {{\n        secure_zero(inout plaintext);\n    }}"
        );
        let release = format!("    {RELEASE}");
        for (function, what, from, to, case, kind) in [
            (
                OPEN,
                "open: plaintext released after a bad tag",
                &gate[..],
                &release[..],
                "open first tag byte",
                Kind::Output,
            ),
            (
                OPEN,
                "open: last tag byte not checked",
                "ct_eq_enclave(expected[..], tag, d)",
                "ct_eq_enclave(expected[..15], tag[..15], d)",
                "open last tag byte",
                Kind::Verdict(1),
            ),
            (
                OPEN,
                "open: key length not checked",
                "!declassify(key.len == 16usize, d) || ",
                "",
                "open key of 17",
                Kind::Verdict(1),
            ),
            (
                SEAL,
                "seal: key length not checked",
                "!declassify(key.len == 16usize, d) || ",
                "",
                "seal key of 17",
                Kind::Verdict(1),
            ),
        ] {
            defects.push((what, alter(STD_AEAD, function, from, to), case, kind));
        }
        let defects: Vec<_> = defects
            .into_iter()
            .map(|(what, text, case, kind)| Defect {
                what: format!("aes128_gcm {what}"),
                text,
                cases: vec![find(&cases, case)],
                kind,
            })
            .collect();
        let valid = m.valid("valid");
        let valid: Vec<_> = valid.iter().collect();
        let runs = Runs::new("M155-05");
        kill("M155-05", &SUBJECT, &valid, &defects, &runs);
        runs.finish();
    }

    const WIPES: [llvm::Contract; 2] = [
        ("aes128_gcm_open_enclave", Some("schedule"), LOCALS),
        ("aes128_gcm_seal_enclave", Some("schedule"), LOCALS),
    ];
    const LOCALS: &[llvm::Buffer] = &[("keys", "schedule", 1, 240), ("expected", "gtag", 4, 16)];
    fn contract(p: &llvm::Program) -> Result<(), MutantFail> {
        llvm::local_wipes(p, &WIPES)?;
        let name = "aes128_gcm_open_enclave";
        let open = p.function(name);
        open.tag_checked("gtag", "gcrypt_to_enclave")?;
        open.refusal_wipes(name, &llvm::Accept::Result("ct_eq_enclave"), 5, "plaintext")?;
        let name = "aes128_gcm_seal_enclave";
        let seal = p.function(name);
        for (index, buffer) in [(4, "ciphertext"), (5, "tag")] {
            seal.refusal_wipes(name, &llvm::Accept::Call("schedule"), index, buffer)?;
        }
        Ok(())
    }
    fn unchecked() -> MutantFail {
        MutantFail::Unchecked {
            call: "gcrypt_to_enclave".into(),
        }
    }
    #[test]
    fn m155_06_tag_before_decrypt_and_wipes() {
        let _seed = Seed::new();
        let mut mutants = vec![(
            "aes128_gcm open: decrypts before the tag check".to_owned(),
            early(),
            unchecked(),
        )];
        for (what, text, _, fail) in wipes() {
            mutants.push((format!("aes128_gcm {what}"), text, fail));
        }
        for (function, _, buffers) in WIPES {
            for &(local, _, _, size) in buffers {
                let fail = MutantFail::LocalWipe {
                    function: function.into(),
                    local,
                    size,
                };
                let line = format!("    secure_zero(inout {local}[..]);\n");
                let text = alter(STD_AEAD, &format!("pub fn {function}("), &line, "");
                mutants.push((format!("{function} keeps `{local}`"), text, fail));
            }
        }
        let runs = Runs::new("M155-06");
        llvm::kill("M155-06", &SUBJECT, &mutants, &runs, contract);
        runs.finish();
    }
    /// The tag comparison still runs before the release in each of these, but its
    /// result does not decide the release.
    #[test]
    fn tag_result_must_gate_release() {
        const CONTROLS: &[&str] = &[
            "decrypts after the two paths join",
            "decrypts on the failed edge too",
            "ignores the result",
            "inverts the result",
            "releases on either edge",
            "compares the tag with itself",
        ];
        let _seed = Seed::new();
        let gate = format!("    if ok {{\n        {RELEASE}\n");
        let joined = alter(STD_AEAD, OPEN, &format!("        {RELEASE}\n"), "");
        let locals = "    secure_zero(inout keys[..]);\n";
        let failed = "    } else {\n";
        let texts = [
            alter(&joined, OPEN, locals, &format!("    {RELEASE}\n{locals}")),
            alter(
                STD_AEAD,
                OPEN,
                failed,
                &format!("{failed}        {RELEASE}\n"),
            ),
            alter(
                STD_AEAD,
                OPEN,
                &gate,
                &gate.replace("if ok", "if nonce.len == 12usize"),
            ),
            alter(STD_AEAD, OPEN, &gate, &gate.replace("if ok", "if !ok")),
            alter(
                STD_AEAD,
                OPEN,
                &gate,
                &gate.replace("if ok", "if ok || nonce.len == 12usize"),
            ),
            alter(
                STD_AEAD,
                OPEN,
                "ct_eq_enclave(expected[..], tag, d)",
                "ct_eq_enclave(expected[..], expected[..], d)",
            ),
        ];
        let mutants: Vec<_> = CONTROLS
            .iter()
            .zip(texts)
            .map(|(what, text)| ((*what).to_owned(), text, unchecked()))
            .collect();
        let runs = Runs::with("tag controls", IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill("control", &SUBJECT, &mutants, &runs, contract);
        runs.finish();
    }
}

/// Lane 2: the SEV-SNP certificate table verifiers (M153). OpenSSL 3 signs the
/// synthetic reports, certificates and CRLs. The keys and signatures are new in
/// each run, and the seed selects the fields and the entries of the table.
#[allow(clippy::duplicate_mod)]
mod table {
    use super::{
        Case, Defect, Extra, FILL, Kind, Runs, STD_TEE, Seed, Subject, alter, find, kill,
        tee_abi_ref,
    };
    include!("common/tdx_quote.rs");
    include!("common/snp_vlek.rs");

    /// The probe input is eight lengths and then the parts.
    const PROGRAM: &str = r#"module m
import std.tee {verify_sev_snp_report_with_cert_table,verified_snp_measurement,verified_snp_report_data,verify_sev_snp_report_with_vlek_cert_table,verified_snp_vlek_measurement,verified_snp_vlek_report_data}
fn at(let raw:Slice[u8],copy n:usize)->usize{
 var p=32usize;
 for i in 0..n{p=p+(from_le_bytes_u32([raw[i*4],raw[i*4+1],raw[i*4+2],raw[i*4+3]]) as usize);}
 p
}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 let now=1800000000u64;
 let report=raw[32..at(raw,1usize)];
 let certs=raw[at(raw,1usize)..at(raw,2usize)];
 let ark=raw[at(raw,2usize)..at(raw,3usize)];
 let crl=raw[at(raw,3usize)..at(raw,4usize)];
 let data=raw[at(raw,4usize)..at(raw,5usize)];
 let measurement=raw[at(raw,5usize)..at(raw,6usize)];
 let csp=raw[at(raw,6usize)..at(raw,7usize)];
 if op==1u32{
  return match verify_sev_snp_report_with_vlek_cert_table(report,certs,ark,crl,now,0u8,csp,data,measurement,1u64){
   Option::None=>0u32,
   Option::Some(id)=>{
    let m=verified_snp_vlek_measurement(id);
    let r=verified_snp_vlek_report_data(id);
    if ct_eq_bytes(m[..],measurement)==1u8 && ct_eq_bytes(r[..],data)==1u8{1u32}else{2u32}
   }
  };
 }
 match verify_sev_snp_report_with_cert_table(report,certs,ark,crl,now,0u8,data,measurement,1u64){
  Option::None=>0u32,
  Option::Some(id)=>{
   let m=verified_snp_measurement(id);
   let r=verified_snp_report_data(id);
   if ct_eq_bytes(m[..],measurement)==1u8 && ct_eq_bytes(r[..],data)==1u8{1u32}else{2u32}
  }
 }
}"#;
    const NAMES: [&str; 2] = ["VCEK", "VLEK"];
    /// A certificate or CRL that the host or the policy can choose.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Item {
        Absent,
        Good,
        /// Signed by a root that the policy does not trust.
        Rogue,
        /// A genuine CRL with the serial number of the issuer.
        Revoked,
    }
    /// The entries of the table and the inputs of the policy.
    // Each flag is an independent defect of the input.
    #[allow(clippy::struct_excessive_bools)]
    #[derive(Clone, Debug)]
    struct Job {
        vlek: bool,
        leaf: bool,
        issuer: bool,
        /// The leaf type that the verifier does not use.
        conflict: bool,
        /// The leaf and its issuer have the rogue root.
        rogue_chain: bool,
        host_ark: Item,
        host_crl: Item,
        vendors: usize,
        /// The position of the first entry, so the order is not fixed.
        turn: usize,
        policy_crl: Item,
        challenge: bool,
    }
    impl Job {
        fn valid(vlek: bool) -> Self {
            Self {
                vlek,
                leaf: true,
                issuer: true,
                conflict: false,
                rogue_chain: false,
                host_ark: Item::Good,
                host_crl: Item::Good,
                vendors: 1,
                turn: 0,
                policy_crl: Item::Good,
                challenge: true,
            }
        }
        /// The model. It does not look at the ARK and the CRL of the host.
        fn accepted(&self) -> bool {
            self.leaf
                && self.issuer
                && !self.conflict
                && !self.rogue_chain
                && self.policy_crl == Item::Good
                && self.challenge
        }
        fn random(seed: &mut Seed) -> Self {
            let mut job = Self::valid(seed.byte() & 1 == 0);
            job.host_ark = seed.pick(&[Item::Absent, Item::Good, Item::Rogue]);
            job.host_crl = seed.pick(&[Item::Absent, Item::Good, Item::Rogue, Item::Revoked]);
            job.vendors = seed.index(11);
            job.turn = seed.index(16);
            // Half of the jobs have one fault.
            match seed.below(14) {
                0 => job.leaf = false,
                1 => job.issuer = false,
                2 => job.conflict = true,
                3 => job.rogue_chain = true,
                4 => job.policy_crl = Item::Revoked,
                5 => job.policy_crl = Item::Rogue,
                6 => job.policy_crl = Item::Absent,
                7 => job.challenge = false,
                _ => {}
            }
            job
        }
    }
    struct Tables {
        f: Fixture,
        /// The genuine and the rogue root.
        roots: [Bytes; 2],
        /// The CRL of the policy root, of the rogue root, and the one that
        /// revokes the issuer.
        crls: [Bytes; 3],
        /// The leaf and the issuer, by leaf type and root.
        chains: [[[Bytes; 2]; 2]; 2],
        reports: [Bytes; 2],
        data: [u8; 64],
        measurement: [u8; 48],
    }
    impl Tables {
        fn new(seed: &mut Seed) -> Self {
            // The fixtures take the first `openssl` command that they find.
            super::openssl_bin();
            let f = Fixture::new();
            let roots = ["ark", "rogue"].map(|name| certificate(&f, name, name, 1, &ca_ext(1)));
            let this_update = der(23, b"250101000000Z");
            let rogue = signed(
                &f,
                "rogue",
                seq(&[
                    int(1),
                    pss(),
                    dn("rogue"),
                    this_update.clone(),
                    der(23, b"320101000000Z"),
                    seq(&[seq(&[int(9), this_update])]),
                    der(160, &seq(&[ext(&[85, 29, 20], false, &int(5))])),
                ]),
            );
            let crls = [crl(&f, 9), rogue, crl(&f, 2)];
            let chains = [("vcek", "ask"), ("vlek", "asvk")].map(|(key, issuer)| {
                ["ark", "rogue"].map(|root| {
                    let name = if root == "ark" {
                        issuer.to_owned()
                    } else {
                        format!("rogue-{issuer}")
                    };
                    let ca = certificate(&f, root, &name, 2, &ca_ext(0));
                    [certificate(&f, &name, key, 0, &Self::fields(key)), ca]
                })
            });
            let (data, measurement) = (seed.bytes(), seed.bytes());
            let reports = [
                ("vcek", SNP_SIGNING_KEY_VCEK),
                ("vlek", SNP_SIGNING_KEY_VLEK),
            ]
            .map(|(key, flags)| Self::report(&f, key, flags, &data, &measurement));
            Self {
                f,
                roots,
                crls,
                chains,
                reports,
                data,
                measurement,
            }
        }
        /// The AMD extensions of a Milan leaf.
        fn fields(key: &str) -> Vec<Bytes> {
            let field = |suffix: &[u8], value: &[u8]| {
                let id = [&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat();
                ext(&id, false, value)
            };
            let owner = if key == "vlek" {
                field(&[5], &der(22, b"Acme"))
            } else {
                field(&[4], &[6; 64])
            };
            let mut fields = vec![field(&[1], &int(0)), owner];
            for (id, n) in [(1, 1), (2, 2), (3, 3), (8, 129)] {
                fields.push(field(&[3, id], &int(n)));
            }
            fields
        }
        fn report(f: &Fixture, key: &str, flags: u8, data: &[u8], measurement: &[u8]) -> Bytes {
            let mut raw = signed_report(f, key, flags);
            raw[80..144].copy_from_slice(data);
            raw[144..192].copy_from_slice(measurement);
            raw[672..].fill(0);
            let sig = f.openssl(&["dgst", "-sha384", "-sign", key], &raw[..672]);
            let mut p = 2;
            for base in [672, 744] {
                assert_eq!(sig[p], 2);
                let n = usize::from(sig[p + 1]);
                p += 2;
                for i in 0..n.min(48) {
                    raw[base + i] = sig[p + n - 1 - i];
                }
                p += n;
            }
            assert_eq!(p, sig.len());
            raw
        }
        fn crl(&self, item: Item) -> &[u8] {
            match item {
                Item::Absent => &[],
                Item::Good => &self.crls[0],
                Item::Rogue => &self.crls[1],
                Item::Revoked => &self.crls[2],
            }
        }
        fn case(&self, name: &str, job: &Job) -> Case {
            let own = usize::from(job.vlek);
            let guids = [SNP_GUID_VCEK, SNP_GUID_VLEK];
            let [leaf, issuer] = &self.chains[own][usize::from(job.rogue_chain)];
            let other = &self.chains[1 - own][0][0];
            let mut entries: Vec<([u8; 16], &[u8])> = vec![];
            if job.leaf {
                entries.push((guids[own], leaf));
            }
            if job.issuer {
                entries.push((SNP_GUID_ASK, issuer));
            }
            if job.conflict {
                entries.push((guids[1 - own], other));
            }
            match job.host_ark {
                Item::Absent => {}
                Item::Good => entries.push((SNP_GUID_ARK, &self.roots[0])),
                _ => entries.push((SNP_GUID_ARK, &self.roots[1])),
            }
            if job.host_crl != Item::Absent {
                entries.push((SNP_GUID_CRL, self.crl(job.host_crl)));
            }
            entries.extend(
                (1..=job.vendors).map(|i| ([u8::try_from(i).unwrap(); 16], &b"vendor"[..])),
            );
            let turn = job.turn % entries.len().max(1);
            entries.rotate_left(turn);
            assert!(entries.len() <= 15);
            let mut data = self.data;
            if !job.challenge {
                data[63] ^= 1;
            }
            let parts: [&[u8]; 8] = [
                &self.reports[own],
                &table(&entries),
                &self.roots[0],
                self.crl(job.policy_crl),
                &data,
                &self.measurement,
                b"Acme",
                &[],
            ];
            let sizes = parts.map(|p| u32::try_from(p.len()).unwrap().to_le_bytes());
            Case {
                name: format!("{} {name}", NAMES[own]),
                op: u32::from(job.vlek),
                raw: [sizes.concat(), parts.concat()].concat(),
                extra: Extra::Bytes(vec![]),
                verdict: job.accepted().into(),
                output: vec![FILL],
            }
        }
        /// The named jobs of one leaf type.
        fn named(&self, vlek: bool) -> Vec<Case> {
            let job = |name: &str, change: &dyn Fn(&mut Job)| {
                let mut job = Job::valid(vlek);
                change(&mut job);
                self.case(name, &job)
            };
            vec![
                job("valid", &|_| {}),
                job("minimal table", &|j| {
                    (j.host_ark, j.host_crl, j.vendors) = (Item::Absent, Item::Absent, 0);
                }),
                job("rogue host pins", &|j| {
                    (j.host_ark, j.host_crl) = (Item::Rogue, Item::Revoked);
                }),
                // Only the ARK of the policy refuses this chain. The CRL is valid
                // under the root that the host sends.
                job("rogue chain with its ARK", &|j| {
                    (j.rogue_chain, j.host_ark, j.policy_crl) = (true, Item::Rogue, Item::Rogue);
                }),
                job("revoked issuer with a clean host CRL", &|j| {
                    j.policy_crl = Item::Revoked;
                }),
                job("empty CRL", &|j| j.policy_crl = Item::Absent),
                job("empty CRL and no host CRL", &|j| {
                    (j.policy_crl, j.host_crl) = (Item::Absent, Item::Absent);
                }),
                job("both leaf types", &|j| j.conflict = true),
                job("no leaf", &|j| j.leaf = false),
                job("no issuer", &|j| j.issuer = false),
                job("other challenge", &|j| j.challenge = false),
            ]
        }
    }
    const SUBJECT: Subject = Subject {
        module: "std.tee",
        control: STD_TEE,
        program: PROGRAM,
    };
    #[test]
    fn m155_07_cert_table_source_mutants() {
        let mut seed = Seed::new();
        let evidence = Tables::new(&mut seed);
        let named: Vec<_> = [false, true]
            .into_iter()
            .flat_map(|v| evidence.named(v))
            .collect();
        let mut cases = named.clone();
        for trial in 0..64 {
            let job = Job::random(&mut seed);
            cases.push(evidence.case(&format!("trial {trial}, {job:?}"), &job));
        }
        let accepted = cases[named.len()..]
            .iter()
            .filter(|c| c.verdict == 1)
            .count();
        eprintln!("{accepted} of 64 seeded tables accepted");
        assert!((8..=52).contains(&accepted), "{accepted}");
        SUBJECT.agrees(&cases);

        let mut defects = vec![];
        for (function, own, other, policy) in [
            (
                "pub fn verify_sev_snp_report_with_cert_table(",
                "VCEK",
                "vlek",
                "ask_crl_der",
            ),
            (
                "pub fn verify_sev_snp_report_with_vlek_cert_table(",
                "VLEK",
                "vcek",
                "asvk_crl_der",
            ),
        ] {
            let mut add = |what: &str, edits: &[(&str, &str)], case: &str| {
                let text = edits.iter().fold(STD_TEE.to_owned(), |text, (from, to)| {
                    alter(&text, function, from, to)
                });
                defects.push(Defect {
                    what: format!("{own} table: {what}"),
                    text,
                    cases: vec![find(&named, &format!("{own} {case}"))],
                    kind: Kind::Verdict(1),
                });
            };
            let host = |entry: &str, policy: &str| {
                format!(
                    "        match table.{entry} {{\n            Option::None => {policy},\n            Option::Some(span) => cert_table[span.offset..span.offset + span.len]\n        }},\n"
                )
            };
            add(
                "host ARK trusted",
                &[(
                    "        trusted_ark_der,\n",
                    &host("ark", "trusted_ark_der"),
                )],
                "rogue chain with its ARK",
            );
            add(
                "host CRL trusted",
                &[(&format!("        {policy},\n"), &host("crl", policy))],
                "revoked issuer with a clean host CRL",
            );
            let upper = other.to_uppercase();
            add(
                &format!("{upper} entry accepted"),
                &[(
                    &format!(
                        "    match table.{other} {{\n        Option::Some(_) => return Option::None,\n        Option::None => {{}}\n    }}\n"
                    ),
                    "",
                )],
                "both leaf types",
            );
            // The VLEK chain verifier also refuses an empty CRL, so only the VCEK
            // wrapper needs this check.
            if own == "VCEK" {
                add(
                    "empty CRL accepted",
                    &[(
                        &format!(
                            "    if {policy}.len == 0usize {{\n        return Option::None;\n    }}\n"
                        ),
                        "",
                    )],
                    "empty CRL",
                );
            }
        }
        let valid = ["valid", "minimal table"]
            .map(|name| NAMES.map(|own| find(&named, &format!("{own} {name}"))));
        let runs = Runs::new("M155-07");
        kill("M155-07", &SUBJECT, &valid.concat(), &defects, &runs);
        runs.finish();
    }
}

/// Lane 3: strict TLS clients and the server peer accessors (M154).
mod tls {
    use super::{
        Bytes, Case, Command, Defect, Extra, FILL, Kind, MODES, MutantFail, RUNTIME_LANES, Runs,
        STD_TLS, Seed, Subject, alter, attempt, check, find, fs, kill, openssl_bin, sha256, wasi,
    };

    /// The digest, two lengths, the SPIFFE ID and the leaf certificate.
    const ROOM: usize = 1_200;
    const ID_AT: usize = 36;
    const LEAF_AT: usize = 176;
    const PROGRAM: &str = r#"module m
import std.tls {probe155}
export "C" fn probe(let d:cap Declassify,copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 probe155(op,raw,inout out,d)
}"#;
    /// The control adds this probe to the module, because the probe needs the
    /// phase of the handshake. It uses only names that end in 155.
    const PROBE: &str = r"
fn word155(let raw:Slice[u8],copy i:usize)->usize{
 (from_le_bytes_u64([raw[i],raw[i+1],raw[i+2],raw[i+3],raw[i+4],raw[i+5],raw[i+6],raw[i+7]])) as usize
}
fn at155(let raw:Slice[u8],copy n:usize)->usize{
 var p=64usize;
 for i in 0..n{p=p+word155(raw,i*8);}
 p
}
fn begin155(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let h:Slice[u8],copy ip:bool,copy now:u64,copy mode:usize,let d:cap Declassify)->bool{
 var e:[u8;64]@enclave=[5u8;64];
 let k=TlsSignKeyKind::Ed25519;
 let step=if mode==3usize{tls_client_init_mtls_strict(inout w,inout s,inout e,k,a,l,h,ip,now,d)}
  else if mode==2usize{tls_client_init_pinned_strict(inout w,inout s,inout e,a,l,h,ip,now,d)}
  else if mode==1usize{tls_client_init_mtls(inout w,inout s,inout e,k,a,l,h,ip,now,d)}
  else{tls_client_init_pinned(inout w,inout s,inout e,a,l,h,ip,now,d)};
 match step{TlsStep::Continue=>true,_=>false}
}
fn relay155(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;
 n>0usize && tls_feed(inout b,a.tx_record[..n])==n && tls_sent(inout a,n)
}
fn inspect155(let w:TlsWireBuf,let domain:Slice[u8],copy mask:u8,inout out:MutSlice[u8])->u32{
 var bits=0u32;
 var hash=[99u8;32];
 if tls_server_peer_leaf_sha256(w,inout hash){bits=bits|1u32;}
 for i in 0..32{out[i]=hash[i];}
 var n=99usize;
 if tls_server_peer_leaf_der(w,inout out[176..],inout n){bits=bits|2u32;}
 let size=to_le_bytes_u16(n as u16);
 out[32]=size[0];out[33]=size[1];
 n=99usize;
 let id=match tls_server_peer_spiffe_id(w,domain,mask,inout out[36..164],inout n){
  Ok(true)=>1u32,Ok(false)=>2u32,Err(X509Error::Path)=>3u32,Err(X509Error::Identity)=>4u32,Err(X509Error::Untrusted)=>5u32,Err(_)=>6u32
 };
 let used=to_le_bytes_u16(n as u16);
 out[34]=used[0];out[35]=used[1];
 bits|(id<<2u32)
}
fn commit155(inout x:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let h:Slice[u8],copy ip:bool,copy now:u64,inout out:MutSlice[u8],let d:cap Declassify)->u32{
 var w=tls_wire();
 for mode in 0..4{
  if !begin155(inout w,inout x,a,l,h,ip,now,mode,d){return 100u32;}
  for i in 0..32{out[mode*32+i]=w.pin[i];}
 }
 1u32
}
fn run155(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,copy op:u32,let raw:Slice[u8],inout out:MutSlice[u8],let d:cap Declassify)->u32{
 let head=raw[64..at155(raw,1usize)];
 let roots=raw[at155(raw,1usize)..at155(raw,2usize)];
 let chain=raw[at155(raw,2usize)..at155(raw,3usize)];
 let secret=raw[at155(raw,3usize)..at155(raw,4usize)];
 let client=raw[at155(raw,4usize)..at155(raw,5usize)];
 let host=raw[at155(raw,5usize)..at155(raw,6usize)];
 let domain=raw[at155(raw,6usize)..at155(raw,7usize)];
 let mode=head[0] as usize;
 let stage=head[1] as usize;
 let mask=head[2];
 let ip=head[3]!=0u8;
 let now=word155(head,8usize) as u64;
 let first=word155(head,16usize);
 let pins=[first,roots.len-first];
 if op==1u32{return commit155(inout x,roots,pins[..],host,ip,now,inout out,d);}
 var sk:[u8;32]@enclave=[0u8;32];
 var ck:[u8;32]@enclave=[0u8;32];
 for i in 0..32{sk[i]=secret[i];ck[i]=secret[32+i];}
 let sl=[chain.len];let cl=[client.len];
 var a=tls_wire();var b=tls_wire();
 let mutual=mode%2usize==1usize;
 if !begin155(inout a,inout x,roots,pins[..],host,ip,now,mode,d){return 100u32;}
 var e:[u8;64]@enclave=[7u8;64];
 let k=TlsSignKeyKind::Ed25519;
 let start=if mutual{tls_server_init_mtls_strict(inout b,inout y,inout e,k,roots,pins[..],now,d)}else{tls_server_init(inout b,inout y,inout e,d)};
 match start{TlsStep::Continue=>{},_=>return 101u32}
 var state=0usize;
 for i in 0..200{
  if (stage==1usize && a.phase==START)||(stage==2usize && a.phase==SIGNATURE)||(stage==3usize && a.phase==FINISH){state=1usize;break;}
  let cs=if mutual{tls_client_step_mtls(inout a,inout x,roots,pins[..],host,ip,now,client,cl[..],ck[..],d)}else{tls_client_step(inout a,inout x,roots,pins[..],host,ip,now,d)};
  match cs{
   TlsStep::Failed(TlsError::Authentication)=>{state=2usize;break;},
   TlsStep::Failed(_)=>return 102u32,
   TlsStep::NeedOutput=>{if !relay155(inout a,inout b){return 103u32;}},_=>{}
  }
  let ss=if mutual{tls_server_step_mtls(inout b,inout y,chain,sl[..],sk[..],roots,pins[..],now,d)}else{tls_server_step(inout b,inout y,chain,sl[..],sk,d)};
  match ss{
   TlsStep::Failed(_)=>return 104u32,
   TlsStep::NeedOutput=>{if !relay155(inout b,inout a){return 105u32;}},
   TlsStep::Connected=>{state=3usize;break;},_=>{}
  }
 }
 if state==0usize||(state==3usize && (a.phase!=OPEN||b.phase!=OPEN||tls_peer_anchor_index(a)!=2u8)){return 106u32;}
 let failed=if state==2usize{256u32}else{0u32};
 if state==3usize{
  if stage==4usize{
   let _=tls_close(inout b,inout y,d);
   if !relay155(inout b,inout a){return 107u32;}
   var buf=[0u8;32];
   match tls_read(inout a,inout x,inout buf[..],d){TlsStep::PeerClosed=>{},_=>return 108u32}
  }
  if stage==5usize{match tls_close(inout a,inout x,d){TlsStep::NeedOutput=>{},_=>return 109u32}}
  if stage==6usize{return inspect155(b,domain,mask,inout out);}
  if stage==7usize{tls_wire_wipe(inout a);}
 }
 failed|inspect155(a,domain,mask,inout out)
}
pub fn probe155(copy op:u32,let raw:Slice[u8],inout out:MutSlice[u8],let d:cap Declassify)->u32{
 var x:TlsSecrets@enclave=tls_secrets();
 var y:TlsSecrets@enclave=tls_secrets();
 let result=run155(inout x,inout y,op,raw,inout out,d);
 tls_secrets_drop(sink x);
 tls_secrets_drop(sink y);
 result
}
";
    const ANCHOR: u8 = 2;
    const DOMAIN: &str = "example.org";
    /// A server certificate, and what the TLS client makes of it.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Profile {
        Valid,
        NoEku,
        AnyEku,
        ClientEku,
        OtherName,
        NoUri,
    }
    const PROFILES: [Profile; 6] = [
        Profile::Valid,
        Profile::NoEku,
        Profile::AnyEku,
        Profile::ClientEku,
        Profile::OtherName,
        Profile::NoUri,
    ];
    /// Where the probe calls the accessors.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Stage {
        Open,
        Start,
        BeforeCertificateVerify,
        BeforeFinished,
        PeerClosed,
        Closing,
        ServerBuffer,
        Wiped,
    }
    const STAGES: [Stage; 8] = [
        Stage::Open,
        Stage::Start,
        Stage::BeforeCertificateVerify,
        Stage::BeforeFinished,
        Stage::PeerClosed,
        Stage::Closing,
        Stage::ServerBuffer,
        Stage::Wiped,
    ];
    #[derive(Clone, Debug)]
    struct Job {
        mutual: bool,
        strict: bool,
        ip: bool,
        profile: Profile,
        stage: Stage,
        mask: u8,
        domain: &'static str,
    }
    impl Job {
        const VALID: Self = Self {
            mutual: false,
            strict: true,
            ip: false,
            profile: Profile::Valid,
            stage: Stage::Open,
            mask: ANCHOR,
            domain: DOMAIN,
        };
        fn mode(&self) -> u8 {
            u8::from(self.mutual) | u8::from(self.strict) << 1
        }
        /// Does the client refuse the certificate of the server?
        fn refused(&self) -> bool {
            match self.profile {
                Profile::Valid | Profile::NoUri => false,
                Profile::NoEku | Profile::AnyEku => self.strict,
                Profile::ClientEku => true,
                Profile::OtherName => !self.ip,
            }
        }
        fn random(seed: &mut Seed) -> Self {
            let bits = seed.byte();
            Self {
                mutual: bits & 1 != 0,
                strict: bits & 2 != 0,
                ip: bits & 4 != 0,
                profile: seed.pick(&PROFILES),
                stage: seed.pick(&[Stage::Open, seed_stage(bits)]),
                mask: seed.pick(&[ANCHOR, 0, 1, 255, bits]),
                domain: seed.pick(&[DOMAIN, DOMAIN, "example.com"]),
            }
        }
    }
    fn seed_stage(bits: u8) -> Stage {
        STAGES[usize::from(bits >> 5)]
    }
    struct Fixture {
        dir: wasi::Temp,
        /// An unrelated root, and then the root of the server.
        roots: [Bytes; 2],
        client: Bytes,
        client_key: Bytes,
        /// The leaf and the key of each profile.
        leaves: Vec<[Bytes; 2]>,
        /// The SPIFFE ID in the certificates.
        id: String,
    }
    /// The time of the verification, as in the M153 tests. The certificates are
    /// valid from 2025 to 2049, so no result depends on the clock.
    const NOW: u64 = 1_800_000_000;
    /// `openssl ca` sets both dates in every OpenSSL 3 release. `openssl x509` can
    /// do that only since 3.4.
    const CA: &str = "[ca]
default_ca=c
[c]
database=db
serial=sn
new_certs_dir=.
default_md=default
policy=p
unique_subject=no
[p]
commonName=supplied
[req]
distinguished_name=d
[d]
";
    impl Fixture {
        fn new(seed: &mut Seed) -> Self {
            let dir = wasi::temp();
            let id = format!("spiffe://{DOMAIN}/service/{:016x}", seed.next());
            let mut f = Self {
                dir,
                roots: [vec![], vec![]],
                client: vec![],
                client_key: vec![],
                leaves: vec![],
                id,
            };
            fs::write(f.dir.0.join("cnf"), CA).unwrap();
            let ca = "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign";
            f.roots = ["other", "ca"].map(|name| f.cert(seed, name, name, ca)[0].clone());
            let leaf = |eku: &str, names: &str| {
                format!(
                    "basicConstraints=CA:false\nkeyUsage=digitalSignature\n{eku}\nsubjectAltName={names}"
                )
            };
            let server = "extendedKeyUsage=serverAuth";
            let client = leaf("extendedKeyUsage=clientAuth", "DNS:client.example.org");
            [f.client, f.client_key] = f.cert(seed, "client", "ca", &client);
            let names = format!("DNS:{DOMAIN},IP:127.0.0.1,URI:{}", f.id);
            f.leaves = PROFILES
                .iter()
                .map(|profile| {
                    let text = match profile {
                        Profile::Valid => leaf(server, &names),
                        Profile::NoEku => leaf("", &names),
                        Profile::AnyEku => leaf(&format!("{server},anyExtendedKeyUsage"), &names),
                        Profile::ClientEku => leaf("extendedKeyUsage=clientAuth", &names),
                        Profile::OtherName => leaf(
                            server,
                            &names.replace(&format!("DNS:{DOMAIN}"), "DNS:other.org"),
                        ),
                        Profile::NoUri => leaf(server, names.split(",URI").next().unwrap()),
                    };
                    f.cert(seed, "server", "ca", &text)
                })
                .collect();
            f
        }
        fn openssl(&self, args: &str) -> Bytes {
            let out = Command::new(openssl_bin())
                .current_dir(&self.dir.0)
                .args(args.split_whitespace())
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{args} {error}");
            out.stdout
        }
        /// An Ed25519 certificate and its private key. The key comes from the seed
        /// and the signature is deterministic, so a replay has the same bytes.
        fn cert(&self, seed: &mut Seed, name: &str, issuer: &str, extensions: &str) -> [Bytes; 2] {
            let secret: [u8; 32] = seed.bytes();
            // The PKCS #8 header of an Ed25519 key.
            let head = [48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32];
            let write = |file: &str, bytes: &[u8]| fs::write(self.dir.0.join(file), bytes).unwrap();
            write(&format!("{name}.key"), &[&head[..], &secret].concat());
            write("ext", extensions.as_bytes());
            // Every certificate has serial 42, so forget the ones before it.
            write("db", b"");
            write("sn", b"42\n");
            self.openssl(&format!(
                "req -new -config cnf -subj /CN={name} -key {name}.key -keyform DER -out req"
            ));
            let signer = if name == issuer {
                "-selfsign".to_owned()
            } else {
                format!("-cert {issuer}.pem")
            };
            self.openssl(&format!(
                "ca -batch -config cnf {signer} -keyfile {issuer}.key -keyform DER -in req -extfile ext -notext -startdate 20250101000000Z -enddate 20491231235959Z -out {name}.pem"
            ));
            [
                self.openssl(&format!("x509 -in {name}.pem -outform DER")),
                secret.to_vec(),
            ]
        }
        fn raw(&self, job: &Job, now: u64, roots: [&[u8]; 2], host: &[u8]) -> Bytes {
            let stage = STAGES.iter().position(|s| *s == job.stage).unwrap();
            let mut head = vec![
                job.mode(),
                u8::try_from(stage).unwrap(),
                job.mask,
                job.ip.into(),
            ];
            head.resize(8, 0);
            head.extend(now.to_le_bytes());
            head.extend((roots[0].len() as u64).to_le_bytes());
            let profile = PROFILES.iter().position(|p| *p == job.profile).unwrap();
            let [leaf, key] = &self.leaves[profile];
            let roots = roots.concat();
            let keys = [&key[..], &self.client_key].concat();
            let parts: [&[u8]; 8] = [
                &head,
                &roots,
                leaf,
                &keys,
                &self.client,
                host,
                job.domain.as_bytes(),
                &[],
            ];
            let sizes = parts.map(|p| (p.len() as u64).to_le_bytes());
            [sizes.concat(), parts.concat()].concat()
        }
        /// The result of the three accessors for one handshake.
        fn case(&self, name: &str, job: &Job) -> Case {
            // The client stops before it reads the certificate only at the start.
            let refused = job.refused() && job.stage != Stage::Start;
            let peer = !refused && job.stage == Stage::Open;
            let profile = PROFILES.iter().position(|p| *p == job.profile).unwrap();
            let leaf = &self.leaves[profile][0];
            let id = if !peer || !job.strict {
                3
            } else if job.mask & ANCHOR == 0 {
                5
            } else if job.profile == Profile::NoUri {
                2
            } else if job.domain != DOMAIN {
                4
            } else {
                1
            };
            let mut output = vec![FILL; ROOM];
            output[..ID_AT].fill(0);
            output[ID_AT..164].fill(0);
            output[LEAF_AT..].fill(0);
            if peer {
                output[..32].copy_from_slice(&digest(leaf));
                output[32..34].copy_from_slice(&u16::try_from(leaf.len()).unwrap().to_le_bytes());
                output[LEAF_AT..LEAF_AT + leaf.len()].copy_from_slice(leaf);
            }
            if id == 1 {
                let n = self.id.len();
                output[34..36].copy_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
                output[ID_AT..ID_AT + n].copy_from_slice(self.id.as_bytes());
            }
            let host: &[u8] = if job.ip {
                &[127, 0, 0, 1]
            } else {
                DOMAIN.as_bytes()
            };
            let [other, ca] = &self.roots;
            Case {
                name: name.into(),
                op: 0,
                raw: self.raw(job, NOW, [other, ca], host),
                extra: Extra::Bytes(vec![]),
                verdict: (u32::from(refused) << 8) | (id << 2) | (u32::from(peer) * 3),
                output,
            }
        }
        /// The commitment of each of the four initializers to the same inputs.
        fn commitment(&self, name: &str, seed: &mut Seed) -> Case {
            let bytes: [u8; 200] = seed.bytes();
            let (first, rest) = bytes.split_at(1 + seed.index(90));
            let (second, rest) = rest.split_at(1 + seed.index(90));
            let host = &rest[..=seed.index(rest.len())];
            let now = seed.next();
            let ip = seed.byte() & 1 == 0;
            let number = |n: usize| (n as u64).to_be_bytes();
            let mut output = vec![];
            for mode in 0..4 {
                // The role, the mode, and the Ed25519 signature scheme.
                let mut text = vec![0, mode];
                text.extend(number(0x0807));
                text.extend(number(first.len() + second.len()));
                text.extend([first, second].concat());
                text.extend(number(2));
                text.extend(number(first.len()));
                text.extend(number(second.len()));
                text.extend(number(host.len()));
                text.extend(host);
                text.extend(number(ip.into()));
                text.extend(now.to_be_bytes());
                output.extend(digest(&text));
            }
            output.resize(ROOM, FILL);
            let job = Job { ip, ..Job::VALID };
            Case {
                name: name.into(),
                op: 1,
                raw: self.raw(&job, now, [first, second], host),
                extra: Extra::Bytes(vec![]),
                verdict: 1,
                output,
            }
        }
        fn named(&self, seed: &mut Seed) -> Vec<Case> {
            let job = |name: &str, change: &dyn Fn(&mut Job)| {
                let mut job = Job::VALID;
                change(&mut job);
                self.case(name, &job)
            };
            vec![
                job("strict pinned", &|_| {}),
                job("strict mTLS", &|j| j.mutual = true),
                job("strict pinned by IP", &|j| j.ip = true),
                job("strict pinned without EKU", &|j| j.profile = Profile::NoEku),
                job("strict mTLS with any EKU", &|j| {
                    (j.mutual, j.profile) = (true, Profile::AnyEku);
                }),
                job("default pinned", &|j| j.strict = false),
                job("default mTLS without EKU", &|j| {
                    (j.mutual, j.strict, j.profile) = (true, false, Profile::NoEku);
                }),
                job("server buffer", &|j| {
                    (j.mutual, j.stage) = (true, Stage::ServerBuffer);
                }),
                job("before CertificateVerify", &|j| {
                    j.stage = Stage::BeforeCertificateVerify;
                }),
                job("before Finished", &|j| j.stage = Stage::BeforeFinished),
                job("closing", &|j| j.stage = Stage::Closing),
                job("peer closed", &|j| j.stage = Stage::PeerClosed),
                job("mask of the other anchor", &|j| j.mask = 1),
                job("empty mask", &|j| j.mask = 0),
                self.commitment("commitments", seed),
            ]
        }
    }
    /// The digest of the compiler, which does not share code with the library.
    fn digest(bytes: &[u8]) -> Bytes {
        let hex = sha256::digest(bytes.to_vec());
        let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        (0..64).step_by(2).map(byte).collect()
    }
    #[test]
    fn m155_08_tls_source_mutants() {
        // The leaf DER and the digest, and `Ok(true)` with the ID.
        const ALL: u32 = 3 | (1 << 2);
        // Both leaf accessors, and `Ok(false)`, because the certificate of the
        // client has no URI.
        const NO_ID: u32 = 3 | (2 << 2);
        // The handshake accepts the certificate, so both leaf accessors work, but
        // the ID needs a strict client: `Err(X509Error::Path)`.
        const NOT_STRICT: u32 = 3 | (3 << 2);
        let mut seed = Seed::new();
        let f = Fixture::new(&mut seed);
        let named = f.named(&mut seed);
        let mut cases = named.clone();
        for trial in 0..64 {
            let job = Job::random(&mut seed);
            cases.push(f.case(&format!("trial {trial}, {job:?}"), &job));
            cases.push(f.commitment(&format!("commitments {trial}"), &mut seed));
        }
        let control = format!("{}\n{PROBE}", STD_TLS.trim_end());
        let subject = Subject {
            module: "std.tls",
            control: &control,
            program: PROGRAM,
        };
        subject.agrees(&cases);

        let strict = |function: &str, mutual: bool| {
            let args = |strict| format!("        false,\n        {mutual},\n        {strict},\n");
            let start = format!("pub fn {function}(");
            alter(&control, &start, &args(true), &args(false))
        };
        let server = "fn authenticated_server(";
        let edit = |function: &str, from: &str, to: &str| alter(&control, function, from, to);
        let list: [(&str, String, &[&str], Kind); 8] = [
            (
                "tls_client_init_pinned_strict is not strict",
                strict("tls_client_init_pinned_strict", false),
                &["strict pinned without EKU"],
                Kind::Verdict(NOT_STRICT),
            ),
            (
                "tls_client_init_mtls_strict is not strict",
                strict("tls_client_init_mtls_strict", true),
                &["strict mTLS with any EKU"],
                Kind::Verdict(NOT_STRICT),
            ),
            (
                "verification mode has three values",
                edit(
                    "fn verification_digest(",
                    "    if w.require_client_auth {\n        mode[1] = 1u8;\n    }\n    if w.require_client_eku {\n        mode[1] = mode[1] | 2u8;\n    }\n",
                    "    if w.require_client_eku {\n        mode[1] = 2u8;\n    } else if w.require_client_auth {\n        mode[1] = 1u8;\n    }\n",
                ),
                &["commitments"],
                Kind::Output,
            ),
            (
                "authenticated_server without the role check",
                edit(server, "!w.server && ", ""),
                &["server buffer"],
                Kind::Verdict(NO_ID),
            ),
            (
                "authenticated_server without the open check",
                edit(server, " && open_peer(w)", ""),
                &["before CertificateVerify", "before Finished", "closing"],
                Kind::Verdict(ALL),
            ),
            (
                "authenticated_server without the close check",
                edit(server, " && !w.got_close", ""),
                &["peer closed"],
                Kind::Verdict(ALL),
            ),
            (
                "server SPIFFE ID without strict EKU",
                edit(
                    "pub fn tls_server_peer_spiffe_id(",
                    " || !w.require_client_eku",
                    "",
                ),
                &["default pinned"],
                Kind::Verdict(ALL),
            ),
            (
                "server SPIFFE ID without the anchor mask",
                edit(
                    "fn peer_spiffe_id(",
                    " || allowed_anchor_mask == 0u8 || (allowed_anchor_mask & (1u8 << (w.verified_anchor - 1u8))) == 0u8",
                    "",
                ),
                &["mask of the other anchor", "empty mask"],
                Kind::Verdict(ALL),
            ),
        ];
        let defects: Vec<_> = list
            .into_iter()
            .map(|(what, text, cases, kind)| Defect {
                what: what.into(),
                text,
                cases: cases.iter().map(|name| find(&named, name)).collect(),
                kind,
            })
            .collect();
        let valid = ["strict pinned", "strict mTLS", "strict pinned by IP"];
        let valid = valid.map(|name| find(&named, name));
        let runs = Runs::new("M155-08");
        // A client that is not strict also gets no SPIFFE ID, so the controls of
        // the first two mutants use only the other initializer.
        kill("M155-08", &subject, &valid[1..2], &defects[..1], &runs);
        kill(
            "M155-08",
            &subject,
            &[valid[0], valid[2]],
            &defects[1..2],
            &runs,
        );
        kill("M155-08", &subject, &valid, &defects[2..], &runs);
        runs.finish();
    }
    /// Two fixtures of one seed have the same bytes, so a replay does not depend on
    /// the clock or on random keys.
    #[test]
    fn fixture_replays() {
        let [a, b] = [0, 1].map(|_| Fixture::new(&mut Seed::new()));
        assert!(a.roots == b.roots && a.leaves == b.leaves && a.id == b.id);
        assert!(a.client == b.client && a.client_key == b.client_key);
        for name in ["other", "ca", "client", "server"] {
            let dates = a.openssl(&format!("x509 -in {name}.pem -noout -dates"));
            assert_eq!(
                String::from_utf8(dates).unwrap(),
                "notBefore=Jan  1 00:00:00 2025 GMT\nnotAfter=Dec 31 23:59:59 2049 GMT\n"
            );
        }
    }
    /// A probe that stops with a harness error, for example 108 when the client
    /// does not see the close, is a broken test and not a dead mutant.
    #[test]
    fn harness_error_is_no_kill() {
        const WHAT: &str = "probe stops with 108";
        let mut seed = Seed::new();
        let f = Fixture::new(&mut seed);
        let named = f.named(&mut seed);
        let control = format!("{}\n{PROBE}", STD_TLS.trim_end());
        let subject = Subject {
            module: "std.tls",
            control: &control,
            program: PROGRAM,
        };
        let text = super::swap(
            &control,
            "TlsStep::PeerClosed=>{},_=>return 108u32",
            "TlsStep::PeerClosed=>return 108u32,_=>{}",
        );
        let dir = wasi::temp();
        subject.build(&dir.0, &[("m0".into(), &text)]);
        let bad = find(&named, "peer closed");
        for mode in MODES {
            let case = bad.name.clone();
            let harness = MutantFail::Harness {
                mode,
                case,
                code: 108,
            };
            let got = check(&dir.0, &format!("m0{mode}"), mode, &[bad]);
            assert_eq!(got, Err(harness));
            // Also a defect that expects 108 gets no kill.
            for (got, message) in [(7, "Harness {"), (108, WHAT)] {
                let runs = Runs::with("harness control", RUNTIME_LANES, &[WHAT], &["peer closed"]);
                let defect = Defect {
                    what: WHAT.into(),
                    text: text.clone(),
                    cases: vec![bad],
                    kind: Kind::Verdict(got),
                };
                let run = std::panic::AssertUnwindSafe(|| {
                    attempt(&dir.0, "control", (mode, "m0", &defect, bad), &[], &runs);
                });
                let panic = std::panic::catch_unwind(run).unwrap_err();
                let text = panic.downcast_ref::<String>().unwrap();
                assert!(text.contains(message), "{text}");
                assert!(runs.done.lock().unwrap().is_empty() && runs.complete().is_err());
            }
        }
    }
}

/// The stack budget must see the sum of a call chain, not only each frame.
mod stack {
    use super::{Command, Seed, X86, each, fs, typed, wasi};
    use std::{
        collections::{BTreeMap, BTreeSet},
        fmt::Write,
    };

    const ERROR: &str = "E0606_STACK_BUDGET_EXCEEDED";
    /// The label, the mode and if the target is freestanding.
    type Target = (&'static str, &'static str, bool);
    const TARGETS: [Target; 3] = [
        ("--dev", "--dev", false),
        ("--release", "--release", false),
        ("freestanding --release", "--release", true),
    ];
    /// Build an object with a stack limit and return the output.
    fn object(d: &wasi::Temp, target: Target, limit: u64, error: Option<&str>) -> String {
        let limit = format!("--max-stack-bytes={limit}");
        let mut args = vec![
            "build",
            "m.sx",
            target.1,
            "--no-cache",
            "--emit=obj",
            &limit,
        ];
        if target.2 {
            args.push("--freestanding");
        }
        d.run(&args, if target.2 { X86 } else { "" }, error)
    }
    fn number(text: &str, before: &str) -> u64 {
        let (_, tail) = text
            .split_once(before)
            .unwrap_or_else(|| panic!("{before}: {text}"));
        let end = tail.find(|c: char| !c.is_ascii_digit()).unwrap();
        tail[..end].parse().unwrap()
    }
    /// A function with one large frame. The two calls of a long callee keep
    /// `clang` from inlining it, so its frame stays separate.
    fn large(name: &str, calls: &str) -> String {
        let mut steps = String::new();
        for i in 0..40 {
            let (a, b, c) = (i * 37 % 2_000, i * 91 % 2_000, i * 53 % 2_000);
            let shift = i % 20;
            write!(
                steps,
                "b[{a}]=b[{a}]^b[{b}];x=x^((b[{c}] as u32)<<{shift}u32);"
            )
            .unwrap();
        }
        format!(
            "fn {name}(let s:Slice[u8])->u32{{var b=[1u8;2000];var x=1u32;for i in 0..2000{{b[i]=s[i%s.len];}}{steps}{calls}x}}"
        )
    }
    /// The frame of each function from `silexc inspect`. The report has no mode,
    /// because both host backends use the same estimate for the budget.
    fn inspected(d: &wasi::Temp, name: &str) -> u64 {
        let text = d.run(&["inspect", "--json", "m.sx", "--no-cache"], "", None);
        let (_, functions) = text.split_once("\"functions\":").unwrap();
        let head = format!("{{\"name\":\"{name}\",");
        assert_eq!(functions.matches(&head).count(), 1, "{name}");
        number(functions.split_once(&head).unwrap().1, "\"frame_bytes\":")
    }
    /// The frames that `clang` wrote to `.stack_sizes` of an x86-64 ELF object.
    /// This decoder does not use the one in the compiler.
    fn stack_sizes(elf: &[u8]) -> BTreeMap<String, u64> {
        let get = |at: usize, len: usize| {
            let bytes = elf[at..at + len].iter().rev();
            let n = bytes.fold(0u64, |n, b| n << 8 | u64::from(*b));
            usize::try_from(n).unwrap()
        };
        assert_eq!(elf[..6], *b"\x7fELF\x02\x01");
        assert_eq!((get(18, 2), get(58, 2)), (62, 64));
        let headers = (0..get(60, 2)).map(|i| get(40, 8) + 64 * i);
        let headers: Vec<_> = headers.collect();
        let string = |table: usize, at: usize| {
            let text = &elf[get(headers[table] + 24, 8) + at..];
            let end = text.iter().position(|b| *b == 0).unwrap();
            String::from_utf8(text[..end].to_vec()).unwrap()
        };
        // The type, section and value of a symbol, and its name.
        let symbol = |table: usize, i: usize| {
            let at = get(headers[table] + 24, 8) + 24 * i;
            let place = (get(at + 4, 1) & 15, get(at + 6, 2), get(at + 8, 8));
            (place, string(get(headers[table] + 40, 4), get(at, 4)))
        };
        let mut out = BTreeMap::new();
        let mut functions = BTreeSet::new();
        for table in (0..headers.len()).filter(|i| get(headers[*i] + 4, 4) == 2) {
            for i in 0..get(headers[table] + 32, 8) / 24 {
                let ((kind, section, _), name) = symbol(table, i);
                if kind == 2 && section != 0 {
                    // The section has code: `SHF_EXECINSTR`.
                    assert_eq!(get(headers[section] + 8, 8) & 4, 4, "{name}");
                    assert!(functions.insert(name));
                }
            }
        }
        for &rela in headers.iter().filter(|h| get(**h + 4, 4) == 4) {
            let target = headers[get(rela + 44, 4)];
            if string(get(62, 2), get(target, 4)) != ".stack_sizes" {
                continue;
            }
            let table = get(rela + 40, 4);
            let symbols = get(headers[table] + 32, 8) / 24;
            let relocations = get(rela + 24, 8);
            for i in 0..get(rela + 32, 8) / 24 {
                let at = relocations + 24 * i;
                // `R_X86_64_64` against a function or its section.
                assert_eq!(get(at + 8, 4), 1);
                let ((_, section, value), _) = symbol(table, get(at + 12, 4));
                let place = (2, section, value + get(at + 16, 8));
                let mut names = (0..symbols).map(|i| symbol(table, i));
                let (_, name) = names.find(|s| s.0 == place).unwrap();
                let record = get(target + 24, 8) + get(at, 8) + 8;
                let mut size = 0;
                for (i, byte) in elf[record..].iter().enumerate() {
                    size |= u64::from(byte & 127) << (7 * i);
                    if byte & 128 == 0 {
                        break;
                    }
                }
                assert!(out.insert(name, size).is_none());
            }
        }
        // Each function in the object has a record, and each record a function.
        assert!(!functions.is_empty());
        assert_eq!(out.keys().cloned().collect::<BTreeSet<_>>(), functions);
        out
    }
    /// Each frame is below the limit and the sum is above it.
    #[test]
    fn calibration() {
        const LIMIT: u64 = 4_000;
        let _seed = Seed::new();
        let callee = large("callee", "");
        let alone = large("caller", "");
        let calls = "x=x^callee(b[..]);x=x^callee(b[1..]);";
        let both = format!("{callee} export \"C\" {}", large("caller", calls));
        let programs = [
            format!("export \"C\" {callee}"),
            format!("export \"C\" {alone}"),
            both,
        ];
        each(&TARGETS, |&target| {
            let measure = |src: &str, limit: u64| {
                let d = wasi::temp();
                d.source(src);
                let text = object(&d, target, limit, Some(ERROR));
                (d, number(&text, " requires "))
            };
            let [a, b] = [&programs[0], &programs[1]].map(|src| measure(src, 1));
            // Both frames alone fit this limit, so the error is for the chain.
            let sum = measure(&programs[2], a.1.max(b.1));
            let label = target.0;
            eprintln!(
                "{label}: callee {} B, caller {} B, chain {} B, limit {LIMIT} B",
                a.1, b.1, sum.1
            );
            assert!(a.1 < LIMIT && b.1 < LIMIT && sum.1 > LIMIT, "{label}");
            assert!(sum.1 >= a.1 + b.1, "{label}");
            // The caller has a larger frame with the two calls than alone, so read
            // both frames from the program with the chain.
            let frames = ["callee", "caller"].map(|name| inspected(&sum.0, name));
            eprintln!("{label}: frames of callee and caller in the combined build {frames:?} B");
            assert!(frames[0] < LIMIT && frames[1] < LIMIT, "{label}");
            assert!(frames[0] + frames[1] > LIMIT, "{label}");
            // The build of this target uses exactly these two frames. The limits
            // below accept 4,560 bytes and reject 4,559.
            assert_eq!((frames, sum.1), ([2_240, 2_320], 4_560), "{label}");
            for (d, size) in [&a, &b] {
                object(d, target, LIMIT, None);
                object(d, target, *size, None);
            }
            for limit in [a.1.max(b.1), LIMIT, sum.1 - 1] {
                let text = object(&sum.0, target, limit, Some(ERROR));
                let message = format!(
                    "caller -> callee requires {} bytes (budget {limit} bytes)",
                    sum.1
                );
                assert!(text.contains(&message), "{label} {text}");
            }
            for limit in [sum.1, sum.1 + 1] {
                object(&sum.0, target, limit, None);
            }
            if target.2 {
                let frames = stack_sizes(&std::fs::read(sum.0.0.join("m.o")).unwrap());
                // `callee` is the first function in the IR.
                let names: Vec<_> = frames.keys().map(String::as_str).collect();
                assert_eq!(names, ["caller", "sx.0"], "{label}");
                let frames = [frames["sx.0"], frames["caller"]];
                eprintln!("{label}: `.stack_sizes` of callee and caller {frames:?} B");
                assert!(frames[0] < LIMIT && frames[1] < LIMIT, "{label}");
                assert!(frames[0] + frames[1] > LIMIT, "{label}");
                assert!(frames[0] + frames[1] <= sum.1, "{label}");
            }
        });
    }
    /// The largest call chain from `root` that the compiler estimates from the IR
    /// for the freestanding target, before `clang` makes any frame.
    fn estimate(src: &str, root: &str) -> u64 {
        let mut d = silex_diag::DiagBag::new();
        let programs = typed(&format!("module m {src}"), &[], Some(X86), &mut d);
        let ir = silex_ir::lower_program(&programs[0], &mut d).unwrap();
        let at = ir.functions.iter().position(|f| f.source_name == root);
        let report = silex_ir::compute_stack_report(&ir);
        report[at.unwrap()].max_call_chain_bytes.unwrap()
    }
    /// Two functions that compute 300 products, and use them again in a second
    /// pass. `clang` computes each product once and keeps it on the stack, which
    /// the estimate from the IR cannot see.
    fn spilling() -> String {
        let function = |name: &str, calls: &str| {
            let pass = |factor: u32| {
                (0..300u64).fold(String::new(), |mut text, i| {
                    let key = i * 2_654_435_761 % 4_294_967_291;
                    write!(
                        text,
                        "x=wrapping_mul_u64(x^wrapping_mul_u64(a^{key}u64,b),{factor}u64);"
                    )
                    .unwrap();
                    text
                })
            };
            let (first, second) = (pass(31), pass(37));
            format!("fn {name}(copy a:u64,copy b:u64)->u64{{var x=1u64;{first}{calls}{second}x}}")
        };
        let calls = "x=x^callee(x,b);x=x^callee(b,x);";
        format!(
            "{} export \"C\" {}",
            function("callee", ""),
            function("caller", calls)
        )
    }
    /// The limit applies to the sum of the frames that `clang` made. The sum is
    /// above the estimate and above each frame, so only the sum can explain the
    /// limit.
    #[test]
    fn native_chain_sum() {
        let _seed = Seed::new();
        let d = wasi::temp();
        let src = spilling();
        d.source(&src);
        let target = TARGETS[2];
        object(&d, target, 1 << 20, None);
        let frames = stack_sizes(&fs::read(d.0.join("m.o")).unwrap());
        let names: Vec<_> = frames.keys().map(String::as_str).collect();
        // `callee` is the first function in the IR.
        assert_eq!(names, ["caller", "sx.0"]);
        let (sum, largest) = (
            frames.values().sum::<u64>(),
            frames["caller"].max(frames["sx.0"]),
        );
        let ir = estimate(&src, "caller");
        eprintln!("native frames {frames:?} B, sum {sum} B, IR chain {ir} B");
        assert!(sum > ir && sum > largest, "{sum} {ir} {largest}");
        object(&d, target, sum, None);
        for limit in [sum - 1, largest, ir] {
            let text = object(&d, target, limit, Some(ERROR));
            if limit >= largest {
                let message =
                    format!("caller -> callee requires {sum} bytes (budget {limit} bytes)");
                assert!(text.contains(&message), "{text}");
            }
        }
    }
    /// The compiler accepts an object only if `.stack_sizes` has a record for each
    /// function. The m139 gate checks this for the workers of `tee_smp_run`.
    #[test]
    fn missing_records() {
        let _seed = Seed::new();
        let mut d = silex_diag::DiagBag::new();
        let programs = typed(&format!("module m {}", spilling()), &[], Some(X86), &mut d);
        let options = silex_codegen_mlir::ReleaseCodegenOptions {
            target_triple: Some(X86.into()),
            freestanding: true,
            max_stack_bytes: Some(1 << 20),
            ..Default::default()
        };
        for (what, records, error) in [
            ("both", &["sx.0", "caller"][..], None),
            (
                "no callee",
                &["caller"],
                Some("missing function stack measurements"),
            ),
            (
                "no caller",
                &["sx.0"],
                Some("missing function stack measurements"),
            ),
            (
                "no section",
                &[],
                Some("missing function stack measurements"),
            ),
        ] {
            let mut asm = String::from(".text\n");
            for name in ["sx.0", "caller"] {
                writeln!(
                    asm,
                    ".globl {name}\n.type {name},@function\n{name}: ret\n.size {name},1"
                )
                .unwrap();
                if records.contains(&name) {
                    writeln!(asm, ".pushsection .stack_sizes,\"o\",@progbits,.text\n.quad {name}\n.uleb128 8\n.popsection").unwrap();
                }
            }
            let dir = wasi::temp();
            fs::write(dir.0.join("m.s"), asm).unwrap();
            let mut clang = Command::new("clang");
            let clang = clang.current_dir(&dir.0);
            let clang = clang.args(["-target", X86, "-c", "m.s", "-o", "m.o"]);
            assert!(clang.status().unwrap().success());
            let bytes = fs::read(dir.0.join("m.o")).unwrap();
            let mut d = silex_diag::DiagBag::new();
            let result = silex_codegen_mlir::emit_release_with_cache(
                &programs[0],
                &options,
                &mut d,
                None,
                None,
                |_, _| Ok(bytes),
            );
            assert_eq!(result.is_some(), error.is_none(), "{what} {:?}", d.items());
            if let Some(text) = error {
                let [found] = d.items() else {
                    panic!("{what} {:?}", d.items())
                };
                assert_eq!(found.code, silex_diag::ErrorCode::E0603_CODEGEN_ERROR);
                assert!(found.message.contains(text), "{what} {}", found.message);
            }
        }
    }
    /// No limit accepts a chain without a known size.
    #[test]
    fn unresolved_frames() {
        let _seed = Seed::new();
        let programs = [
            (
                "recursion",
                "fn r(copy n:u32)->u32{if n==0u32{0u32}else{r(n-1u32)}} export \"C\" fn probe(copy n:u32)->u32{r(n)}",
                "recursive call graph has unbounded stack usage",
            ),
            (
                "mutual recursion",
                "fn a(copy n:u32)->u32{if n==0u32{0u32}else{b(n-1u32)}} fn b(copy n:u32)->u32{if n==0u32{1u32}else{a(n-1u32)}} export \"C\" fn probe(copy n:u32)->u32{a(n)}",
                "recursive call graph has unbounded stack usage",
            ),
            (
                "external call",
                "extern \"C\" cap(Unsafe) {fn outside(let n:u32);} export \"C\" fn probe(let u:cap Unsafe,copy n:u32){outside(n);}",
                "unknown external stack usage for outside",
            ),
        ];
        let jobs: Vec<_> = programs
            .iter()
            .flat_map(|p| TARGETS.map(|target| (p, target)))
            .collect();
        each(&jobs, |((name, src, message), target)| {
            let d = wasi::temp();
            let manifest = r#"[package]
name = "m"
version = "0.1.0"
[policy]
capabilities = ["Unsafe"]
trusted_ffi_files = ["m.sx"]
[[ffi_imports]]
symbol = "outside"
caps = ["Unsafe"]
params = ["let u32@host"]
"#;
            // A manifest cannot list an import that the program does not have.
            if src.contains("outside") {
                std::fs::write(d.0.join("silex.toml"), manifest).unwrap();
            }
            d.source(src);
            for limit in [1, 16_384, 1 << 30] {
                let text = object(&d, *target, limit, Some(ERROR));
                assert!(text.contains(message), "{name} {} {text}", target.0);
            }
        });
    }

    /// A name, the imports, the body that sets `ok`, and the limit in bytes.
    type Entry = (String, String, String, u64);
    /// The twelve entry points of v2.19.0, with the same limits.
    fn previous() -> Vec<Entry> {
        let mut out = vec![];
        for (name, args, limit) in [
            (
                "verify_sev_snp_report_with_vlek_chain",
                "b[..],b[..],b[..],b[..],b[..],1800000000u64,0u8,b[..],b[..],b[..48],0u64",
                48_128,
            ),
            (
                "verify_blackwell_gpu_evidence_v1",
                "b[..],b[..],b[..],b[..],1800000000u64,b[..32],b[..48],b[..48]",
                73_728,
            ),
            (
                "verify_tdx_quote_v5_with_pcs",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0]",
                98_304,
            ),
            (
                "verify_tdx_quote_v5_with_pcs_ex",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0],true",
                98_304,
            ),
        ] {
            let body = format!(
                "let b=[0u8;64];let ok=match {name}({args}){{Option::None=>false,Option::Some(id)=>true}};"
            );
            out.push((
                name.into(),
                format!("import std.tee {{{name}}}"),
                body,
                limit,
            ));
        }
        for (name, local, args) in [
            (
                "snp_channel_seal_key_request",
                "",
                "1u32,9u64,0u32,0u32,0u64,inout page[..]",
            ),
            (
                "snp_channel_open_key_response",
                "var key:[u8;32]@enclave=[0u8;32];",
                "page[..],inout key[..]",
            ),
            (
                "snp_channel_seal_report_request_ex",
                "let data=[0u8;64];",
                "data[..],0u32,2u8,inout page[..]",
            ),
            (
                "snp_channel_open_report_response",
                "var report=[0u8;1184];",
                "page[..],inout report[..]",
            ),
        ] {
            let body = format!(
                "let d=cap_declassify(root);var ch:SnpGuestChannel@enclave=snp_channel();var page=[0u8;4096];{local}let ok={name}(inout ch,{args},d);snp_channel_drop(sink ch);"
            );
            let import =
                format!("import std.tee {{SnpGuestChannel,snp_channel,snp_channel_drop,{name}}}");
            out.push((name.into(), import, body, 16_384));
        }
        for alg in ["aes256_gcm", "chacha20_poly1305"] {
            for (op, args) in [
                ("open", "c[..],t[..],inout p[..]"),
                ("seal", "p[..],inout c[..],inout t[..]"),
            ] {
                let name = format!("{alg}_{op}_enclave");
                let body = format!(
                    "let d=cap_declassify(root);var k:[u8;32]@enclave=[0u8;32];var p:[u8;17]@enclave=[1u8;17];let n=[0u8;12];var c=[0u8;17];var t=[0u8;16];let ok={name}(k[..],n[..],n[..],{args},d);secure_zero(inout p[..]);secure_zero(inout k[..]);"
                );
                out.push((
                    name.clone(),
                    format!("import std.crypto.aead {{{name}}}"),
                    body,
                    8_192,
                ));
            }
        }
        out
    }
    /// The limit of the frames that `clang` makes for the certificate table
    /// verifiers. The estimate from the IR has the lower limit of the hosts.
    const ELF_LIMIT: u64 = 65_536;
    const TABLES: [(&str, &str); 2] = [
        ("verify_sev_snp_report_with_cert_table", ""),
        ("verify_sev_snp_report_with_vlek_cert_table", "b[..],"),
    ];
    /// The nine crypto and two attestation entry points of v2.20.0.
    fn added() -> Vec<Entry> {
        let mut out = vec![];
        for n in [256, 384, 512] {
            let name = format!("sha{n}_enclave");
            let body = format!(
                "let a:[u8;17]@enclave=[1u8;17];var h={name}(a[..]);secure_zero(inout h[..]);let ok=true;"
            );
            let import = format!("import std.crypto.hash {{{name}}}");
            out.push((name, import, body, 8_192));
        }
        for (n, size) in [(256, 32), (384, 48)] {
            for name in [
                format!("hmac_sha{n}_enclave"),
                format!("hkdf_expand_sha{n}_enclave"),
            ] {
                let body = format!(
                    "let d=cap_declassify(root);var k:[u8;{size}]@enclave=[1u8;{size}];var o:[u8;{size}]@enclave=[0u8;{size}];let ok={name}(k[..],k[..],inout o[..],d);secure_zero(inout o[..]);secure_zero(inout k[..]);"
                );
                let import = format!("import std.crypto.hkdf {{{name}}}");
                out.push((name, import, body, 8_192));
            }
        }
        for (op, args) in [
            ("open", "c[..],t[..],inout p[..]"),
            ("seal", "p[..],inout c[..],inout t[..]"),
        ] {
            let name = format!("aes128_gcm_{op}_enclave");
            let body = format!(
                "let d=cap_declassify(root);var k:[u8;16]@enclave=[0u8;16];var p:[u8;17]@enclave=[1u8;17];let n=[0u8;12];var c=[0u8;17];var t=[0u8;16];let ok={name}(k[..],n[..],n[..],{args},d);secure_zero(inout p[..]);secure_zero(inout k[..]);"
            );
            let import = format!("import std.crypto.aead {{{name}}}");
            out.push((name, import, body, 8_192));
        }
        for (name, csp) in TABLES {
            let body = format!(
                "let b=[0u8;64];let ok=match {name}(b[..],b[..],b[..],b[..],1800000000u64,0u8,{csp}b[..],b[..48],0u64){{Option::None=>false,Option::Some(id)=>true}};"
            );
            let import = format!("import std.tee {{{name}}}");
            out.push((name.into(), import, body, 48_128));
        }
        out
    }
    /// Run `silexc` with a stack limit. The error is the size that the first
    /// rejected chain needs. That can be the chain of an inner function.
    fn limited(d: &wasi::Temp, args: &[&str], limit: u64) -> Result<String, u64> {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args(["build", "m.sx", "--no-cache", "--diag=json"])
            .args(args)
            .arg(format!("--max-stack-bytes={limit}"))
            .output()
            .unwrap();
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        if out.status.success() {
            return Ok(text);
        }
        assert!(text.contains(ERROR), "{text}");
        let need = number(&text, " requires ");
        assert!(need > limit, "{text}");
        Err(need)
    }
    /// The exact smallest limit that the build accepts, from a lower bound. The
    /// build must accept `size` and `ceiling`, and reject `size - 1`.
    fn exact(d: &wasi::Temp, args: &[&str], from: u64, ceiling: u64) -> u64 {
        let mut size = from;
        while let Err(need) = limited(d, args, size) {
            size = need;
        }
        assert!(size > 0 && size <= ceiling, "{size} of {ceiling}");
        limited(d, args, ceiling).unwrap();
        assert_eq!(limited(d, args, size - 1), Err(size));
        size
    }
    fn known(text: &str) -> u64 {
        assert!(
            !text.contains("unbounded") && !text.contains("\"frame_bytes\":null"),
            "{text}"
        );
        number(text, "\"max_call_chain_bytes\":")
    }
    #[test]
    fn ceilings() {
        let _seed = Seed::new();
        let (previous, added) = (previous(), added());
        assert_eq!((previous.len(), added.len()), (12, 11));
        let jobs: Vec<_> = previous
            .iter()
            .chain(&added)
            .flat_map(|e| TARGETS.map(|target| (e, target)))
            .collect();
        let lines = each(
            &jobs,
            |((name, import, body, limit), (label, mode, bare))| {
                let d = wasi::temp();
                d.grant("\"Declassify\"");
                d.source(&if *bare {
                    format!("{import} fn main(sink root:RootCap){{{body}if ok{{trap();}}}}")
                } else {
                    format!("{import} fn main(sink root:RootCap)->i32{{{body}if ok{{1i32}}else{{0i32}}}}")
                });
                let mut args = vec![*mode, "--emit=exe"];
                if *bare {
                    args.extend(["--freestanding", "--boot-format=pvh", "--target", X86]);
                }
                // A freestanding build also checks the frames that `clang` made.
                let table = TABLES.iter().any(|t| t.0 == name);
                let ceiling = if *bare && table { ELF_LIMIT } else { *limit };
                let size = known(&limited(&d, &args, ceiling).unwrap());
                assert!(size > 0 && size <= *limit, "{name} {label} {size}");
                let exact = exact(&d, &args, size, ceiling);
                assert!(*bare || exact == size, "{name} {label} {size} {exact}");
                format!(
                    "{name}, {label}: IR {size} of {limit} bytes, exact {exact} of {ceiling} bytes"
                )
            },
        );
        for line in lines {
            eprintln!("ceiling: {line}");
        }
    }
    /// The optimizer cannot remove a verifier that gets its input at run time.
    #[test]
    fn table_verifier_objects() {
        let _seed = Seed::new();
        let lines = each(&TABLES, |(name, csp)| {
            let d = wasi::temp();
            d.grant("");
            let csp = if csp.is_empty() { "" } else { "csp," };
            let src = format!(
                "import std.tee {{{name}}} export \"C\" fn verify(let report:Slice[u8],let t:Slice[u8],let ark:Slice[u8],let crl:Slice[u8],let csp:Slice[u8],copy now:u64,copy gen:u8,let data:Slice[u8],let m:Slice[u8],copy floor:u64)->bool{{match {name}(report,t,ark,crl,now,gen,{csp}data,m,floor){{Option::None=>false,Option::Some(id)=>true}}}}"
            );
            d.source(&src);
            let args = ["--release", "--freestanding", "--target", X86, "--emit=obj"];
            let size = exact(&d, &args, 1, ELF_LIMIT);
            limited(&d, &args, size).unwrap();
            let frames = stack_sizes(&std::fs::read(d.0.join("m.o")).unwrap());
            assert!(frames.contains_key("verify"));
            // The limit is above the estimate and above each frame, so the build
            // adds up the frames of `clang`.
            let ir = estimate(&src, "verify");
            let largest = *frames.values().max().unwrap();
            assert!(size > ir && size > largest, "{name} {size} {ir} {largest}");
            let functions = frames.len();
            format!(
                "{name}, object: exact {size} of {ELF_LIMIT} bytes, IR {ir} bytes, largest of {functions} frames {largest} bytes"
            )
        });
        for line in lines {
            eprintln!("ceiling: {line}");
        }
    }
    /// A caller owns the 108,416-byte wire buffer, so measure each entry point
    /// that borrows it, and not a `main` that holds the buffer.
    #[test]
    fn tls_ceilings() {
        const LIMIT: u64 = 65_536;
        let _seed = Seed::new();
        let init = "inout w:TlsWireBuf,inout s:TlsSecrets@enclave,inout e:[u8;64]@enclave,let a:Slice[u8],let l:Slice[usize],let h:Slice[u8],let d:cap Declassify";
        let entries = [
            (
                "tls_client_init_pinned_strict",
                init,
                "TlsStep",
                "inout w,inout s,inout e,a,l,h,false,1u64,d",
            ),
            (
                "tls_client_init_mtls_strict",
                init,
                "TlsStep",
                "inout w,inout s,inout e,TlsSignKeyKind::Ed25519,a,l,h,false,1u64,d",
            ),
            (
                "tls_server_peer_spiffe_id",
                "let w:TlsWireBuf,let h:Slice[u8],inout b:MutSlice[u8],inout n:usize",
                "Result[bool,X509Error]",
                "w,h,1u8,inout b,inout n",
            ),
            (
                "tls_server_peer_leaf_der",
                "let w:TlsWireBuf,inout b:MutSlice[u8],inout n:usize",
                "bool",
                "w,inout b,inout n",
            ),
            (
                "tls_server_peer_leaf_sha256",
                "let w:TlsWireBuf,inout b:[u8;32]",
                "bool",
                "w,inout b",
            ),
        ];
        let jobs: Vec<_> = entries
            .iter()
            .flat_map(|e| super::MODES.map(|mode| (e, mode)))
            .collect();
        let lines = each(&jobs, |((name, params, ret, args), mode)| {
            let d = wasi::temp();
            d.grant("\"Declassify\"");
            d.source(&format!(
                "import std.tls {{TlsWireBuf,TlsSecrets,TlsStep,TlsSignKeyKind,{name}}}; import std.crypto.x509 {{X509Error}}; fn probe({params})->{ret}{{{name}({args})}}"
            ));
            // Both hosted backends use the chain that `inspect` reports.
            let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
            let chain = |name: &str| {
                let head = format!("\"name\":\"{name}\",\"module\":");
                number(
                    report.split_once(&head).expect(name).1,
                    "\"max_call_chain_bytes\":",
                )
            };
            let (root, probe) = (chain(name), chain("probe"));
            assert!(
                root > 0 && root < probe && probe <= LIMIT,
                "{name} {root} {probe}"
            );
            let size = exact(&d, &[mode, "--emit=obj"], probe, LIMIT);
            assert_eq!(size, probe, "{name} {mode}");
            format!("{name}, {mode}: {root} of {LIMIT} bytes, exact {size} with the probe")
        });
        for line in lines {
            eprintln!("ceiling: {line}");
        }
        // This entry point has a `main` that holds the buffer.
        each(&super::MODES, |mode| {
            const LIMIT: u64 = 1_572_864;
            let d = wasi::temp();
            d.grant("\"Declassify\"");
            d.source(
                r"import std.tls {TlsStep,TlsSecrets,tls_wire,tls_secrets,tls_secrets_drop,tls_client_step_mtls}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var w=tls_wire();var s:TlsSecrets@enclave=tls_secrets();
 let a=[1u8;1];let l=[1usize];let k:[u8;32]@enclave=[1u8;32];
 let result=tls_client_step_mtls(inout w,inout s,a[..],l[..],a[..],false,1u64,a[..],l[..],k[..],d);
 tls_secrets_drop(sink s);match result{TlsStep::Continue=>0i32,_=>1i32}
}",
            );
            let args = [*mode, "--emit=exe"];
            let size = known(&limited(&d, &args, LIMIT).unwrap());
            assert_eq!(exact(&d, &args, size, LIMIT), size, "{mode}");
            eprintln!("ceiling: tls_client_step_mtls, {mode}: {size} of {LIMIT} bytes");
        });
    }
}

/// The images, sizes and inventory of the release.
#[allow(dead_code)]
mod images {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");
    pub fn frozen() {
        // PVH and one vCPU of each IGVM type, then the shared windows.
        check_private_images();
        check_baseline();
    }
}
mod release {
    use super::tee_abi_ref::*;
    use super::{Seed, each, image, images, sha256, wasi};
    use std::{fs, path::PathBuf, process::Command};
    include!("common/release_sizes.rs");
    const VERSION: &str = "2.20.0";

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }
    #[test]
    fn frozen_digests() {
        let _seed = Seed::new();
        images::frozen();
        let pins = [
            (
                "sev-snp",
                2,
                M134_BASELINE_SNP_V2_LEN,
                M134_BASELINE_SNP_V2_SHA256,
            ),
            (
                "sev-snp",
                64,
                M134_BASELINE_SNP_V64_LEN,
                M134_BASELINE_SNP_V64_SHA256,
            ),
            (
                "tdx",
                2,
                M134_BASELINE_TDX_V2_LEN,
                M134_BASELINE_TDX_V2_SHA256,
            ),
            (
                "tdx",
                64,
                M134_BASELINE_TDX_V64_LEN,
                M134_BASELINE_TDX_V64_SHA256,
            ),
        ];
        each(&pins, |&(tee, n, len, hash)| {
            let (tee, count) = (format!("--boot-tee={tee}"), format!("--boot-vcpus={n}"));
            let bytes = image(M134_BASELINE_SOURCE, &["--boot-format=igvm", &tee, &count]);
            assert_eq!(bytes.len(), len, "{tee} {n}");
            assert_eq!(sha256::digest(bytes), hash, "{tee} {n}");
        });
    }
    #[test]
    fn release_sizes() {
        let _seed = Seed::new();
        check_release_sizes();
    }
    /// The `--test` names of each `cargo test` command that has any. The other
    /// commands run all targets or another workspace. Stops at inline `#`
    /// comments and Cargo's `--` test-harness separator.
    fn test_lists(workflow: &str) -> Vec<Vec<&str>> {
        let mut out = vec![];
        for raw_line in workflow.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            for command in line.split(['&', ';', '|']) {
                let words: Vec<_> = command.split_whitespace().collect();
                let Some(at) = words.windows(2).position(|w| w == ["cargo", "test"]) else {
                    continue;
                };
                // A continued command would hide its other names.
                assert_ne!(words.last(), Some(&"\\"), "{line}");
                let mut names = vec![];
                let mut rest = words[at + 2..].iter();
                while let Some(word) = rest.next() {
                    if *word == "--" {
                        break;
                    }
                    if *word == "--test" {
                        names.push(*rest.next().expect("a name after --test"));
                    } else if let Some(name) = word.strip_prefix("--test=") {
                        names.push(name);
                    }
                }
                if !names.is_empty() {
                    out.push(names);
                }
            }
        }
        out
    }
    /// Exactly `count` commands have a list, and each names this gate once.
    fn listed(workflow: &str, count: usize) -> Result<(), String> {
        let lists = test_lists(workflow);
        if lists.len() != count {
            return Err(format!("{} commands", lists.len()));
        }
        for (i, names) in lists.iter().enumerate() {
            let found = names.iter().filter(|n| **n == super::GATE).count();
            if found != 1 {
                return Err(format!("command {i} has {found}"));
            }
        }
        Ok(())
    }
    /// CI and the release run this gate and the mandatory MLIR 18 smoke test.
    #[test]
    fn workflows() {
        let _seed = Seed::new();
        for (file, lists) in [("ci.yml", 5), ("release.yml", 3)] {
            let text = fs::read_to_string(root().join(".github/workflows").join(file)).unwrap();
            assert_eq!(listed(&text, lists), Ok(()), "{file}");
            // Move the gate from each command to the next one. The file still has
            // the same number of names, but one command does not run the gate.
            let gate = format!(" --test {}", super::GATE);
            let at: Vec<_> = text.match_indices(&gate).map(|m| m.0).collect();
            assert_eq!(at.len(), lists, "{file}");
            for i in 0..lists {
                let to = at[(i + 1) % lists];
                let mut moved = text.clone();
                // Change the later position first, so the other one stays valid.
                if to > at[i] {
                    moved.insert_str(to, &gate);
                    moved.replace_range(at[i]..at[i] + gate.len(), "");
                } else {
                    moved.replace_range(at[i]..at[i] + gate.len(), "");
                    moved.insert_str(to, &gate);
                }
                assert_eq!(moved.matches(&gate).count(), lists, "{file}");
                assert_eq!(moved.len(), text.len(), "{file}");
                let error = listed(&moved, lists).unwrap_err();
                assert!(error.starts_with("command "), "{file} {i}: {error}");
                // Moving the gate behind an inline `#` comment or Cargo's `--`
                // separator keeps the raw substring count identical but omits the test.
                for sep in [" #", " --"] {
                    let mut hidden = text.clone();
                    hidden.replace_range(at[i]..at[i] + gate.len(), &format!("{sep}{gate}"));
                    assert_eq!(hidden.matches(&gate).count(), lists, "{file} {sep}");
                    let error = listed(&hidden, lists).unwrap_err();
                    assert!(error.starts_with("command "), "{file} {i} {sep}: {error}");
                }
            }
            let smoke = "bash scripts/mlir18-smoke.sh ./target/release/silexc";
            let line = |l: &&str| l.trim().trim_start_matches("run: ") == smoke;
            assert_eq!(text.lines().filter(line).count(), 1, "{file}");
        }
        // The schema checks of CI compare the reports with this release.
        let ci = fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap();
        for field in [
            r#"doc["compiler_version"]"#,
            r#"run["tool"]["driver"]["version"]"#,
        ] {
            let pin = format!("{field} == \"{VERSION}\"");
            assert_eq!(ci.matches(field).count(), 1, "{field}");
            assert!(ci.contains(&pin), "{pin}");
        }
    }
    /// The wire buffer keeps its size on both backends.
    #[test]
    fn wire_buffer_size() {
        let _seed = Seed::new();
        let d = wasi::temp();
        d.source("import std.tls {TlsWireBuf} fn main(sink root:RootCap)->i32{if size_of[TlsWireBuf]()==108416usize{0i32}else{1i32}}");
        for mode in super::MODES {
            d.run(
                &[
                    "build",
                    "m.sx",
                    mode,
                    "--no-cache",
                    "--emit=exe",
                    "--out",
                    "out",
                ],
                "",
                None,
            );
            assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
        }
    }
    /// No new dependency, unsafe Rust or diagnostic code, and one version.
    #[test]
    fn inventory() {
        let _seed = Seed::new();
        let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
        let workspace = manifest.split("[workspace.package]\n").nth(1).unwrap();
        let version = format!("version = \"{VERSION}\"");
        assert!(
            workspace
                .lines()
                .take_while(|l| !l.starts_with('['))
                .any(|l| l == version)
        );
        let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
        let mut internal = 0;
        let mut external = vec![];
        for package in lock.split("[[package]]\n").skip(1) {
            let field = |name: &str| {
                let prefix = format!("{name} = \"");
                let line = package.lines().find_map(|l| l.strip_prefix(&prefix));
                line.map(|l| l.trim_end_matches('"').to_owned())
            };
            if field("source").is_some() {
                external.push(["name", "version", "source", "checksum"].map(|k| field(k).unwrap()));
            } else {
                assert_eq!(field("version").as_deref(), Some(VERSION));
                internal += 1;
            }
        }
        assert_eq!((external.len(), internal), (44, 10));
        assert_eq!(lock.matches("[[package]]").count(), 54);
        external.sort_unstable();
        let rows: String = external.iter().map(|r| r.join("\t") + "\n").collect();
        let digest = include_str!("fixtures/cargo_lock_external.sha256").trim();
        assert_eq!(sha256::digest(rows.into_bytes()), digest);
        let mut crates = 0;
        for dir in fs::read_dir(root().join("crates")).unwrap() {
            let src = dir.unwrap().path().join("src");
            for name in ["lib.rs", "main.rs"] {
                if let Ok(text) = fs::read_to_string(src.join(name)) {
                    let forbid = text.lines().any(|l| l == "#![forbid(unsafe_code)]");
                    assert!(forbid, "{}", src.join(name).display());
                    crates += 1;
                }
            }
        }
        assert_eq!(crates, 10);
        let codes: Vec<_> = silex_diag::ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        let count = |prefix| codes.iter().filter(|c| c.starts_with(prefix)).count();
        assert_eq!((count("E"), count("W"), codes.len()), (109, 2, 111));
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .arg("--version")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("silexc {VERSION}\n")
        );
    }
}
