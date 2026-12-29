#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", target_os = "macos"))]
//! Seeded gate for the v2.13 confidential CUDA, IGVM window and AVX-512 work.
//! Set `SILEX_SIM_SEED` to the printed value to replay a failure.
//! Lane 1 signs GPU evidence and passes it to the pure-Silex verifier on both
//! backends, then injects driver faults into the production CUDA runtime over
//! mock libcuda and mock NVML. The verifier cases carry an explicit verdict.
//! The production runtime keeps its own clock and nonce, so only the choice of
//! faults replays there. OpenSSL signs with deterministic nonces where it can.
//! Otherwise signatures differ between runs, and a failed case saves its frame.
//! Lane 2 parses seeded IGVM images and walks every page table. It never boots
//! an image. Lane 3 runs the emitted AVX-512 VNNI IR with a portable model of
//! `vpdpbusd`, disassembles the machine code and simulates CPUID and XCR0.
//! No physical GPU, TEE or AVX-512 VNNI CPU is used.
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
use silex_codegen_mlir::{CPU_RUNTIME, CpuProfile, entry_startup, native_verify, startup_flags};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs,
    io::{Read, Write as _},
    panic,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
};

type Bytes = Vec<u8>;
const MODES: [&str; 2] = ["--dev", "--release"];

struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// A value in `low..high`.
    fn range(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low)
    }
    fn pick(&mut self, n: usize) -> usize {
        usize::try_from(self.range(0, n as u64)).unwrap()
    }
    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.byte())
    }
    fn flip(&mut self, b: &mut [u8]) {
        let i = self.pick(b.len());
        b[i] ^= 1 << self.pick(8);
    }
    fn choose<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.pick(items.len())]
    }
}
fn seed() -> u64 {
    let seed = env::var("SILEX_SIM_SEED").map_or(0x511e_0213_0000_0127, |v| {
        let s = v.replace('_', "");
        s.strip_prefix("0x")
            .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
            .expect("SILEX_SIM_SEED must be a decimal or 0x-prefixed u64")
    });
    // The test harness shows this line for each failed test.
    eprintln!("SILEX_SIM_SEED={seed}");
    seed
}
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}
fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Scratch space, removed by the owner. A failing test keeps it, because it
/// holds the failing input.
struct Lab(PathBuf, bool);
impl Drop for Lab {
    fn drop(&mut self) {
        if self.1 && !thread::panicking() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .canonicalize()
            .unwrap()
            .join(format!("m127-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir, true)
    }
    fn sub(&self, name: &str) -> Self {
        let dir = self.0.join(name);
        fs::create_dir_all(&dir).unwrap();
        Self(dir, false)
    }
    fn output(&self, program: &str, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(program)
            .current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &self.0)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{program}: {e}"));
        let mut stdin = child.stdin.take().unwrap();
        thread::scope(|s| {
            // A crashed child closes the pipe. Report its status instead.
            s.spawn(move || {
                let _ = stdin.write_all(input);
            });
            child.wait_with_output().unwrap()
        })
    }
    fn run(&self, program: &str, args: &[&str], input: &[u8]) -> Bytes {
        let out = self.output(program, args, input);
        assert!(
            out.status.success(),
            "{program} {args:?} {} {} {}",
            out.status,
            text(&out.stdout),
            text(&out.stderr)
        );
        out.stdout
    }
    fn silexc(&self, args: &[&str]) -> String {
        text(&self.run(env!("CARGO_BIN_EXE_silexc"), args, &[]))
    }
    fn openssl(&self, args: &[&str], input: &[u8]) -> Bytes {
        self.run("openssl", args, input)
    }
    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), data).unwrap();
    }
    fn exe(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

// ---- Lane 1: signed GPU evidence ----

fn der(tag: u8, value: &[u8]) -> Bytes {
    let mut v = vec![tag];
    match value.len() {
        n @ 0..128 => v.push(u8::try_from(n).unwrap()),
        n @ 128..256 => v.extend([129, u8::try_from(n).unwrap()]),
        n => {
            v.push(130);
            v.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    v.extend(value);
    v
}
fn seq(items: &[Bytes]) -> Bytes {
    der(48, &items.concat())
}
fn oid(b: &[u8]) -> Bytes {
    der(6, b)
}
/// A small non-negative INTEGER. Every caller stays below 128.
fn int(n: u8) -> Bytes {
    assert!(n < 128);
    der(2, &[n])
}
fn dn(name: &str) -> Bytes {
    seq(&[der(49, &seq(&[oid(&[85, 4, 3]), der(12, name.as_bytes())]))])
}
fn ext(id: &[u8], critical: bool, v: &[u8]) -> Bytes {
    let mut fields = vec![oid(id)];
    if critical {
        fields.push(der(1, &[255]));
    }
    fields.push(der(4, v));
    seq(&fields)
}
fn ecdsa(sha384: bool) -> Bytes {
    seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2 + u8::from(sha384)])])
}
fn firmware(value: &[u8; 48]) -> Bytes {
    seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), der(4, value)])
}
/// `UTCTime` before 2050, `GeneralizedTime` from then on.
fn date(year: u16) -> Bytes {
    if year < 2050 {
        der(23, format!("{:02}0101000000Z", year % 100).as_bytes())
    } else {
        der(24, format!("{year}0101000000Z").as_bytes())
    }
}
/// January 1, 00:00:00 UTC of the years in the certificates.
const Y2020: u64 = 1_577_836_800;
const Y2021: u64 = 1_609_459_200;
const Y2049: u64 = 2_493_072_000;
const Y2099: u64 = 4_070_908_800;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Profile {
    /// Every issuer, including the on-die one, can sign CRLs.
    Hopper,
    /// The on-die issuer lacks cRLSign, so only the two upper edges have CRLs.
    H100,
    Blackwell,
}
const PROFILES: [Profile; 3] = [Profile::Hopper, Profile::H100, Profile::Blackwell];
impl Profile {
    fn id(self) -> u32 {
        if self == Self::Blackwell { 2 } else { 1 }
    }
    fn mask(self) -> u8 {
        match self {
            Self::Hopper => 0b1111,
            Self::H100 => 0b1100,
            Self::Blackwell => 0,
        }
    }
    fn edges(self) -> usize {
        if self == Self::Hopper { 4 } else { 2 }
    }
}
/// Certificate `i + 1` issues certificate `i`. The root signs itself.
const NAMES: [&str; 5] = ["leaf", "brom", "device", "intermediate", "root"];
const ROOT: usize = 4;

/// Seeded keys, serial numbers and measurements of one device.
struct Pki<'a> {
    lab: &'a Lab,
    profile: Profile,
    /// The healthy validity period of every certificate and CRL.
    dates: Dates,
    /// Extra signing options for RFC 6979 nonces, if this OpenSSL has them.
    sign: &'static [&'static str],
    keys: [Bytes; 5],
    serials: [u8; 5],
    fwid: [u8; 48],
    record: Bytes,
    responder: [u8; 32],
}
/// The validity period of one certificate. The others keep the fixture's own.
#[derive(Clone, Copy)]
struct Dates {
    cert: usize,
    years: [u16; 2],
}
const CURRENT: Dates = Dates {
    cert: ROOT,
    years: [2020, 2049],
};
/// The production runtime reads the live clock, so its evidence must not lapse.
const LIVE: Dates = Dates {
    cert: ROOT,
    years: [2020, 2098],
};
impl<'a> Pki<'a> {
    fn new(lab: &'a Lab, profile: Profile, dates: Dates, r: &mut SplitMix) -> Self {
        let version = text(&lab.openssl(&["version"], &[]));
        assert!(version.starts_with("OpenSSL 3."), "{version}");
        // Derive each key from the seed through a SEC 1 private-key encoding.
        let keys = NAMES.map(|name| {
            let mut scalar = r.array::<48>();
            scalar[0] = 1 + (scalar[0] & 63); // Stay in 1..n.
            let curve = der(160, &oid(&[43, 129, 4, 0, 34]));
            let key = seq(&[int(1), der(4, &scalar), curve]);
            lab.openssl(&["pkey", "-inform", "DER", "-out", name], &key);
            lab.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[])
        });
        let fixed: &[&str] = &["-sigopt", "nonce-type:1"];
        let probe = [&["dgst", "-sha384", "-sign", "leaf"], fixed].concat();
        let sign = if lab.output("openssl", &probe, b"x").status.success() {
            fixed
        } else {
            &[]
        };
        // One seeded DMTF block, then the device mode block of real evidence.
        let value: Bytes = (0..=r.pick(40)).map(|_| r.byte()).collect();
        let n = u8::try_from(value.len()).unwrap();
        let mut record = vec![1, 1, n + 3, 0, 1, n, 0];
        record.extend(value);
        record.extend([254, 1, 3, 0, 128, 0, 0]);
        Self {
            lab,
            profile,
            dates,
            sign,
            keys,
            serials: std::array::from_fn(|i| u8::try_from(16 * (i + 1) + r.pick(16)).unwrap()),
            fwid: r.array(),
            record,
            responder: r.array(),
        }
    }
    fn signature(&self, key: &str, sha384: bool, msg: &[u8]) -> Bytes {
        let hash = if sha384 { "-sha384" } else { "-sha256" };
        let args = [&["dgst", hash, "-sign", key], self.sign].concat();
        self.lab.openssl(&args, msg)
    }
    fn signed(&self, key: &str, sha384: bool, tbs: Bytes) -> Bytes {
        let sig = [vec![0], self.signature(key, sha384, &tbs)].concat();
        seq(&[tbs, ecdsa(sha384), der(3, &sig)])
    }
    fn digest(&self, msg: &[u8]) -> [u8; 48] {
        let out = self.lab.openssl(&["dgst", "-sha384", "-binary"], msg);
        out.try_into().unwrap()
    }
    fn measurement(&self) -> [u8; 48] {
        self.digest(&self.record)
    }
    fn cert(&self, i: usize, years: [u16; 2]) -> Bytes {
        const DIGITAL_SIGNATURE: [u8; 2] = [7, 128];
        const CERT_SIGN: [u8; 2] = [2, 4];
        const CERT_AND_CRL_SIGN: [u8; 2] = [1, 6];
        let black = self.profile == Profile::Blackwell;
        let parent = NAMES[(i + 1).min(ROOT)];
        let usage = match i {
            0 => DIGITAL_SIGNATURE,
            1 if self.profile == Profile::H100 => CERT_SIGN,
            1 | 2 if black => CERT_SIGN,
            _ => CERT_AND_CRL_SIGN,
        };
        let mut extensions = vec![ext(&[85, 29, 15], true, &der(3, &usage))];
        if i > 0 {
            let path = int(u8::try_from(i - 1).unwrap());
            let basic = seq(&[der(1, &[255]), path]);
            extensions.push(ext(&[85, 29, 19], true, &basic));
        } else if black {
            let fwids = [firmware(&self.fwid), firmware(&[0; 48])].concat();
            let dice = seq(&[
                der(128, b"NVIDIA"),
                der(129, b"GB100"),
                der(130, b"GSP"),
                der(131, &[1]),
                der(166, &fwids),
                der(135, &[0, 128]),
            ]);
            extensions.push(ext(&[85, 29, 19], true, &seq(&[])));
            extensions.push(ext(&[103, 129, 5, 5, 4, 1, 1], true, &dice));
        } else {
            let info = seq(&[int(1), self.keys[1].clone(), firmware(&self.fwid)]);
            extensions.push(ext(&[103, 129, 5, 5, 4, 1], false, &info));
        }
        let tbs = seq(&[
            der(160, &int(2)),
            int(self.serials[i]),
            ecdsa(true),
            dn(parent),
            seq(&years.map(date)),
            dn(NAMES[i]),
            self.keys[i].clone(),
            der(163, &seq(&extensions)),
        ]);
        self.signed(parent, true, tbs)
    }
    fn chain(&self, d: Dates) -> [Bytes; 5] {
        std::array::from_fn(|i| {
            let years = if i == d.cert {
                d.years
            } else {
                self.dates.years
            };
            self.cert(i, years)
        })
    }
    fn crl(&self, edge: usize, serial: u8, last: u16) -> Bytes {
        let issuer = NAMES[edge + 1];
        let tbs = seq(&[
            int(1),
            ecdsa(false),
            dn(issuer),
            date(2020),
            date(last),
            seq(&[seq(&[int(serial), date(2020)])]),
            der(160, &seq(&[ext(&[85, 29, 20], false, &int(1))])),
        ]);
        self.signed(issuer, false, tbs)
    }
    /// Current CRLs of every issuer, root first. No certificate has serial 9.
    fn crls(&self) -> [Bytes; 4] {
        [3, 2, 1, 0].map(|edge| self.crl(edge, 9, self.dates.years[1]))
    }
    /// An SPDM transcript with a raw `r || s` signature over all of it.
    fn report(&self, nonce: &[u8; 32]) -> Bytes {
        let mut out = vec![17, 224, 1, 255];
        out.extend(nonce);
        out.extend([3, 17, 96, 0, 3, 2]);
        out.extend(&u32::try_from(self.record.len()).unwrap().to_le_bytes()[..3]);
        out.extend(&self.record);
        out.extend(self.responder);
        out.extend([52, 0, 20, 0, 48, 0]);
        out.extend(self.fwid);
        let sig = self.signature("leaf", true, &out);
        let mut p = 2;
        for _ in 0..2 {
            assert_eq!(sig[p], 2);
            let end = p + 2 + usize::from(sig[p + 1]);
            let digits = &sig[(p + 2).max(end.saturating_sub(48))..end];
            out.resize(out.len() + 48 - digits.len(), 0);
            out.extend(digits);
            p = end;
        }
        assert_eq!(p, sig.len());
        out
    }
    fn pem(&self, chain: &[Bytes]) -> Bytes {
        let mut out = Vec::new();
        for cert in chain {
            out.extend(b"-----BEGIN CERTIFICATE-----\n");
            out.extend(self.lab.openssl(&["base64"], cert));
            out.extend(b"-----END CERTIFICATE-----\n");
        }
        assert!(out.len() <= 5120);
        out
    }
}
fn sxga(ordinal: [u8; 4], nonce: &[u8], report: &[u8], pem: &[u8]) -> Bytes {
    let size = |b: &[u8]| u32::try_from(b.len()).unwrap().to_le_bytes();
    let mut out = [b"SXGA", &[1, 0, 0, 0][..], &ordinal, nonce].concat();
    out.extend(size(report));
    out.extend(size(pem));
    out.extend(report);
    out.extend(pem);
    out
}

/// The arguments of `silex_cc_verify_gpu_evidence`.
#[derive(Clone)]
struct Case {
    profile: u32,
    raw: Bytes,
    root: Bytes,
    crls: Bytes,
    mask: u8,
    now: u64,
    nonce: Bytes,
    fwid: Bytes,
    measurement: Bytes,
}
impl Case {
    fn with(&self, edit: impl FnOnce(&mut Self)) -> Self {
        let mut c = self.clone();
        edit(&mut c);
        c
    }
    fn frame(&self) -> Bytes {
        let mut out = Vec::new();
        for n in [u64::from(self.profile), u64::from(self.mask), self.now] {
            out.extend(n.to_le_bytes());
        }
        for b in [
            &self.raw,
            &self.root,
            &self.crls,
            &self.nonce,
            &self.fwid,
            &self.measurement,
        ] {
            out.extend((b.len() as u64).to_le_bytes());
            out.extend(b);
        }
        out
    }
}
const DRIVER: &str = r#"
#include "silex_gpu_cc_verifier.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { uint8_t *data, *copy; uint64_t len; } Field;
int main(void) {
    uint64_t head[3];
    while (fread(head, 8, 3, stdin) == 3) {
        Field f[6];
        for (int i = 0; i < 6; i++) {
            if (fread(&f[i].len, 8, 1, stdin) != 1 || f[i].len > 1 << 20) return 3;
            /* Exact allocations put any overread outside the object. */
            f[i].data = malloc(f[i].len ? f[i].len : 1);
            f[i].copy = malloc(f[i].len ? f[i].len : 1);
            if (!f[i].data || !f[i].copy || fread(f[i].data, 1, f[i].len, stdin) != f[i].len) return 4;
            memcpy(f[i].copy, f[i].data, f[i].len);
        }
        uint32_t verdict = silex_cc_verify_gpu_evidence((uint32_t)head[0],
            f[0].data, f[0].len, f[1].data, f[1].len, f[2].data, f[2].len, (uint8_t)head[1],
            head[2], f[3].data, f[3].len, f[4].data, f[4].len, f[5].data, f[5].len);
        for (int i = 0; i < 6; i++) {
            if (memcmp(f[i].copy, f[i].data, f[i].len)) return 5;
            free(f[i].data);
            free(f[i].copy);
        }
        printf("%u\n", verdict);
        fflush(stdout);
    }
    return 0;
}
"#;

/// Build the shipped verifier within its documented stack ceiling.
fn build_verifier(lab: &Lab, mode: &str) {
    lab.write(
        "silex_gpu_cc_verifier.sx",
        include_str!("../../../runtime/silex_gpu_cc_verifier.sx"),
    );
    lab.silexc(&[
        "build",
        "silex_gpu_cc_verifier.sx",
        mode,
        "--emit=obj,header",
        "--no-cache",
        "--max-stack-bytes=73728",
    ]);
}

/// Labelled cases with the verdict that the policy requires.
struct Batch(Vec<(String, Case, bool)>);
impl Batch {
    fn some(&mut self, label: impl Into<String>, c: Case) {
        self.0.push((label.into(), c, true));
    }
    fn none(&mut self, label: impl Into<String>, c: Case) {
        self.0.push((label.into(), c, false));
    }
}

fn verifier_cases(pki: &Pki, r: &mut SplitMix) -> Batch {
    let mut batch = Batch(Vec::new());
    let profile = pki.profile;
    let black = profile == Profile::Blackwell;
    let nonce: [u8; 32] = r.array();
    let ordinal: [u8; 4] = r.array();
    let certs = pki.chain(CURRENT);
    let crls = pki.crls();
    let edges = profile.edges();
    let (report, pem) = (pki.report(&nonce), pki.pem(&certs));
    let good = Case {
        profile: profile.id(),
        raw: sxga(ordinal, &nonce, &report, &pem),
        root: certs[ROOT].clone(),
        crls: crls[..edges].concat(),
        mask: profile.mask(),
        now: r.range(Y2021 + 1, Y2049),
        nonce: nonce.to_vec(),
        fwid: pki.fwid.to_vec(),
        measurement: pki.measurement().to_vec(),
    };
    batch.some("valid", good.clone());

    // Time. Every certificate and CRL runs from the start of 2020 to that of 2049.
    for (label, now, valid) in [
        ("first second", Y2020, true),
        // M123 pins the exclusive bound: a CRL is current while now < nextUpdate.
        ("last second", Y2049 - 1, true),
        ("at nextUpdate", Y2049, false),
        ("before notBefore", Y2020 - 1, false),
        ("after notAfter", Y2049 + 1, false),
        ("epoch", 0, false),
        ("largest time", u64::MAX, false),
        ("seeded past", r.range(1, Y2020), false),
        ("seeded future", r.range(Y2049 + 1, Y2099), false),
    ] {
        batch
            .0
            .push((label.into(), good.with(|c| c.now = now), valid));
    }
    for (cert, name) in NAMES.into_iter().enumerate() {
        for (label, years) in [("expired", [2020, 2021]), ("future", [2099, 2100])] {
            let chain = pki.chain(Dates { cert, years });
            let c = good.with(|c| {
                c.raw = sxga(ordinal, &nonce, &report, &pki.pem(&chain));
                c.root.clone_from(&chain[ROOT]);
            });
            if label == "expired" {
                // The same bytes pass while the certificate is valid.
                let now = r.range(Y2020, Y2021);
                batch.some(format!("{name} not yet expired"), c.with(|c| c.now = now));
            }
            batch.none(format!("{name} {label}"), c);
        }
    }

    // Revocation, at each edge that has a CRL.
    for i in 0..edges {
        let edge = 3 - i;
        let replace = |crl: Bytes| {
            let mut list = crls[..edges].to_vec();
            list[i] = crl;
            good.with(|c| c.crls = list.concat())
        };
        let name = NAMES[edge];
        batch.none(
            format!("{name} revoked"),
            replace(pki.crl(edge, pki.serials[edge], 2049)),
        );
        let stale = replace(pki.crl(edge, 9, 2021));
        let now = r.range(Y2020, Y2021);
        batch.some(format!("{name} CRL current"), stale.with(|c| c.now = now));
        batch.none(format!("{name} CRL expired"), stale);
        batch.none(format!("{name} CRL missing"), {
            let mut list = crls[..edges].to_vec();
            list.remove(i);
            good.with(|c| c.crls = list.concat())
        });
    }
    batch.none(
        "CRLs out of order",
        good.with(|c| {
            let mut list = crls[..edges].to_vec();
            list.swap(0, 1 + r.pick(edges - 1));
            c.crls = list.concat();
        }),
    );
    batch.none("extra CRL", good.with(|c| c.crls.extend(&crls[1])));
    batch.none("no CRL", good.with(|c| c.crls.clear()));

    // Edge masks.
    if black {
        for mask in [1, 8, 12, 15, 1 + r.byte() % 255] {
            batch.none(format!("mask {mask}"), good.with(|c| c.mask = mask));
        }
        batch.none("three CRLs", good.with(|c| c.crls = crls[..3].concat()));
    } else {
        for mask in 0..=16 {
            // Supply exactly the selected CRLs, so only the mask decides.
            let chosen = (0..4).filter(|i| mask >> (3 - i) & 1 == 1);
            let list: Vec<_> = chosen.map(|i| crls[i].clone()).collect();
            let c = good.with(|c| {
                c.mask = mask;
                c.crls = list.concat();
            });
            // H100: the on-die issuer of the leaf edge cannot sign CRLs.
            let valid = mask >> 3 == 1 && (profile == Profile::Hopper || mask & 1 == 0);
            batch.0.push((format!("mask {mask:#b}"), c, valid));
        }
        let high = 8 | (1 + r.byte() % 15) << 4;
        batch.none("mask above the chain", good.with(|c| c.mask |= high));
    }

    // DER framing of the CRL list.
    let first = crls[0].len();
    assert_eq!(crls[0][1], 129);
    for (label, edit) in [
        ("indefinite length", vec![48, 128]),
        ("non-minimal length", vec![48, 130, 0, crls[0][2]]),
        ("three-byte length", vec![48, 131, 0, 0, crls[0][2]]),
        ("short length", vec![48, 129, crls[0][2] - 1]),
        ("long length", vec![48, 129, crls[0][2] + 1]),
        ("huge length", vec![48, 130, 255, 255]),
        ("wrong tag", vec![49, 129, crls[0][2]]),
    ] {
        let list = [edit, good.crls[3..].to_vec()].concat();
        batch.none(label, good.with(|c| c.crls = list));
    }
    batch.none("trailing byte", good.with(|c| c.crls.push(r.byte())));
    batch.none(
        "byte between CRLs",
        good.with(|c| c.crls.insert(first, r.byte())),
    );
    for _ in 0..4 {
        let n = 1 + r.pick(good.crls.len() - 1);
        batch.none(
            format!("CRLs cut to {n}"),
            good.with(|c| c.crls.truncate(n)),
        );
    }

    // Identity and freshness. The signed transcript holds the other nonce.
    let mut other = nonce;
    r.flip(&mut other);
    let replay = pki.report(&other);
    for (label, envelope) in [("SPDM nonce", nonce), ("old evidence", other)] {
        let raw = sxga(ordinal, &envelope, &replay, &pem);
        batch.none(label, good.with(|c| c.raw = raw));
    }
    batch.some(
        "other nonce expected",
        good.with(|c| {
            c.raw = sxga(ordinal, &other, &replay, &pem);
            c.nonce = other.to_vec();
        }),
    );
    let ordinal = r.array();
    batch.some(
        "unverified ordinal",
        good.with(|c| c.raw = sxga(ordinal, &nonce, &report, &pem)),
    );
    for profile in [0, 3 - good.profile, 3, 3 + u32::from(r.byte())] {
        batch.none(
            format!("profile {profile}"),
            good.with(|c| c.profile = profile),
        );
    }
    batch.none(
        "wrong root",
        good.with(|c| c.root.clone_from(&certs[ROOT - 1])),
    );
    batch.none("no root", good.with(|c| c.root.clear()));
    batch.none("no evidence", good.with(|c| c.raw.clear()));
    batch.none("long evidence", good.with(|c| c.raw.push(r.byte())));
    // Everything in the report is signed. Its offset in the envelope is 52.
    let signed = 52..52 + report.len();
    for round in 0..6 {
        let mut add = |label: &str, c: Case| batch.none(format!("{label} {round}"), c);
        add(
            "report bit",
            good.with(|c| r.flip(&mut c.raw[signed.clone()])),
        );
        add(
            "envelope nonce bit",
            good.with(|c| r.flip(&mut c.raw[12..44])),
        );
        add("nonce bit", good.with(|c| r.flip(&mut c.nonce)));
        add("FWID bit", good.with(|c| r.flip(&mut c.fwid)));
        add("measurement bit", good.with(|c| r.flip(&mut c.measurement)));
        add("root bit", good.with(|c| r.flip(&mut c.root)));
        add("CRL bit", good.with(|c| r.flip(&mut c.crls)));
        let n = r.pick(good.raw.len());
        add("evidence cut", good.with(|c| c.raw.truncate(n)));
    }
    for (label, edit) in [
        ("nonce", (|c| &mut c.nonce) as fn(&mut Case) -> &mut Bytes),
        ("FWID", |c| &mut c.fwid),
        ("measurement", |c| &mut c.measurement),
    ] {
        batch.none(
            format!("{label} short"),
            good.with(|c| {
                edit(c).pop();
            }),
        );
        batch.none(format!("{label} long"), good.with(|c| edit(c).push(0)));
        batch.none(format!("{label} empty"), good.with(|c| edit(c).clear()));
    }
    batch
}

#[test]
fn verifier_parity() {
    let seed = seed();
    let lab = Lab::new("verifier");
    lab.write("driver.c", DRIVER);
    let builds = MODES.map(|mode| lab.sub(mode));
    for (build, mode) in builds.iter().zip(MODES) {
        build_verifier(build, mode);
        build.run(
            "cc",
            &[
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I.",
                "../driver.c",
                "silex_gpu_cc_verifier.o",
                "-o",
                "driver",
            ],
            &[],
        );
    }
    let headers = builds
        .each_ref()
        .map(|b| fs::read(b.0.join("silex_gpu_cc_verifier.h")).unwrap());
    assert_eq!(headers[0], headers[1]);
    thread::scope(|s| {
        for (i, profile) in PROFILES.into_iter().enumerate() {
            let (lab, builds) = (&lab, &builds);
            s.spawn(move || {
                let mut r = SplitMix(seed ^ 0x7665_7269_6679 ^ (i as u64) << 56);
                let work = lab.sub(&format!("{profile:?}"));
                let pki = Pki::new(&work, profile, CURRENT, &mut r);
                let cases = verifier_cases(&pki, &mut r).0;
                let frames: Vec<_> = cases.iter().map(|c| c.1.frame()).collect();
                let input = frames.concat();
                let [dev, release] = builds.each_ref().map(|b| {
                    let out = b.output(&b.exe("driver"), &[], &input);
                    let lines: Vec<_> = text(&out.stdout).lines().map(String::from).collect();
                    // Check each backend alone. Two equal crashes are not parity.
                    let complete = out.status.success() && lines.len() == cases.len();
                    if !complete && let Some(frame) = frames.get(lines.len()) {
                        work.write("stopped.bin", frame);
                    }
                    let context = format!(
                        "SILEX_SIM_SEED={seed} lane=1-verifier {profile:?} {}: {} after {} of {} cases, in {}\n{}",
                        b.0.display(),
                        out.status,
                        lines.len(),
                        cases.len(),
                        work.0.display(),
                        text(&out.stderr)
                    );
                    assert!(out.status.success(), "{context}");
                    assert_eq!(lines.len(), cases.len(), "{context}");
                    lines
                });
                let mut failures = String::new();
                for (n, (label, _, accept)) in cases.iter().enumerate() {
                    let expected = u8::from(*accept).to_string();
                    let got = [&dev[n], &release[n]];
                    if got != [&expected; 2] {
                        let file = work.0.join(format!("case-{n}.bin"));
                        fs::write(&file, &frames[n]).unwrap();
                        writeln!(
                            failures,
                            "case {n} ({label}): expected {expected}, dev {}, release {}, replay: driver < {}",
                            got[0],
                            got[1],
                            file.display()
                        )
                        .unwrap();
                    }
                }
                assert!(
                    failures.is_empty(),
                    "SILEX_SIM_SEED={seed} lane=1-verifier {profile:?}\n{failures}"
                );
                assert_eq!(dev, release, "SILEX_SIM_SEED={seed} {profile:?}");
                let accepts = cases.iter().filter(|c| c.2).count();
                // Pin both counts, so that no family can shrink or vanish.
                let pinned = match profile {
                    Profile::Hopper => (22, 122),
                    Profile::H100 => (16, 120),
                    Profile::Blackwell => (12, 112),
                };
                assert_eq!((accepts, cases.len() - accepts), pinned, "{profile:?}");
            });
        }
    });
}

// ---- Lane 1: production activation over mock drivers ----

/// State shared by the harness and both mock drivers.
const MOCK_H: &str = r#"
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
/* Every entry point of both drivers. Each one counts its calls first. */
#define ENTRIES(X) \
    X(cuInit) X(cuDeviceGetCount) X(cuDeviceGet) X(cuDeviceGetPCIBusId) X(cuDeviceGetUuid) \
    X(cuCtxCreate_v2) X(cuCtxPopCurrent_v2) X(cuCtxPushCurrent_v2) X(cuCtxDestroy_v2) \
    X(cuCtxSynchronize) X(cuStreamCreate) X(cuStreamDestroy_v2) X(cuStreamSynchronize) \
    X(cuMemAlloc_v2) X(cuMemFree_v2) X(cuMemsetD8Async) X(cuMemcpyHtoD_v2) \
    X(cuMemcpyDtoH_v2) X(cuModuleLoadDataEx) X(cuModuleUnload) X(cuModuleGetFunction) \
    X(cuLaunchKernel) X(nvmlInit_v2) X(nvmlShutdown) X(nvmlSystemGetConfComputeState) \
    X(nvmlSystemGetConfComputeGpusReadyState) X(nvmlDeviceGetHandleByPciBusId_v2) \
    X(nvmlDeviceGetMigMode) X(nvmlDeviceGetUUID) \
    X(nvmlDeviceGetConfComputeGpuAttestationReport) \
    X(nvmlDeviceGetConfComputeGpuCertificate)
#define ID(name) N_##name,
enum { ENTRIES(ID) ENTRY_COUNT };
#define ENTER(name) (++control->calls[N_##name])
typedef struct {
    const char *fault;       /* the armed fault, or "" */
    int code;                /* the driver status that it returns */
    int created;             /* a context exists since the fault was armed */
    unsigned char uuid[2][16];
    char pci[2][32];
    int creates, destroys, copies, frees, wipes, syncs, checks, reports;
    int calls[ENTRY_COUNT];
} Control;
#define IS(x) (!strcmp(control->fault, x))
/* "x" fires before context creation and "post-x" after it. */
static inline int at(const Control *control, const char *name) {
    int post = !strncmp(control->fault, "post-", 5);
    return post == control->created && !strcmp(control->fault + 5 * post, name);
}
#define AT(x) at(control, x)
"#;

/// Memory belongs to one context, and each call needs the right current one.
const CUDA: &str = r#"
#include "mock.h"
Control *control;
typedef unsigned long long Ptr;
typedef struct { int live; } Context;
typedef struct { Context *owner; } Stream;
typedef struct { Context *owner; size_t size; unsigned char data[64]; } Memory;
static Context contexts[8], unknown, *current;
static Stream streams[8];
static Memory memory[8];
static int ncontexts, nstreams, nmemory;
static Context *here(void) { assert(current && current->live); return current; }
static Memory *find(Ptr p, size_t n) {
    assert(p % 4096 == 0 && p / 4096 >= 1 && p / 4096 <= (Ptr)nmemory);
    Memory *m = &memory[p / 4096 - 1];
    assert(m->owner == here() && m->size == n);
    return m;
}
static Stream *owned(void *p) { Stream *s = p; assert(s->owner == here()); return s; }
/* The armed wipe fault. "sync" fails the drain and "memset" the clear. */
static int wipe_fails(const char *step) {
    const char *dash = strchr(control->fault, '-');
    int wiping = !strncmp(control->fault, "free-", 5) || !strncmp(control->fault, "close-", 6) ||
                 !strncmp(control->fault, "wipe-", 5);
    return wiping && !strcmp(dash + 1, step) ? control->code : 0;
}
int cuInit(unsigned flags) { ENTER(cuInit); return flags != 0; }
int cuDeviceGetCount(int *n) { ENTER(cuDeviceGetCount); *n = 1; return 0; }
int cuDeviceGet(int *d, int i) { ENTER(cuDeviceGet); *d = 42; return i; }
int cuDeviceGetPCIBusId(char *p, int n, int d) { ENTER(cuDeviceGetPCIBusId);
    assert(n == 32 && d == 42);
    int moved = control->created &&
        (IS("swap") || IS("swap-handle") || IS("swap-pci") || IS("destroy"));
    strcpy(p, control->pci[moved]);
    return AT("pci") ? control->code : 0;
}
typedef struct { char bytes[16]; } CUuuid;
int cuDeviceGetUuid(CUuuid *u, int d) { ENTER(cuDeviceGetUuid);
    assert(d == 42);
    int moved = control->created && (IS("swap") || IS("swap-handle") || IS("swap-uuid"));
    memcpy(u->bytes, control->uuid[moved], 16);
    return AT("uuid") ? control->code : 0;
}
int cuCtxCreate_v2(void **p, unsigned flags, int d) { ENTER(cuCtxCreate_v2);
    assert(!flags && d == 42 && !current);
    if (IS("create")) return control->code;
    assert(ncontexts < 8);
    *p = current = &contexts[ncontexts++];
    current->live = 1;
    ++control->creates;
    control->created = 1;
    return 0;
}
int cuCtxPopCurrent_v2(void **p) { ENTER(cuCtxPopCurrent_v2);
    *p = IS("wrong-pop") ? &unknown : current;
    current = NULL;
    return IS("pop") ? control->code : 0;
}
int cuCtxPushCurrent_v2(void *p) { ENTER(cuCtxPushCurrent_v2);
    assert(!current && ((Context *)p)->live);
    current = p;
    return 0;
}
int cuCtxDestroy_v2(void *p) { ENTER(cuCtxDestroy_v2);
    Context *c = p;
    assert(c->live && c != current);
    ++control->destroys;
    if (IS("destroy")) return control->code;
    c->live = 0;
    return 0;
}
int cuCtxSynchronize(void) { ENTER(cuCtxSynchronize); here(); ++control->syncs; return wipe_fails("sync"); }
int cuStreamCreate(void **p, unsigned f) { ENTER(cuStreamCreate);
    assert(!f && nstreams < 8);
    streams[nstreams].owner = here();
    *p = &streams[nstreams++];
    return 0;
}
int cuStreamDestroy_v2(void *p) { ENTER(cuStreamDestroy_v2); owned(p)->owner = NULL; return 0; }
int cuStreamSynchronize(void *p) { ENTER(cuStreamSynchronize); owned(p); return 0; }
int cuMemAlloc_v2(Ptr *p, size_t n) { ENTER(cuMemAlloc_v2);
    assert(n <= 64 && nmemory < 8);
    Memory *m = &memory[nmemory++];
    m->owner = here();
    m->size = n;
    memset(m->data, 0xa5, n); /* The previous tenant's bytes. */
    *p = (Ptr)nmemory * 4096;
    return 0;
}
int cuMemFree_v2(Ptr p) { ENTER(cuMemFree_v2);
    static const unsigned char zero[64];
    Memory *m = &memory[p / 4096 - 1];
    find(p, m->size);
    assert(!memcmp(m->data, zero, m->size)); /* Free only wiped memory. */
    m->owner = NULL;
    ++control->frees;
    return 0;
}
int cuMemsetD8Async(Ptr p, unsigned char v, size_t n, void *s) { ENTER(cuMemsetD8Async);
    Memory *m = find(p, n);
    assert(!v);
    if (s) owned(s);
    ++control->wipes;
    if (wipe_fails("memset")) return control->code;
    memset(m->data, 0, n);
    return 0;
}
int cuMemcpyHtoD_v2(Ptr p, const void *h, size_t n) { ENTER(cuMemcpyHtoD_v2);
    ++control->copies;
    memcpy(find(p, n)->data, h, n);
    return 0;
}
int cuMemcpyDtoH_v2(void *h, Ptr p, size_t n) { ENTER(cuMemcpyDtoH_v2);
    ++control->copies;
    memcpy(h, find(p, n)->data, n);
    return 0;
}
/* The runtime requires these symbols, but this gate launches no kernel. */
int cuModuleLoadDataEx(void) { ENTER(cuModuleLoadDataEx); assert(0); return 1; }
int cuModuleUnload(void) { ENTER(cuModuleUnload); assert(0); return 1; }
int cuModuleGetFunction(void) { ENTER(cuModuleGetFunction); assert(0); return 1; }
int cuLaunchKernel(void) { ENTER(cuLaunchKernel); assert(0); return 1; }
"#;

/// The report call sends the live nonce to the test and receives a signed
/// transcript. A faulty status always comes with that complete, valid payload.
const NVML: &str = r#"
#include "mock.h"
Control *control;
static int devices[2];
int nvmlInit_v2(void) { ENTER(nvmlInit_v2); return 0; }
int nvmlShutdown(void) { ENTER(nvmlShutdown); return 0; }
int nvmlSystemGetConfComputeState(unsigned *s) { ENTER(nvmlSystemGetConfComputeState);
    s[0] = AT("environment") ? 1 : 2;
    s[1] = !AT("disabled");
    s[2] = AT("tools");
    return AT("state-error") ? control->code : 0;
}
int nvmlSystemGetConfComputeGpusReadyState(unsigned *r) { ENTER(nvmlSystemGetConfComputeGpusReadyState);
    ++control->checks;
    *r = !AT("ready");
    return AT("ready-error") ? control->code : 0;
}
int nvmlDeviceGetHandleByPciBusId_v2(const char *pci, void **d) { ENTER(nvmlDeviceGetHandleByPciBusId_v2);
    int second = !strcmp(pci, control->pci[1]);
    assert(second || !strcmp(pci, control->pci[0]));
    *d = &devices[second && IS("swap-handle")];
    return 0;
}
int nvmlDeviceGetMigMode(void *d, unsigned *a, unsigned *b) { ENTER(nvmlDeviceGetMigMode);
    assert(d == &devices[0]);
    *a = AT("mig");
    *b = AT("pending");
    return AT("mig-error") ? control->code : 0;
}
int nvmlDeviceGetUUID(void *d, char *p, unsigned n) { ENTER(nvmlDeviceGetUUID);
    assert(d == &devices[0] && n == 48);
    const unsigned char *u = control->uuid[control->created && (IS("swap") || IS("swap-uuid"))];
    char *q = p + sprintf(p, "GPU-");
    for (int i = 0; i < 16; i++)
        q += sprintf(q, i == 4 || i == 6 || i == 8 || i == 10 ? "-%02x" : "%02x", u[i]);
    return AT("uuid-error") ? control->code : 0;
}
int nvmlDeviceGetConfComputeGpuAttestationReport(void *d, unsigned char *r) { ENTER(nvmlDeviceGetConfComputeGpuAttestationReport);
    assert(d == &devices[0]);
    ++control->reports;
    assert(fwrite(r + 12, 1, 32, stdout) == 32 && fflush(stdout) == 0);
    unsigned n;
    assert(fread(&n, 4, 1, stdin) == 1 && n && n <= 8192 && fread(r + 44, 1, n, stdin) == n);
    memcpy(r + 4, &n, 4);
    return AT("report") ? control->code : 0;
}
int nvmlDeviceGetConfComputeGpuCertificate(void *d, unsigned char *c) { ENTER(nvmlDeviceGetConfComputeGpuCertificate);
    assert(d == &devices[0]);
    FILE *f = fopen("chain", "rb");
    assert(f);
    unsigned n = (unsigned)fread(c + 4104, 1, 5120, f);
    assert(n && fgetc(f) == EOF);
    fclose(f);
    memcpy(c + 4, &n, 4);
    return AT("cert") ? control->code : 0;
}
"#;

const HARNESS: &str = r#"
#include "silex_gpu_rt.h"
#include "mock.h"
#include <dlfcn.h>
#include <stdlib.h>
#include <time.h>
enum { N = 32, FAULT = 17, POISONED = 18, FOREIGN = 5, MISMATCH = 7 };
static Control state = {.fault = ""};
static uint64_t rng;
static uint64_t next(void) {
    uint64_t z = rng += 0x9e3779b97f4a7c15u;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}
#define OK(expr) assert((expr) == 0)
#define IS_STATUS(want, expr) assert((expr) == (want))
static size_t load(const char *name, unsigned char *p, size_t size) {
    FILE *f = fopen(name, "rb");
    assert(f);
    size_t n = fread(p, 1, size, f);
    assert(n && fgetc(f) == EOF);
    fclose(f);
    return n;
}
static void attach(const char *path) {
    void *lib = dlopen(path, RTLD_NOW);
    assert(lib);
    Control **slot = dlsym(lib, "control");
    assert(slot);
    *slot = &state;
}
typedef struct {
    silex_gpu_session_t s;
    silex_gpu_stream_t t;
    silex_gpu_buffer_t b;
    unsigned char secret[N];
} Lane;
static int copy(silex_gpu_session_t s, silex_gpu_stream_t t, silex_gpu_buffer_t b, void *host,
                uint32_t dir, uint32_t prot) {
    uint64_t done = 99;
    int status = silex_gpu_transfer(s, t, b, 0, host, N, N, dir, prot, &done);
    assert(done == (status ? 0 : N));
    return status;
}
/* Allocated memory starts at zero, then holds a seeded secret. */
static void fill(Lane *l) {
    unsigned char out[N], zero[N] = {0};
    OK(silex_gpu_stream_create(l->s, &l->t));
    IS_STATUS(MISMATCH, silex_gpu_buffer_alloc(l->s, N, 0, &l->b));
    OK(silex_gpu_buffer_alloc(l->s, N, 1, &l->b));
    OK(copy(l->s, l->t, l->b, out, 2, 1));
    assert(!memcmp(out, zero, N));
    for (int i = 0; i < N; i++) l->secret[i] = (unsigned char)(next() | 1);
    OK(copy(l->s, l->t, l->b, l->secret, 1, 1));
    OK(silex_gpu_stream_sync(l->s, l->t));
}
static void intact(const Lane *l) {
    unsigned char out[N] = {0};
    OK(copy(l->s, l->t, l->b, out, 2, 1));
    assert(!memcmp(out, l->secret, N));
}
/* A poisoned runtime refuses every use of this lane without a driver call. */
static void refused(const Lane *l, const silex_gpu_cc_policy_t *p) {
    unsigned char host[N] = {0};
    silex_gpu_stream_t t;
    silex_gpu_buffer_t b;
    silex_gpu_session_t s;
    Control before;
    memcpy(&before, &state, sizeof state);
    IS_STATUS(POISONED, silex_gpu_stream_create(l->s, &t));
    IS_STATUS(POISONED, silex_gpu_stream_sync(l->s, l->t));
    IS_STATUS(POISONED, silex_gpu_buffer_alloc(l->s, N, 1, &b));
    IS_STATUS(POISONED, copy(l->s, l->t, l->b, host, 1, 1));
    IS_STATUS(POISONED, copy(l->s, l->t, l->b, host, 2, 1));
    IS_STATUS(POISONED, silex_gpu_buffer_wipe(l->s, l->t, l->b));
    IS_STATUS(POISONED, silex_gpu_buffer_free(l->s, l->b));
    IS_STATUS(POISONED, silex_gpu_session_activate_confidential(l->s, p));
    IS_STATUS(POISONED, silex_gpu_session_open(0, 1, 0, &s));
    assert(!memcmp(&before, &state, sizeof state));
}
/* Closing a healthy session still wipes and frees its memory. The quarantine
 * outlasts the sessions and a runtime restart. */
static void quarantined(const Lane *healthy, silex_gpu_session_t failed, int failed_frees,
                        const silex_gpu_cc_policy_t *p) {
    refused(healthy, p);
    state.fault = "";
    int wipes = state.wipes, frees = state.frees, destroys = state.destroys;
    OK(silex_gpu_session_close(healthy->s));
    assert(state.wipes == wipes + 1 && state.frees == frees + 1 && state.destroys == destroys + 1);
    OK(silex_gpu_session_close(failed));
    assert(state.wipes == wipes + 1 && state.frees == frees + 1 && state.destroys == destroys + 1);
    assert(state.frees == 1 + failed_frees);
    silex_gpu_session_t s;
    silex_gpu_rt_shutdown();
    OK(silex_gpu_rt_init(2));
    IS_STATUS(POISONED, silex_gpu_session_open(0, 1, 0, &s));
    assert(state.destroys == destroys + 1);
}
int main(int argc, char **argv) {
    assert(argc == 11);
    const char *test = argv[3];
    int profile = atoi(argv[1]), mask = atoi(argv[2]);
    int status = atoi(argv[5]), reports = atoi(argv[6]), creates = atoi(argv[7]);
    int destroys = atoi(argv[8]), quarantine = atoi(argv[9]);
    state.code = atoi(argv[4]);
    rng = strtoull(argv[10], NULL, 10);
#define TEST(x) (!strcmp(test, x))
    for (int i = 0; i < 16; i++) state.uuid[0][i] = state.uuid[1][i] = (unsigned char)next();
    state.uuid[1][next() % 16] ^= (unsigned char)(1u << next() % 8);
    unsigned bus = (unsigned)(next() % 256);
    snprintf(state.pci[0], 32, "0000:%02X:00.0", bus);
    snprintf(state.pci[1], 32, "0000:%02X:00.0", bus ^ (1u << next() % 8));
    attach(SILEX_CUDA_DRIVER_PATH);
    attach(SILEX_NVML_PATH);

    static unsigned char root[4096], crls[262144];
    silex_gpu_cc_policy_t good = {.profile = (uint32_t)profile,
        .min_utc_secs = (uint64_t)time(NULL) - next() % 100000,
        .required_edge_mask = (uint8_t)mask, .trusted_root_der = root, .edge_crls_der = crls};
    good.trusted_root_len = load("root.der", root, sizeof root);
    good.edge_crls_len = load("crls", crls, sizeof crls);
    assert(load("fwid", good.expected_fwid, 48) == 48);
    assert(load("digest", good.expected_measurement_record_sha384, 48) == 48);

    /* The other session is live and holds a secret before each fault. */
    Lane other = {0}, lane = {0};
    OK(silex_gpu_rt_init(2));
    OK(silex_gpu_session_open(0, 1, 0, &other.s));
    OK(silex_gpu_session_activate_confidential(other.s, &good));
    assert(state.checks == 2);
    fill(&other);
    OK(silex_gpu_session_open(0, 1, 0, &lane.s));
    IS_STATUS(16, silex_gpu_stream_create(lane.s, &lane.t));

    silex_gpu_cc_policy_t p = good;
    uint64_t bit = next() % 384;
    if (TEST("no-floor")) p.min_utc_secs = 0;
    if (TEST("future-floor")) p.min_utc_secs = (uint64_t)time(NULL) + 3600 + next() % 100000000;
    if (TEST("last-floor")) p.min_utc_secs = 253402300799u;
    if (TEST("floor-limit")) p.min_utc_secs = 253402300800u;
    if (TEST("mask")) p.required_edge_mask = profile == 2 ? 1 + next() % 255 : 1 + next() % 7;
    if (TEST("fwid")) p.expected_fwid[bit / 8] ^= (uint8_t)(1u << bit % 8);
    if (TEST("digest")) p.expected_measurement_record_sha384[bit / 8] ^= (uint8_t)(1u << bit % 8);
    unsigned char *byte = &root[next() % p.trusted_root_len];
    if (TEST("root")) *byte ^= 1;
    int wiping = strstr(test, "-memset") || strstr(test, "-sync");
    state.created = state.creates = state.destroys = state.checks = state.reports = 0;
    state.wipes = state.frees = 0;
    if (!wiping) state.fault = test;
    Control before_act;
    memcpy(&before_act, &state, sizeof state);
    int result = silex_gpu_session_activate_confidential(lane.s, &p);
    if (result != (wiping ? 0 : status)) {
        fprintf(stderr, "activation gave %d\n", result);
        return 2;
    }
    if (state.reports != reports || state.creates != creates || state.destroys != destroys) {
        fprintf(stderr, "reports %d creates %d destroys %d\n", state.reports, state.creates,
                state.destroys);
        return 2;
    }
    if (TEST("future-floor") || TEST("last-floor") || TEST("no-floor") || TEST("floor-limit"))
        assert(!memcmp(&before_act, &state, sizeof state)); /* The clock floor precedes every driver query. */
    if (quarantine && !wiping) {
        IS_STATUS(POISONED, silex_gpu_session_activate_confidential(lane.s, &good));
        assert(state.destroys == destroys); /* No second attempt. */
        quarantined(&other, lane.s, 0, &good);
        return 0;
    }
    if (result) {
        IS_STATUS(16, silex_gpu_stream_create(lane.s, &lane.t));
        IS_STATUS(16, silex_gpu_buffer_alloc(lane.s, N, 1, &lane.b));
        intact(&other);
        /* The session accepts a correct policy after the fault clears. */
        state.fault = "";
        state.created = 0;
        if (TEST("root")) *byte ^= 1;
        OK(silex_gpu_session_activate_confidential(lane.s, &good));
    }
    state.fault = "";
    IS_STATUS(10, silex_gpu_session_activate_confidential(lane.s, &good));
    fill(&lane);

    /* Wrong labels and foreign handles reach no driver call. */
    unsigned char host[N] = {7}, seven[N] = {7};
    Control before;
    memcpy(&before, &state, sizeof state);
    for (uint32_t dir = 1; dir <= 2; dir++) {
        IS_STATUS(MISMATCH, copy(lane.s, lane.t, lane.b, host, dir, 0));
        IS_STATUS(FOREIGN, copy(lane.s, lane.t, other.b, host, dir, 1));
        IS_STATUS(FOREIGN, copy(lane.s, other.t, lane.b, host, dir, 1));
        IS_STATUS(FOREIGN, copy(other.s, other.t, lane.b, host, dir, 1));
    }
    IS_STATUS(FOREIGN, silex_gpu_buffer_wipe(lane.s, lane.t, other.b));
    IS_STATUS(FOREIGN, silex_gpu_buffer_wipe(lane.s, other.t, lane.b));
    IS_STATUS(FOREIGN, silex_gpu_buffer_free(lane.s, other.b));
    IS_STATUS(FOREIGN, silex_gpu_buffer_free(other.s, lane.b));
    IS_STATUS(FOREIGN, silex_gpu_stream_destroy(lane.s, other.t));
    assert(!memcmp(&before, &state, sizeof state) && !memcmp(host, seven, N));
    intact(&other);
    intact(&lane);

    if (wiping) {
        /* No context may be destroyed while its memory is not wiped. */
        assert(state.creates == 1 && !state.destroys && !state.frees);
        int destroyed = state.calls[N_cuCtxDestroy_v2];
        state.fault = test;
        int op = !strncmp(test, "free-", 5) ? silex_gpu_buffer_free(lane.s, lane.b)
               : !strncmp(test, "close-", 6) ? silex_gpu_session_close(lane.s)
               : silex_gpu_buffer_wipe(lane.s, lane.t, lane.b);
        IS_STATUS(status, op);
        assert(state.creates == 1 && !state.destroys && !state.frees);
        assert(state.calls[N_cuCtxDestroy_v2] == destroyed);
        refused(&lane, &good);
        assert(!state.destroys);
        quarantined(&other, lane.s, 0, &good);
        return 0;
    }
    unsigned char zero[N] = {0};
    OK(silex_gpu_buffer_wipe(lane.s, lane.t, lane.b));
    OK(copy(lane.s, lane.t, lane.b, host, 2, 1));
    assert(!memcmp(host, zero, N));
    OK(copy(lane.s, lane.t, lane.b, lane.secret, 1, 1));
    OK(silex_gpu_buffer_free(lane.s, lane.b));
    IS_STATUS(4, silex_gpu_buffer_free(lane.s, lane.b));
    OK(silex_gpu_session_close(lane.s));
    IS_STATUS(4, silex_gpu_session_activate_confidential(lane.s, &good));
    intact(&other);
    OK(silex_gpu_session_close(other.s));
    assert(state.frees == 2);
    silex_gpu_rt_shutdown();
    OK(silex_gpu_rt_init(2));
    OK(silex_gpu_session_open(0, 1, 0, &lane.s));
    OK(silex_gpu_session_open(0, 0, 0, &other.s)); /* An ordinary session. */
    OK(silex_gpu_session_close(other.s));
    silex_gpu_rt_shutdown();
    /* Each counter works: a healthy run enters all but the kernel calls. */
#define NAME(name) #name,
    static const char *const names[] = {ENTRIES(NAME)};
    for (int i = 0; i < ENTRY_COUNT; i++) {
        int kernel = !strncmp(names[i], "cuModule", 8) || !strcmp(names[i], "cuLaunchKernel");
        if ((state.calls[i] == 0) != kernel) {
            fprintf(stderr, "%s: %d calls\n", names[i], state.calls[i]);
            return 2;
        }
    }
    return 0;
}
"#;

/// One activation fault and its required outcome.
#[derive(Clone, Copy, Debug)]
struct Fault {
    name: &'static str,
    /// The status that the faulty driver call returns.
    code: i32,
    status: i32,
    reports: u8,
    creates: u8,
    destroys: u8,
    quarantine: bool,
}
const REFUSED: i32 = 16;
const DEVICE_FAULT: i32 = 17;
const INVALID: i32 = 10;
/// The CUDA errors that leave a context unusable, and nearby ones that do not.
const CONTEXT_FATAL: [i32; 9] = [700, 702, 710, 714, 715, 716, 717, 718, 719];
const RECOVERABLE: [i32; 11] = [1, 2, 3, 100, 201, 701, 703, 709, 711, 713, 720];

fn faults(profile: Profile, r: &mut SplitMix) -> Vec<Fault> {
    let mut out = Vec::new();
    let mut add = |name, code, status, [reports, creates, destroys]: [u8; 3], quarantine| {
        out.push(Fault {
            name,
            code,
            status,
            reports,
            creates,
            destroys,
            quarantine,
        });
    };
    add("none", 0, 0, [1, 1, 0], false);
    // Policy and clock floor.
    add("no-floor", 0, INVALID, [0; 3], false);
    add("floor-limit", 0, INVALID, [0; 3], false);
    add("future-floor", 0, REFUSED, [0; 3], false);
    add("last-floor", 0, REFUSED, [0; 3], false);
    if profile == Profile::Blackwell {
        add("mask", 0, INVALID, [0; 3], false);
    } else {
        add("mask", 0, REFUSED, [1, 0, 0], false);
    }
    for name in ["nonce", "root", "fwid", "digest"] {
        add(name, 0, REFUSED, [1, 0, 0], false);
    }
    // Device state, before evidence and again after context creation.
    for name in [
        "environment",
        "disabled",
        "tools",
        "ready",
        "mig",
        "pending",
    ] {
        add(name, 0, REFUSED, [0; 3], false);
    }
    for name in [
        "post-environment",
        "post-disabled",
        "post-tools",
        "post-ready",
        "post-mig",
        "post-pending",
        "swap",
        "swap-handle",
        "swap-uuid",
        "swap-pci",
    ] {
        add(name, 0, REFUSED, [1; 3], false);
    }
    // A failed NVML call, even with a complete and valid payload.
    let nvml = |r: &mut SplitMix| i32::try_from(r.range(1, 1000)).unwrap();
    for name in ["state-error", "ready-error", "mig-error", "uuid-error"] {
        add(name, nvml(r), DEVICE_FAULT, [0; 3], false);
    }
    for name in ["report", "cert"] {
        add(name, nvml(r), DEVICE_FAULT, [1, 0, 0], false);
    }
    for name in [
        "post-state-error",
        "post-ready-error",
        "post-mig-error",
        "post-uuid-error",
    ] {
        add(name, nvml(r), DEVICE_FAULT, [1; 3], false);
    }
    // CUDA errors. Only a context-fatal one quarantines the runtime.
    for (name, counts) in [
        ("pci", [0; 3]),
        ("uuid", [0; 3]),
        ("create", [1, 0, 0]),
        ("post-pci", [1; 3]),
        ("post-uuid", [1; 3]),
    ] {
        add(name, r.choose(&RECOVERABLE), DEVICE_FAULT, counts, false);
        add(name, r.choose(&CONTEXT_FATAL), DEVICE_FAULT, counts, true);
    }
    for code in CONTEXT_FATAL {
        let name = r.choose(&["post-pci", "post-uuid"]);
        add(name, code, DEVICE_FAULT, [1; 3], true);
    }
    // An unknown current context or a failed destroy or wipe also does.
    let any = |r: &mut SplitMix| r.choose(&[RECOVERABLE.as_slice(), &CONTEXT_FATAL].concat());
    for name in ["pop", "wrong-pop"] {
        add(name, any(r), DEVICE_FAULT, [1, 1, 0], true);
    }
    add("destroy", any(r), DEVICE_FAULT, [1; 3], true);
    for name in [
        "free-memset",
        "free-sync",
        "close-memset",
        "close-sync",
        "wipe-memset",
        "wipe-sync",
    ] {
        add(name, any(r), DEVICE_FAULT, [1, 1, 0], true);
    }
    out
}

/// Run one isolated process and sign each nonce that the runtime generates.
/// The nonces come from the production CSPRNG, so none can repeat.
fn activate(pki: &Pki, probe: &Path, f: Fault, seed: u64) -> Result<Vec<[u8; 32]>, String> {
    let profile = pki.profile;
    let args = [
        profile.id().to_string(),
        profile.mask().to_string(),
        f.name.to_owned(),
        f.code.to_string(),
        f.status.to_string(),
        f.reports.to_string(),
        f.creates.to_string(),
        f.destroys.to_string(),
        u8::from(f.quarantine).to_string(),
        seed.to_string(),
    ];
    let mut child = Command::new(probe)
        .current_dir(&pki.lab.0)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut nonces = Vec::new();
    let mut nonce = [0; 32];
    while output.read_exact(&mut nonce).is_ok() {
        nonces.push(nonce);
        let mut signed = nonce;
        if f.name == "nonce" && nonces.len() == 2 {
            signed[usize::try_from(seed % 32).unwrap()] ^= 1;
        }
        let report = pki.report(&signed);
        let size = u32::try_from(report.len()).unwrap().to_ne_bytes();
        if input.write_all(&[&size[..], &report].concat()).is_err() {
            break;
        }
    }
    drop(input);
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        return Ok(nonces);
    }
    Err(format!(
        "{} {} {f:?}: {}\n{}",
        probe.display(),
        args.join(" "),
        out.status,
        text(&out.stderr)
    ))
}

#[test]
fn confidential_activation() {
    let seed = seed();
    let lab = Lab::new("activation");
    // "No driver call" is only as good as the counters, so none may be missing.
    let entries: BTreeSet<_> = MOCK_H
        .split("X(")
        .skip(1)
        .map(|s| s.split(')').next().unwrap())
        .collect();
    let mut defined = BTreeSet::new();
    for line in CUDA.lines().chain(NVML.lines()) {
        if let Some(rest) = line.strip_prefix("int ") {
            let name = rest.split('(').next().unwrap();
            assert!(line.contains(&format!("{{ ENTER({name});")), "{line}");
            assert!(defined.insert(name), "{name}");
        }
    }
    assert_eq!(defined, entries);
    lab.write("mock.h", MOCK_H);
    lab.write("probe.c", HARNESS);
    let shared = if cfg!(target_os = "macos") {
        "-dynamiclib"
    } else {
        "-shared"
    };
    let strict = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-I."];
    for (name, source) in [("cuda", CUDA), ("nvml", NVML)] {
        let (c, so) = (format!("{name}.c"), format!("lib{name}.so"));
        lab.write(&c, source);
        let args = [&strict[..], &[shared, "-fPIC", &c, "-o", &so]].concat();
        lab.run("cc", &args, &[]);
    }
    let root = repo().canonicalize().unwrap();
    let [include, runtime] =
        ["include", "runtime/silex_gpu_rt_cuda.c"].map(|p| root.join(p).display().to_string());
    let include = format!("-I{include}");
    let [cuda, nvml] = [("CUDA_DRIVER", "cuda"), ("NVML", "nvml")].map(|(name, so)| {
        format!(
            r#"-DSILEX_{name}_PATH="{}""#,
            lab.exe(&format!("lib{so}.so"))
        )
    });
    for mode in MODES {
        let build = lab.sub(mode);
        build_verifier(&build, mode);
        let common = [
            &strict[..],
            &["-pthread", "-I..", &include, &cuda, &nvml],
            &["-DSILEX_GPU_CUDA_ENABLE_CONFIDENTIAL_COMPUTE"],
        ]
        .concat();
        build.run(
            "cc",
            &[&common[..], &["-c", &runtime, "-o", "runtime.o"]].concat(),
            &[],
        );
        // The shipped object reads the system clock and the system CSPRNG, and
        // it has no environment switch that could replace them.
        let imports = text(&build.run("nm", &["-u", "runtime.o"], &[]));
        let imports: BTreeSet<_> = imports
            .split_whitespace()
            .map(|s| s.trim_start_matches('_').split('@').next().unwrap())
            .collect();
        let random = if cfg!(target_os = "macos") {
            "arc4random_buf"
        } else {
            "getrandom"
        };
        for name in ["clock_gettime", random, "silex_cc_verify_gpu_evidence"] {
            assert!(imports.contains(name), "{name}: {imports:?}");
        }
        assert!(!imports.contains("getenv") && !imports.contains("secure_getenv"));
        build.run(
            "cc",
            &[
                &common[..],
                &["../probe.c", "runtime.o", "silex_gpu_cc_verifier.o"],
                &["-ldl", "-o", "probe"],
            ]
            .concat(),
            &[],
        );
    }
    thread::scope(|s| {
        for (i, profile) in PROFILES.into_iter().enumerate() {
            let lab = &lab;
            s.spawn(move || {
                let mut r = SplitMix(seed ^ 0x6163_7469_7665 ^ (i as u64) << 56);
                let work = lab.sub(&format!("{profile:?}"));
                let pki = Pki::new(&work, profile, LIVE, &mut r);
                let chain = pki.chain(LIVE);
                work.write("chain", pki.pem(&chain));
                work.write("root.der", &chain[ROOT]);
                work.write("crls", pki.crls()[..profile.edges()].concat());
                work.write("fwid", pki.fwid);
                work.write("digest", pki.measurement());
                let faults = faults(profile, &mut r);
                assert_eq!(faults.len(), 64, "{profile:?}");
                let mut nonces = BTreeSet::new();
                for (n, f) in faults.into_iter().enumerate() {
                    let sub = r.next();
                    for mode in MODES {
                        let probe = lab.0.join(mode).join("probe");
                        let used = activate(&pki, &probe, f, sub).unwrap_or_else(|e| {
                            panic!("SILEX_SIM_SEED={seed} lane=1-activation {profile:?} {n}\n{e}")
                        });
                        for nonce in used {
                            assert!(nonces.insert(nonce), "repeated nonce");
                        }
                    }
                }
            });
        }
    });
}

// ---- Lane 2: IGVM shared windows ----

const BARE: &str = "x86_64-unknown-none-elf";
const TEES: [&str; 2] = ["--boot-tee=sev-snp", "--boot-tee=tdx"];
const IGVM: &str = "--boot-format=igvm";
const PVH: &str = "--boot-format=pvh";
const BASE: u64 = 0x0010_0000;
const P: u64 = 4096;
const TOP: u64 = BASE + 8 * P;
/// The stack guard page of the fixtures.
const GUARD: u64 = BASE + 2 * P;
/// The SNP private bit, and the TDX shared bit, which also ends the GPA space.
const C: u64 = 1 << 51;
const SHARED: u64 = 1 << 47;
const NX: u64 = 1 << 63;
/// The measured TDX reset page.
const BFV: u64 = 0xffff_f000;
const SLOT: u64 = 2 << 20;
const GIB: u64 = 1 << 30;
fn dword(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn q(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

type Pages<'a> = BTreeMap<u64, Option<&'a [u8]>>;
fn parse(b: &[u8], tdx: bool) -> (Pages<'_>, Option<&[u8]>) {
    assert_eq!(&b[..4], b"IGVM");
    assert_eq!(
        (dword(b, 4), dword(b, 8), dword(b, 16) as usize),
        (1, 24, b.len())
    );
    let end = 24 + dword(b, 12) as usize;
    let mut crc = !0u32;
    for (i, &byte) in b[..end].iter().enumerate() {
        if !(20..24).contains(&i) {
            crc ^= u32::from(byte);
        }
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    assert_eq!(!crc, dword(b, 20));
    assert_eq!((dword(b, 24), dword(b, 28), dword(b, 32)), (1, 16, 1));
    assert_eq!(
        (b[37], b[38], q(b, 40)),
        if tdx { (3, 1, SHARED) } else { (2, 1, 0) }
    );
    assert_eq!(
        (dword(b, 48), dword(b, 52), q(b, 56), q(b, 64)),
        (0x101, 16, if tdx { 2 } else { 0x30000 }, 1)
    );
    let mut pages = Pages::new();
    let mut vp = None;
    let mut offsets = BTreeSet::new();
    assert_eq!((end - 72) % 32, 0);
    for h in b[72..end].chunks_exact(32) {
        let addr = q(h, 8);
        assert_eq!((addr % P, dword(h, 16)), (0, 1));
        let off = dword(h, 20) as usize;
        let data = (off != 0).then(|| {
            assert!(off >= end && off.is_multiple_of(4096) && offsets.insert(off));
            &b[off..off + 4096]
        });
        match (dword(h, 0), dword(h, 4)) {
            (0x302, 24) => {
                assert_eq!(dword(h, 24), 0);
                let kind = dword(h, 28);
                if kind != 0 {
                    assert!(!tdx && data.is_none() && matches!(kind, 1 | 2));
                }
                assert!(pages.insert(addr, data).is_none());
            }
            (0x304, 20) => {
                assert!(!tdx && vp.is_none() && addr == 0xffff_ffff_f000);
                vp = Some(data.unwrap());
            }
            other => panic!("unexpected directive {other:?}"),
        }
    }
    assert_eq!(vp.is_none(), tdx);
    assert!(
        offsets
            .into_iter()
            .eq((end.next_multiple_of(4096)..b.len()).step_by(4096))
    );
    (pages, vp)
}

#[derive(Default)]
struct Walk {
    tables: BTreeSet<u64>,
    leaves: BTreeMap<u64, u64>,
}
impl Walk {
    fn visit(&mut self, pages: &Pages, table: u64, shift: u32, prefix: u64, private: u64) {
        assert!(self.tables.insert(table));
        for (i, slot) in pages[&table].unwrap().chunks_exact(8).enumerate() {
            let raw = q(slot, 0);
            if raw == 0 {
                continue;
            }
            let va = prefix | (i as u64) << shift;
            assert!(va < SHARED);
            if shift == 12 {
                // Comparing the entire raw PTE below also rejects any nonidentity
                // alias, reserved bit, wrong privacy tag or cache attribute.
                assert_ne!(raw & 1, 0);
                assert!(raw & 2 == 0 || raw & NX != 0);
                assert!(self.leaves.insert(va, raw).is_none());
            } else {
                // All ancestors are RW, executable and private. Thus the leaf
                // permissions are exactly the effective permissions.
                let child = raw & !(private | 0xfff);
                assert!(child < 16 << 20);
                assert_eq!(raw, child | private | 3);
                self.visit(pages, child, shift - 9, va, private);
            }
        }
    }
}

fn entry(code: &[u8], vp: Option<&[u8]>, dma: u64) -> (u64, u64, usize) {
    let (root, idt, mut pos) = if let Some(v) = vp {
        assert_eq!(q(v, 0x178), BASE);
        assert_eq!(q(v, 0x1d8), TOP);
        assert_eq!(q(v, 0xd0) & (1 << 11), 1 << 11);
        assert_eq!(q(v, 0x268), 0x0007_0406_0007_0406);
        assert_eq!(q(v, 0x150) & C, C);
        (q(v, 0x150) ^ C, q(v, 0x88), 0)
    } else {
        // TDX inherits EFER.LME/NXE and reset PAT from the VMM. Pin the
        // transition through TDG.VP.INFO, including all branches before RSP.
        assert_eq!(&code[..3], &[0x0f, 1, 0x15]);
        let idt = u64::from(dword(code, 3)) - 536;
        assert_eq!(
            &code[7..19],
            &[15, 32, 224, 13, 32, 6, 0, 0, 15, 34, 224, 184]
        );
        let root = u64::from(dword(code, 19));
        assert_eq!(
            &code[23..38],
            &[15, 34, 216, 15, 32, 192, 13, 0, 0, 1, 128, 15, 34, 192, 234]
        );
        assert_eq!(u64::from(dword(code, 38)), BASE + 44);
        assert_eq!(
            &code[42..58],
            &[
                8, 0, 102, 184, 16, 0, 142, 216, 142, 192, 142, 208, 15, 1, 28, 37
            ]
        );
        assert_eq!(u64::from(dword(code, 58)), idt + 544);
        assert_eq!(
            &code[62..87],
            &[
                184, 1, 0, 0, 0, 49, 201, 49, 210, 69, 49, 192, 69, 49, 201, 69, 49, 210, 69, 49,
                219, 102, 15, 1, 204
            ]
        );
        let fatal = if dma == 0 { 153 } else { 394 };
        let mut at = 87;
        for (check, target) in [
            (&[0x45, 0x85, 0xc9, 0x0f, 0x85][..], fatal + 23),
            (&[0x48, 0x85, 0xc0, 0x0f, 0x85], fatal),
            (&[0x83, 0xe1, 0x3f, 0x83, 0xf9, 48, 0x0f, 0x85], fatal),
            (&[0xf7, 0xc2, 1, 0, 0, 0, 0x0f, 0x85], fatal),
            (&[0xf7, 0xc2, 0, 0, 0, 16, 0x0f, 0x84], fatal),
        ] {
            assert_eq!(&code[at..at + check.len()], check);
            at += check.len();
            assert_eq!(at + 4 + dword(code, at) as usize, target);
            at += 4;
        }
        assert_eq!(&code[at..at + 3], &[72, 199, 196]);
        assert_eq!(u64::from(dword(code, at + 3)), TOP);
        (root, idt, at + 7)
    };
    if dma != 0 {
        assert_eq!(&code[pos..pos + 2], &[0x49, 0xb8]);
        assert_eq!(q(code, pos + 2), TOP + P);
        assert_eq!(&code[pos + 10..pos + 12], &[0x49, 0xb9]);
        if vp.is_some() {
            assert_eq!(q(code, pos + 12), dma / P);
            pos += 104; // PSC through register clearing
        } else {
            assert_eq!(q(code, pos + 12), dma);
            assert_eq!(code[pos + 20], 0xbb);
            assert_eq!(u64::from(dword(code, pos + 21)), dma / P * 4 + 16);
            pos += 226; // MapGPA through register clearing
        }
        for (op, val) in [(0xbf, TOP + P), (0xbe, dma), (0xba, TOP + P)] {
            assert_eq!(code[pos], op);
            assert_eq!(u64::from(dword(code, pos + 1)), val);
            pos += 5;
        }
    }
    assert_eq!(code[pos], 0xe8);
    let handler = pos + 5;
    let main = handler
        .checked_add_signed(dword(code, pos + 1).cast_signed() as isize)
        .unwrap();
    assert_eq!(main, 0x450);
    assert_eq!(code[main], 0xc3); // empty fixture main
    let terminate: &[u8] = if vp.is_some() {
        &[
            0xb9, 0x30, 1, 1, 0xc0, 0xb8, 0, 1, 0, 0, 0x31, 0xd2, 15, 48, 243, 15, 1, 217, 235, 254,
        ]
    } else {
        &[
            49, 192, 185, 0, 28, 0, 0, 69, 49, 210, 65, 187, 3, 0, 1, 0, 69, 49, 228, 102, 15, 1,
            204, 250, 235, 254,
        ]
    };
    assert_eq!(&code[handler..handler + terminate.len()], terminate);
    (root, idt, handler)
}

fn inspect(b: &[u8], tee: &str, dma: u64, mmio: &[(u64, u64)]) {
    let tdx = tee == TEES[1];
    let (private, shared) = if tdx { (0, SHARED) } else { (C, 0) };
    let (pages, vp) = parse(b, tdx);
    let (root, idt, handler) = entry(pages[&BASE].unwrap(), vp, dma);
    assert_eq!(root, if dma == 0 { TOP } else { TOP + dma + 2 * P });
    assert!((root + 4 * P..=root + 64 * P).contains(&idt));
    let desc = pages[&idt].unwrap();
    if tdx {
        assert_eq!(q(desc, 546), idt);
        let reset = pages[&BFV].unwrap();
        assert_eq!(reset[0xff0], 0xe9);
        assert_eq!(
            u64::from(0xffff_fff5u32.wrapping_add(dword(reset, 0xff1))),
            BASE
        );
    }
    for (vector, gate) in desc[..512].chunks_exact(16).enumerate() {
        let target = (q(gate, 0) & 65535) | (q(gate, 0) >> 48) << 16 | q(gate, 8) << 32;
        let offset = match (tdx, vector) {
            (true, 20) => 26,
            (false, 29) => 20,
            _ => 0,
        };
        assert_eq!(target, BASE + handler as u64 + offset);
        assert_eq!(&gate[2..6], &[8, 0, 0, 0x8e]);
    }
    let mut walk = Walk::default();
    walk.visit(&pages, root, 39, 0, private);
    assert_eq!(walk.tables, (root..idt).step_by(4096).collect());
    let mut measured = BTreeSet::new();
    let mut expected = BTreeMap::new();
    for addr in (BASE..TOP)
        .step_by(4096)
        .filter(|&a| a != BASE + 2 * P)
        .chain((root..=idt + if tdx { 0 } else { 2 * P }).step_by(4096))
    {
        let flags = if addr == BASE {
            1
        } else if (BASE + 3 * P..TOP).contains(&addr) {
            NX | 3
        } else {
            NX | 1
        };
        measured.insert(addr);
        expected.insert(addr, addr | private | flags);
    }
    if tdx {
        measured.insert(BFV);
    }
    assert!(pages.keys().copied().eq(measured));
    for addr in (TOP + P..TOP + P + dma).step_by(4096) {
        assert!(expected.insert(addr, addr | shared | NX | 3).is_none());
    }
    for &(base, len) in mmio {
        for addr in (base..base + len).step_by(4096) {
            assert!(expected.insert(addr, addr | shared | NX | 0x1b).is_none());
        }
    }
    assert_eq!(walk.leaves, expected);
}

/// One seeded window layout. DMA is a byte count, or zero for none.
#[derive(Clone, Debug)]
struct Windows {
    tee: &'static str,
    dma: u64,
    mmio: Vec<(u64, u64)>,
}
impl Windows {
    fn flags(&self) -> Vec<String> {
        let mut out = vec![IGVM.to_owned(), self.tee.to_owned()];
        if self.dma != 0 {
            out.push(format!("--boot-dma-shared={}", self.dma));
        }
        out.extend(
            self.mmio
                .iter()
                .map(|(a, n)| format!("--boot-mmio={a:#x}:{n}")),
        );
        out
    }
}
/// The address tiers, from low MMIO to the end of the 47-bit GPA space.
fn window(r: &mut SplitMix, tier: usize) -> (u64, u64) {
    let slot = SLOT
        * match tier {
            0 => r.range(8, 2047),
            1 => r.range(2048, 256 * GIB / SLOT * 2),
            2 => r.range(512 * GIB / SLOT, SHARED / SLOT - 1),
            // End exactly at the last valid address.
            _ => {
                let size = P * r.range(1, 65);
                return (SHARED - size, size);
            }
        };
    let page = r.range(0, 512);
    let size = P * r.range(1, 65.min(513 - page));
    (slot + page * P, size)
}
fn layouts(r: &mut SplitMix) -> Vec<Windows> {
    const ANCHORS: [u64; 4] = [0xfeb0_0000, 0x1_0000_0000, 0x100_0000_0000, SHARED - P];
    let mut out = Vec::new();
    for tee in TEES {
        // Every named address alone, then all four with DMA.
        for addr in ANCHORS {
            let mmio = vec![(addr, P)];
            out.push(Windows { tee, dma: 0, mmio });
        }
        let mmio = ANCHORS.map(|a| (a, P)).to_vec();
        out.push(Windows {
            tee,
            dma: 2 * P,
            mmio,
        });
        for n in 0..16 {
            let mut mmio: Vec<(u64, u64)> = Vec::new();
            while mmio.len() < 1 + n % 4 {
                let (a, len) = window(r, (n / 4 + mmio.len()) % 4);
                let hits = |&(b, size): &(u64, u64)| a < b + size && b < a + len;
                if !mmio.iter().any(hits) && !hits(&(BFV, P)) {
                    mmio.push((a, len));
                }
            }
            // Alternate, so each window count occurs with and without DMA.
            let dma = if (n / 4 + n) % 2 == 0 {
                0
            } else {
                P * r.range(1, 513)
            };
            out.push(Windows { tee, dma, mmio });
        }
    }
    out
}

const PRIVATE_MAIN: &str = "module m fn main(sink root:RootCap){}";
const DMA_MAIN: &str =
    "module m fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}";
const PORT_MAIN: &str = r#"module m export "C" fn ports(copy p:u16,let u:cap Unsafe){pio_out_u8(p,pio_in_u8(p));} fn main(sink root:RootCap){}"#;
/// Build in a private directory, and return the image or the error output.
fn boot(lab: &Lab, name: &str, source: &str, flags: &[String]) -> Result<Bytes, String> {
    let dir = lab.sub(name);
    dir.write("m.sx", source);
    let grant = if source == PORT_MAIN {
        "\"Unsafe\""
    } else {
        ""
    };
    dir.write(
        "silex.toml",
        format!("[package]\nname=\"m\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[{grant}]\n"),
    );
    let mut args = vec!["build", "m.sx", "--out", "out", "--target", BARE];
    args.extend(["--release", "--freestanding", "--emit=exe", "--no-cache"]);
    args.push("--diag=json");
    args.extend(flags.iter().map(String::as_str));
    let out = dir.output(env!("CARGO_BIN_EXE_silexc"), &args, &[]);
    let image = dir.0.join("out/m");
    if out.status.success() {
        return Ok(fs::read(image).unwrap());
    }
    assert!(!image.exists(), "{name}: a failed build published an image");
    Err(text(&out.stdout) + &text(&out.stderr))
}
/// Run `job` for every item on a few threads. Panics name the seed.
fn parallel<T: Sync>(seed: u64, lane: &str, items: &[T], job: impl Fn(usize, &T) + Sync) {
    let workers = thread::available_parallelism().map_or(2, |n| n.get().min(4));
    thread::scope(|s| {
        for w in 0..workers {
            let job = &job;
            s.spawn(move || {
                for (i, item) in items.iter().enumerate().skip(w).step_by(workers) {
                    let run = panic::catch_unwind(panic::AssertUnwindSafe(|| job(i, item)));
                    if let Err(e) = run {
                        eprintln!("SILEX_SIM_SEED={seed} lane={lane} case={i}");
                        panic::resume_unwind(e);
                    }
                }
            });
        }
    });
}

#[test]
fn igvm_windows() {
    let seed = seed();
    let lab = Lab::new("igvm");
    let layouts = layouts(&mut SplitMix(seed ^ 0x6967_766d));
    // Each window count, with and without DMA, must occur for each TEE.
    let shapes: BTreeSet<_> = layouts
        .iter()
        .map(|w| (w.tee, w.mmio.len(), w.dma != 0))
        .collect();
    assert_eq!(shapes.len(), 16);
    parallel(seed, "2-igvm", &layouts, |i, w| {
        let source = if w.dma == 0 { PRIVATE_MAIN } else { DMA_MAIN };
        let image = boot(&lab, &format!("valid-{i}"), source, &w.flags())
            .unwrap_or_else(|e| panic!("{w:x?}: {e}"));
        let inspected = panic::catch_unwind(|| inspect(&image, w.tee, w.dma, &w.mmio));
        assert!(inspected.is_ok(), "{w:x?}");
        // `inspect` pins the exact leaves. State the guard rule separately.
        let (pages, vp) = parse(&image, w.tee == TEES[1]);
        let (root, ..) = entry(pages[&BASE].unwrap(), vp, w.dma);
        let private = if vp.is_some() { C } else { 0 };
        let mut walk = Walk::default();
        walk.visit(&pages, root, 39, 0, private);
        let mut unmeasured = vec![GUARD];
        if w.dma != 0 {
            unmeasured.extend([TOP, TOP + P + w.dma]);
        }
        for guard in &unmeasured {
            assert!(!walk.leaves.contains_key(guard), "{w:x?} {guard:#x}");
        }
        for (base, len) in w.mmio.iter().copied().chain([(TOP + P, w.dma)]) {
            unmeasured.extend((base..base + len).step_by(4096));
        }
        for page in unmeasured {
            assert!(!pages.contains_key(&page), "{w:x?} {page:#x}");
        }
        // The walker must notice each of these single-entry changes.
        if w.mmio.len() == 4 && w.dma == 2 * P {
            for (what, page, change) in [
                ("privacy", TOP + P, if private == 0 { SHARED } else { C }),
                ("W^X", BASE, 2),
                ("NX", TOP + P, NX),
                ("cache", w.mmio[0].0, 0x18),
                ("alias", TOP + P, P),
            ] {
                let raw = walk.leaves[&page].to_le_bytes();
                let at: Vec<_> = (0..image.len() - 7)
                    .step_by(8)
                    .filter(|&i| image[i..i + 8] == raw)
                    .collect();
                assert_eq!(at.len(), 1, "{what}");
                let mut bad = image.clone();
                let value = walk.leaves[&page] ^ change;
                bad[at[0]..at[0] + 8].copy_from_slice(&value.to_le_bytes());
                let missed = panic::catch_unwind(|| inspect(&bad, w.tee, w.dma, &w.mmio)).is_ok();
                assert!(!missed, "the walker accepted a wrong {what} entry");
            }
        }
    });
}

#[test]
fn igvm_rejections() {
    const LINK: &str = "E0609_BOOT_IMAGE_LINK_FAILED";
    const TARGET: &str = "E0604_UNSUPPORTED_TARGET";
    let seed = seed();
    let lab = Lab::new("reject");
    let mut r = SplitMix(seed ^ 0x7265_6a65_6374);
    let mut cases: Vec<(&str, Vec<String>, &str, &str)> = Vec::new();
    let mmio = |base: u64, size: u64| format!("--boot-mmio={base:#x}:{size}");
    let page = |r: &mut SplitMix, low: u64, high: u64| P * r.range(low / P, high / P);
    // PVH and Multiboot2 map only the low 4 GiB.
    for base in [
        0x1_0000_0000,
        0x100_0000_0000,
        SHARED - P,
        page(&mut r, 4 * GIB, SHARED),
        page(&mut r, 4 * GIB, 8 * GIB),
    ] {
        for format in [PVH, "--boot-format=multiboot2"] {
            let flags = vec![format.into(), mmio(base, P)];
            cases.push(("high PVH window", flags, PRIVATE_MAIN, LINK));
        }
    }
    for tee in TEES {
        let mut add = |label, windows: &[String], source, code| {
            let flags = [&[IGVM.to_owned(), tee.to_owned()], windows].concat();
            cases.push((label, flags, source, code));
        };
        for base in [SHARED, page(&mut r, SHARED, 1 << 51), (1 << 52) - P] {
            add("above the GPA space", &[mmio(base, P)], PRIVATE_MAIN, LINK);
        }
        add(
            "across its end",
            &[mmio(SHARED - P, 2 * P)],
            PRIVATE_MAIN,
            LINK,
        );
        // The DMA fixture: guard, DMA pages, guard, page tables.
        let pages = r.range(1, 65);
        let dma = format!("--boot-dma-shared={}", pages * P);
        for (label, base) in [
            ("private code", BASE),
            ("stack guard", GUARD),
            ("seeded private RAM", page(&mut r, BASE, TOP)),
            ("low DMA guard", TOP),
            ("DMA", TOP + P * r.range(1, pages + 1)),
            ("high DMA guard", TOP + P * (pages + 1)),
            ("page tables", TOP + P * (pages + 2)),
            ("low memory", page(&mut r, 0, 16 << 20)),
        ] {
            add(label, &[dma.clone(), mmio(base, P)], DMA_MAIN, LINK);
        }
        let (base, _) = window(&mut r, 1);
        let slot = base / SLOT * SLOT;
        add(
            "same window",
            &[mmio(base, P), mmio(base, P)],
            PRIVATE_MAIN,
            LINK,
        );
        let nested = [mmio(slot, 16 * P), mmio(slot + P * r.range(0, 16), P)];
        add("overlapping windows", &nested, PRIVATE_MAIN, LINK);
        add(
            "2 MiB straddle",
            &[mmio(slot + SLOT - P, 2 * P)],
            PRIVATE_MAIN,
            LINK,
        );
        add(
            "unaligned",
            &[mmio(base + r.range(1, P), P)],
            PRIVATE_MAIN,
            LINK,
        );
        add(
            "partial page",
            &[mmio(slot, r.range(1, P))],
            PRIVATE_MAIN,
            LINK,
        );
        add("empty", &[mmio(slot, 0)], PRIVATE_MAIN, LINK);
        let nine: Vec<_> = (0..9).map(|i| mmio(slot + 2 * i * P, P)).collect();
        add("nine windows", &nine, PRIVATE_MAIN, LINK);
        let large = [mmio(slot, SLOT), mmio(slot + SLOT, P)];
        add("513 pages", &large, PRIVATE_MAIN, LINK);
        for size in [0, r.range(1, P), SLOT + P] {
            let flag = format!("--boot-dma-shared={size}");
            add("DMA size", &[flag], DMA_MAIN, LINK);
        }
        add("port I/O", &[], PORT_MAIN, TARGET);
        add("port I/O and window", &[mmio(base, P)], PORT_MAIN, TARGET);
        // The TEE option belongs to IGVM only.
        let flags = vec![PVH.into(), tee.into(), mmio(0xfeb0_0000, P)];
        cases.push(("PVH with a TEE", flags, PRIVATE_MAIN, TARGET));
    }
    // Only TDX measures the reset page.
    let tdx = vec![IGVM.into(), TEES[1].into(), mmio(BFV, P)];
    cases.push(("reset page", tdx, PRIVATE_MAIN, LINK));
    let first = P * r.range(2, 65);
    let tdx = vec![IGVM.into(), TEES[1].into(), mmio(BFV + P - first, first)];
    cases.push(("over the reset page", tdx, PRIVATE_MAIN, LINK));
    let bare = vec![mmio(0xfeb0_0000, P)];
    cases.push(("no boot format", bare, PRIVATE_MAIN, TARGET));
    let bare = vec![IGVM.into(), mmio(0xfeb0_0000, P)];
    cases.push(("no TEE", bare, PRIVATE_MAIN, TARGET));
    assert_eq!(cases.len(), 66);
    parallel(
        seed,
        "2-reject",
        &cases,
        |i, (label, flags, source, code)| {
            let Err(output) = boot(&lab, &format!("invalid-{i}"), source, flags) else {
                panic!("{label}: accepted {flags:?}")
            };
            let codes: Vec<_> = output
                .split(r#""code":""#)
                .skip(1)
                .map(|s| s.split('"').next().unwrap())
                .collect();
            assert_eq!(codes, [*code], "{label} {flags:?}: {output}");
        },
    );
}

/// Images without windows must stay byte-identical to the earlier releases.
#[test]
fn image_baselines() {
    let s = seed();
    let lab = Lab::new("images");
    let example = repo().join("examples/freestanding_vm/main.sx");
    let example = example.to_str().unwrap();
    let images = [
        (
            &[PVH][..],
            12_288,
            "304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c",
        ),
        (
            &[IGVM, TEES[0]],
            65_536,
            "b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4",
        ),
        (
            &[IGVM, TEES[1]],
            65_536,
            "65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea",
        ),
    ];
    parallel(s, "2-baselines", &images, |i, (flags, size, hash)| {
        let out = format!("out{i}");
        let mut args = vec!["build", example, "--out", &out, "--target", BARE];
        args.extend(["--release", "--freestanding", "--emit=exe", "--no-cache"]);
        args.extend(*flags);
        lab.silexc(&args);
        let image = fs::read(lab.0.join(out).join("main")).unwrap();
        assert_eq!(image.len(), *size, "{flags:?}");
        assert_eq!(sha256::digest(image), *hash, "{flags:?}");
    });
}

// ---- Lane 3: x86-64-avx512-vnni ----

const LINUX: &str = "x86_64-unknown-linux-gnu";
const VNNI: &str = "--cpu-profile=x86-64-avx512-vnni";
const INTRINSIC: &str = "llvm.x86.avx512.vpdpbusd.128";

/// Compile for the profile and return the LLVM IR next to `out/m.o`.
fn vnni_build(lab: &Lab, source: &str) -> String {
    lab.write("m.sx", source);
    let mut args = vec!["build", "m.sx", "--release", "--no-cache"];
    args.extend([
        "--emit=llvm-ir,obj",
        "--out",
        "out",
        "--target",
        LINUX,
        VNNI,
    ]);
    lab.silexc(&args);
    fs::read_to_string(lab.0.join("out/m.ll")).unwrap()
}
/// Replace only the target intrinsic with its exact lane semantics: each lane
/// adds four u8 * i8 products and wraps. The compiler's loads, sign flip, bias
/// correction, reductions and stores stay as emitted.
fn portable_ir(ir: &str) -> String {
    let declaration = ir
        .lines()
        .find(|l| l.starts_with("declare ") && l.contains(INTRINSIC))
        .unwrap();
    let mut ir = ir.replace(declaration, "").replace(INTRINSIC, "vpdpbusd");
    assert!(ir.contains("call <4 x i32> @vpdpbusd("));
    ir.push_str(
        r"
define internal <4 x i32> @vpdpbusd(<4 x i32> %acc, <4 x i32> %a, <4 x i32> %b) {
  %x = bitcast <4 x i32> %a to <16 x i8>
  %y = bitcast <4 x i32> %b to <16 x i8>
  %xw = zext <16 x i8> %x to <16 x i32>
  %yw = sext <16 x i8> %y to <16 x i32>
  %p = mul <16 x i32> %xw, %yw
",
    );
    let mut sum = "%acc".to_owned();
    for i in 0..4 {
        let lanes = [i, i + 4, i + 8, i + 12].map(|n| format!("i32 {n}"));
        let lanes = lanes.join(", ");
        writeln!(
            ir,
            "  %g{i} = shufflevector <16 x i32> %p, <16 x i32> poison, <4 x i32> <{lanes}>\n  %s{i} = add <4 x i32> {sum}, %g{i}"
        )
        .unwrap();
        sum = format!("%s{i}");
    }
    writeln!(ir, "  ret <4 x i32> {sum}\n}}").unwrap();
    ir
}
const DOT: &str = r#"module m
export "C" fn dot(let a:Slice[i8],let b:Slice[i8],inout o:MutSlice[i32]) {
    let x=simd_load_i8x16(a,0usize);
    let y=simd_load_i8x16(b,0usize);
    let acc=simd_load_i32x4(o[..],0usize);
    let r=simd_dot_acc_i8x16(x,y,acc);
    simd_store_i32x4(inout o[..],0usize,r);
    simd_store_i32x4(inout o[..],4usize,simd_add_i32x4(r,acc));
}"#;
/// Scalar references. Unsigned sums wrap like the vector lanes.
const ORACLE: &str = r#"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern void dot(int8_t*,size_t,int8_t*,size_t,uint32_t*,size_t);
extern void q8_matmul(int8_t*,size_t,int8_t*,size_t,uint32_t*,size_t,size_t,size_t,size_t);
extern void q4_matmul(int8_t*,size_t,uint8_t*,size_t,uint16_t*,size_t,uint32_t*,size_t,size_t,size_t,size_t);
static uint64_t rng;
static uint64_t next(void) {
    uint64_t z = rng += 0x9e3779b97f4a7c15u;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}
static const int8_t edge[] = {-128, -127, -1, 0, 1, 127};
static const uint32_t edge32[] = {0, 1, 0x7fffffff, 0x80000000u, 0xffffffffu, 0x80000001u};
/* Mix random bytes with the values at the limits of each operand. */
static int8_t byte(int extreme) { return extreme ? edge[next() % 6] : (int8_t)next(); }
static int dots(int8_t *a, int8_t *b, const uint32_t acc[4]) {
    uint32_t out[10] = {0};
    memcpy(out, acc, 16);
    out[8] = out[9] = 0xdeadbeef;
    dot(a, 16, b, 16, out, 8);
    if (out[8] != 0xdeadbeef || out[9] != 0xdeadbeef) return 1;
    for (int j = 0; j < 4; j++) {
        uint32_t sum = acc[j];
        for (int k = 4 * j; k < 4 * j + 4; k++) sum += (uint32_t)(a[k] * b[k]);
        if (out[j] != sum || out[4 + j] != sum + acc[j]) return 1;
    }
    return 0;
}
enum { ROWS = 3, COLS = 9, BLOCKS = 4 };
static int matmuls(void) {
    static int8_t a[ROWS * BLOCKS * 16], b[COLS * BLOCKS * 16];
    static uint8_t w[COLS * BLOCKS * 8];
    uint16_t scales[COLS];
    uint32_t q8[ROWS * COLS + 1], q4[ROWS * COLS + 1];
    size_t rows = 1 + next() % ROWS, cols = 1 + next() % COLS, blocks = 1 + next() % BLOCKS;
    size_t n = blocks * 16, cells = rows * cols;
    int extreme = next() % 4 == 0;
    for (size_t i = 0; i < rows * n; i++) a[i] = byte(extreme);
    for (size_t i = 0; i < cols * n; i++) b[i] = byte(extreme);
    for (size_t i = 0; i < cols * n / 2; i++) w[i] = extreme ? 0xf0 * (next() & 1) : (uint8_t)next();
    for (size_t j = 0; j < cols; j++) {
        scales[j] = (uint16_t)next();
        if ((scales[j] & 0x7f80) == 0x7f80) scales[j] ^= 0x4000; /* Keep scales finite. */
    }
    memset(q8, 0xa5, sizeof q8);
    memset(q4, 0xa5, sizeof q4);
    q8_matmul(a, rows * n, b, cols * n, q8, cells, rows, cols, blocks);
    q4_matmul(a, rows * n, w, cols * n / 2, scales, cols, q4, cells, rows, cols, blocks);
    if (q8[cells] != 0xa5a5a5a5u || q4[cells] != 0xa5a5a5a5u) return 1;
    for (size_t i = 0; i < cells; i++) {
        int sum8 = 0, sum4 = 0;
        for (size_t k = 0; k < n; k++) {
            size_t j = i % cols * n + k;
            int x = a[i / cols * n + k];
            sum8 += x * b[j];
            sum4 += x * (((w[j / 2] >> (4 * (j % 2))) & 15) - 8);
        }
        union { float f; uint32_t bits; } scale = {.bits = (uint32_t)scales[i % cols] << 16}, want;
        want.f = (float)sum4 * scale.f;
        if (q8[i] != (uint32_t)sum8 || q4[i] != want.bits) return 1;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    rng = strtoull(argv[1], NULL, 10);
    int8_t a[16], b[16];
    uint32_t acc[4];
    /* Every pair of limits, in all lanes at once, with every accumulator. */
    for (int i = 0; i < 6 * 6 * 6; i++) {
        memset(a, edge[i % 6], 16);
        memset(b, edge[i / 6 % 6], 16);
        for (int j = 0; j < 4; j++) acc[j] = edge32[i / 36];
        if (dots(a, b, acc)) { fprintf(stderr, "limit case %d\n", i); return 1; }
    }
    for (int i = 0; i < 100000; i++) {
        for (int j = 0; j < 16; j++) { a[j] = byte(i & 1); b[j] = byte(i & 2); }
        for (int j = 0; j < 4; j++) acc[j] = i & 4 ? edge32[next() % 6] : (uint32_t)next();
        if (dots(a, b, acc)) { fprintf(stderr, "dot case %d\n", i); return 1; }
    }
    for (int i = 0; i < 5000; i++)
        if (matmuls()) { fprintf(stderr, "matmul case %d\n", i); return 1; }
    puts("ok");
    return 0;
}
"#;

#[test]
fn vnni_ir_parity() {
    let seed = seed();
    let lab = Lab::new("ir");
    let mut args = vec![
        "-O2",
        "-ffp-contract=off",
        "-Wno-override-module",
        "oracle.c",
    ];
    let files = ["dot.ll", "q8.ll", "q4.ll"];
    for (file, source) in files.into_iter().zip([
        DOT,
        include_str!("../../../benchmarks/systems/q8_matmul.sx"),
        include_str!("../../../benchmarks/systems/q4_matmul.sx"),
    ]) {
        // The package has one module, so give each kernel the same name.
        let source = format!("module m\n{}", source.split_once('\n').unwrap().1);
        lab.write(file, portable_ir(&vnni_build(&lab, &source)));
    }
    lab.write("oracle.c", ORACLE);
    args.extend(files);
    args.extend(["-o", "oracle"]);
    lab.run("clang", &args, &[]);
    let out = lab.output(&lab.exe("oracle"), &[&seed.to_string()], &[]);
    assert!(
        out.status.success() && out.stdout == b"ok\n",
        "SILEX_SIM_SEED={seed} lane=3-ir {} {}",
        out.status,
        text(&out.stderr)
    );
}

fn objdump() -> PathBuf {
    let path = env::var_os("PATH").unwrap_or_default();
    let sibling = env::split_paths(&path)
        .find_map(|dir| dir.join("clang").canonicalize().ok())
        .map(|clang| clang.with_file_name("llvm-objdump"));
    let xcrun = Command::new("xcrun")
        .args(["--find", "llvm-objdump"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(text(&o.stdout).trim()));
    ["", "-20", "-19", "-18"]
        .map(|v| PathBuf::from(format!("llvm-objdump{v}")))
        .into_iter()
        .chain(sibling)
        .chain(xcrun)
        .find(|tool| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("llvm-objdump")
}
/// One instruction, or a relocation as a `reloc` pseudo-instruction.
struct Inst {
    at: u64,
    code: Bytes,
    op: String,
    args: String,
    symbol: String,
}
fn function(asm: &str, name: &str) -> Vec<Inst> {
    let (_, body) = asm
        .split_once(&format!("<{name}>:\n"))
        .unwrap_or_else(|| panic!("no {name}"));
    let body = body.split("\n\n").next().unwrap();
    body.lines()
        .filter_map(|line| {
            let (address, rest) = line.split_once(':')?;
            let at = u64::from_str_radix(address.trim(), 16).ok()?;
            if let Some((_, symbol)) = rest.split_once("R_X86_64_") {
                let args = symbol.split_whitespace().nth(1)?;
                return Some(Inst {
                    at,
                    code: vec![],
                    op: "reloc".into(),
                    args: args.into(),
                    symbol: args.split(['-', '+', '@']).next()?.into(),
                });
            }
            let mut words = rest.split_whitespace().peekable();
            let mut code = vec![];
            while let Some(b) = words
                .peek()
                .filter(|w| w.len() == 2)
                .and_then(|w| u8::from_str_radix(w, 16).ok())
            {
                code.push(b);
                words.next();
            }
            // A long encoding can continue on a line without a mnemonic.
            let op = words.next()?.to_owned();
            let args = words.take_while(|w| !w.starts_with(['<', '#'])).collect();
            let symbol = rest
                .rsplit_once('<')
                .and_then(|(_, s)| s.split(['>', '+', '@']).next())
                .unwrap_or_default()
                .to_owned();
            Some(Inst {
                at,
                code,
                op,
                args,
                symbol,
            })
        })
        .collect()
}
/// VEX (c4, c5) and EVEX (62) have no other meaning in 64-bit code.
fn is_avx(i: &Inst) -> bool {
    matches!(i.code.first(), Some(0xc4 | 0xc5 | 0x62)) || i.op.starts_with('v')
}
fn is_branch(i: &Inst) -> bool {
    i.op.starts_with('j') || i.op.starts_with("loop") || i.op.starts_with("call")
}
/// The symbol that the control transfer at `n` names.
fn target(code: &[Inst], n: usize) -> &str {
    assert!(!code[n].args.starts_with('*'), "{}", code[n].args);
    code.get(n + 1)
        .filter(|r| r.op == "reloc")
        .map_or(&code[n].symbol, |r| &r.symbol)
}
/// The position of the instruction to which the local branch at `n` jumps.
fn landing(code: &[Inst], n: usize) -> usize {
    let args = &code[n].args;
    let to = u64::from_str_radix(args.trim_start_matches("0x"), 16).unwrap();
    code.iter()
        .position(|i| i.at == to && i.op != "reloc")
        .unwrap_or_else(|| panic!("{} {args} leaves the function", code[n].op))
}
fn branches(code: &[Inst]) -> Vec<usize> {
    (0..code.len()).filter(|&n| is_branch(&code[n])).collect()
}
fn reads_memory(i: &Inst) -> bool {
    i.args.contains('(') && !i.op.starts_with("nop") && !i.op.starts_with("lea")
}
/// The targets of all control transfers, each of which must be a direct call.
fn calls(code: &[Inst]) -> Vec<&str> {
    branches(code)
        .into_iter()
        .map(|n| {
            let i = &code[n];
            assert!(matches!(&i.op[..], "call" | "callq"), "{} {}", i.op, i.args);
            target(code, n)
        })
        .collect()
}
/// The constant in `%al` after straight-line code, if it is one.
fn constant_al<'a>(code: impl Iterator<Item = &'a Inst>) -> Option<u8> {
    let mut al = None;
    for i in code {
        let (from, to) = i.args.rsplit_once(',').unwrap_or(("", &i.args));
        let value = from
            .strip_prefix("$0x")
            .and_then(|v| u8::from_str_radix(v, 16).ok());
        al = match (&i.op[..], to) {
            ("xorl", "%eax") if from == "%eax" => Some(0),
            ("xorb", "%al") | ("xorl", "%eax") => al.zip(value).map(|(a, b)| a ^ b),
            ("movb", "%al") | ("movl", "%eax") => value,
            (op, _) if op.starts_with("cmp") || op.starts_with("test") => al,
            (_, "%al" | "%ax" | "%eax" | "%rax") => None,
            _ => al,
        };
    }
    al
}
/// The integer instructions that the startup path can use. All belong to the
/// original x86-64 instruction set, so any later extension fails by default.
fn is_baseline(op: &str) -> bool {
    const PLAIN: [&str; 14] = [
        "cltq", "cqto", "cwtl", "endbr64", "int3", "leave", "movabsq", "movsbl", "movslq",
        "movswl", "movzbl", "movzwl", "ud2", "jmp",
    ];
    // These take an optional b, w, l or q operand-size suffix.
    const SIZED: [&str; 21] = [
        "adc", "add", "and", "bt", "call", "cmp", "dec", "inc", "lea", "mov", "neg", "nop", "not",
        "or", "pop", "push", "ret", "sbb", "sub", "test", "xor",
    ];
    const SHIFTS: [&str; 4] = ["sar", "shl", "shr", "xchg"];
    const CONDITIONS: [&str; 16] = [
        "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
    ];
    let sized = |s: &str| SIZED.contains(&s) || SHIFTS.contains(&s);
    PLAIN.contains(&op)
        || sized(op)
        || op.strip_suffix(['b', 'w', 'l', 'q']).is_some_and(sized)
        || ["j", "set"]
            .iter()
            .any(|p| op.strip_prefix(p).is_some_and(|c| CONDITIONS.contains(&c)))
        || op.strip_prefix("cmov").is_some_and(|c| {
            CONDITIONS.contains(&c)
                || c.strip_suffix(['w', 'l', 'q'])
                    .is_some_and(|c| CONDITIONS.contains(&c))
        })
}
#[test]
fn baseline_allow_list() {
    for op in "popcntl popcntq lzcntl tzcntl tzcntq movbel movbeq movbe crc32b crc32q adcxq adoxq \
        cmpxchg16b pshufb pmulld pblendw pblendvb ptest roundps roundsd lddqu haddps hsubpd phaddd \
        phsubw pmaddubsw palignr pcmpestri pcmpistrm extractps insertps pinsrb pinsrd pinsrq pextrb \
        pextrd pextrq movntdqa mpsadbw dpps dppd blendps blendvpd pmovsxbw pmovzxbd pminsb pminsd \
        pminuw pminud pmaxsb pmaxsd pmaxuw pmaxud pcmpeqq pcmpgtq aesenc aeskeygenassist pclmulqdq \
        sha1rnds4 sha256msg1 rdrandl rdseedq rdfsbase wrgsbase vcvtph2ps xsave xsaveopt xsavec \
        xrstor xgetbv cpuid andnl bextrl blsrq bzhil mulxq pdepq pextq rorxl sarxl shlxq shrxq \
        movddup movshdup movsldup addsubps pabsb psignb pmulhrsw rdtscp lahf sahf fisttpl monitor \
        mwait clflushopt clwb rdpid xbegin xabort prefetchw movdiri kmovw vzeroupper <unknown>"
        .split_whitespace()
    {
        assert!(!is_baseline(op), "{op}");
    }
}

#[test]
fn vnni_code() {
    let seed = seed();
    let lab = Lab::new("code");
    let tool = objdump();
    let dump = |file: &str| text(&lab.run(tool.to_str().unwrap(), &["-d", "-r", file], &[]));
    let mut r = SplitMix(seed ^ 0x766e_6e69);
    // A chain of dependent dot products with distinct seeded loads.
    let count = 1 + r.pick(8);
    let (first_a, first_b) = (r.pick(8), r.pick(8));
    let mut body = String::from("let r0=simd_load_i32x4(o[..],0usize);");
    for i in 0..count {
        let [a, b] = [first_a, first_b].map(|n| (n + i) % 8 * 16);
        write!(
            body,
            "let x{i}=simd_load_i8x16(a,{a}usize);let y{i}=simd_load_i8x16(b,{b}usize);let r{}=simd_dot_acc_i8x16(x{i},y{i},r{i});",
            i + 1
        )
        .unwrap();
    }
    let ir = vnni_build(
        &lab,
        &format!(
            r#"module m
export "C" fn dots(let a:Slice[i8],let b:Slice[i8],inout o:MutSlice[i32]){{{body}simd_store_i32x4(inout o[..],0usize,r{count});}}
export "C" fn eq(let a:u64,let b:u64)->u8{{ct_eq_u64(a,b)}}
export "C" fn pick(let c:u8,let a:u64,let b:u64)->u64{{ct_select_u64(c,a,b)}}
export "C" fn eq_slice(let a:Slice[u8],let b:Slice[u8])->u8{{ct_eq_bytes(a,b)}}
"#
        ),
    );
    let context = format!("SILEX_SIM_SEED={seed} lane=3-code count={count}");
    let asm = dump("out/m.o");
    let dots = function(&asm, "dots");
    let fused: Vec<_> = dots.iter().filter(|i| i.op == "vpdpbusd").collect();
    // Each signed dot product needs one more to subtract the u8 bias.
    let emitted = ir.matches(&format!("call <4 x i32> @{INTRINSIC}(")).count();
    assert_eq!(
        (emitted, fused.len()),
        (2 * count, 2 * count),
        "{context}\n{asm}"
    );
    for i in fused {
        // The VEX form belongs to AVX-VNNI, which this profile does not check.
        assert_eq!(i.code.first(), Some(&0x62), "{context} {}", i.args);
        assert!(
            i.args.contains("%xmm") && !i.args.contains("%zmm"),
            "{}",
            i.args
        );
    }

    // Constant-time helpers. Only the public slice length may steer eq_bytes.
    for name in ["eq_u64", "select_u64", "eq_bytes"] {
        let code = function(&asm, &format!("__silex_ct_{name}"));
        let ret = code.iter().position(|i| i.op.starts_with("ret")).unwrap();
        assert!(ret > 0);
        for i in &code {
            assert!(
                !i.op.contains("div") && i.op != "<unknown>" && i.op != "reloc",
                "{name}: {} {}",
                i.op,
                i.args
            );
        }
        let at = branches(&code);
        if name != "eq_bytes" {
            assert!(at.is_empty(), "{asm}");
            continue;
        }
        let steps: Vec<_> = at
            .iter()
            .map(|&n| {
                let flags = &code[n - 1];
                let flags = format!("{}{}", flags.op.trim_end_matches('q'), flags.args)
                    .replace("cmp%rsi,%rcx", "cmp%rcx,%rsi");
                (&code[n].op[..], flags)
            })
            .collect();
        // Length mismatch, zero length, and the length countdown.
        let public = [
            ("jne", "cmp%rcx,%rsi"),
            ("je", "test%rsi,%rsi"),
            ("jne", "dec%rsi"),
        ]
        .map(|(op, flags)| (op, flags.to_owned()));
        assert_eq!(steps, public, "{asm}");
        let [mismatch, empty, again] = at[..] else {
            unreachable!()
        };
        // The backedge returns to the first instruction of the loop, strictly
        // after all register-clearing (accumulator/index init) and padding
        // following the zero-length check. Nothing inside the loop body clears
        // a register via xor %r,%r, so earlier byte differences cannot be
        // discarded. The loop contains both loads, and nothing else reads memory.
        let is_reg_zero = |i: &Inst| {
            (i.op.starts_with("xor")
                && i.args.split_once(',').is_some_and(|(a, b)| a == b))
                || (i.op.starts_with("mov")
                    && (i.args.starts_with("$0x0,") || i.args.starts_with("$0,")))
        };
        let head = landing(&code, again);
        assert!((empty + 1..again).contains(&head), "{asm}");
        for i in &code[empty + 1..head] {
            assert!(i.op.starts_with("nop") || is_reg_zero(i), "{asm}");
        }
        assert!(
            !code[head].op.starts_with("nop") && !is_reg_zero(&code[head]),
            "{asm}"
        );
        assert!(
            code[head..again].iter().all(|i| !is_reg_zero(i)),
            "{asm}"
        );
        let loads: Vec<_> = (0..code.len())
            .filter(|&n| reads_memory(&code[n]))
            .collect();
        assert_eq!(loads.len(), 2, "{asm}");
        assert!(loads.iter().all(|n| (head..again).contains(n)), "{asm}");
        // Both exits skip the loop and go straight to the return with a constant
        // result: unequal lengths give 0, and two empty slices give 1.
        for (from, result) in [(mismatch, 0), (empty, 1)] {
            let exit = landing(&code, from);
            assert!((again + 1..=ret).contains(&exit), "{asm}");
            let path = code[..from].iter().chain(&code[exit..ret]);
            assert_eq!(constant_al(path), Some(result), "{asm}");
        }
    }
    // The exported wrappers add no branch on a secret.
    for (name, helper) in [
        ("eq", "eq_u64"),
        ("pick", "select_u64"),
        ("eq_slice", "eq_bytes"),
    ] {
        let code = function(&asm, name);
        // The operands stay in registers, so eq_slice sees pointers and lengths
        // but never the bytes behind them.
        for i in &code {
            assert!(
                !i.op.contains("div") && i.op != "<unknown>" && !reads_memory(i),
                "{name}: {} {}\n{asm}",
                i.op,
                i.args
            );
        }
        let mut at = branches(&code);
        // The delegation is the last transfer, so no branch can use its result.
        let last = at.pop().unwrap();
        assert!(
            matches!(&code[last].op[..], "call" | "callq" | "jmp"),
            "{asm}"
        );
        assert_eq!(
            target(&code, last),
            format!("__silex_ct_{helper}"),
            "{name}\n{asm}"
        );
        // Only the public slice checks can branch, and only to the trap.
        assert!(name == "eq_slice" || at.is_empty(), "{name}\n{asm}");
        for n in at {
            assert_ne!(code[n].op, "jmp", "{asm}");
            assert_eq!(code[landing(&code, n)].op, "ud2", "{name}\n{asm}");
        }
    }

    // The startup path runs before the CPU check, so it must be baseline code.
    let profile = CpuProfile::X86_64Avx512Vnni;
    let guard = native_verify::cpu_guard(profile, LINUX).unwrap();
    assert_eq!(guard, "__silex_cpu_guard_x86_64_avx512_vnni");
    assert_eq!(native_verify::profile_flags(profile), 1 << 13);
    lab.write("cpu.c", CPU_RUNTIME);
    lab.write(
        "entry.c",
        format!(
            "extern void copy_args(void);\nextern int silex_main(void);\nint main(void){{{}return silex_main();}}\n",
            entry_startup(profile, LINUX, "copy_args();", "")
        ),
    );
    for file in ["cpu.c", "entry.c"] {
        let mut args = vec!["-target", LINUX, "-ffreestanding", "-fPIC", "-O2"];
        // Keep the last call a call, so that one rule covers all three.
        args.extend(["-fno-optimize-sibling-calls", "-c", file]);
        args.extend(startup_flags(profile));
        lab.run("clang", &args, &[]);
    }
    let (cpu, entry) = (dump("cpu.o"), dump("entry.o"));
    let (probe, main) = (function(&cpu, guard), function(&entry, "main"));
    for (code, extra) in [(&probe, &["cpuid", "xgetbv"][..]), (&main, &[])] {
        assert!(code.len() > 1);
        for i in code.iter().filter(|i| i.op != "reloc") {
            assert!(
                !is_avx(i) && (is_baseline(&i.op) || extra.contains(&&i.op[..])),
                "{} {}\n{cpu}{entry}",
                i.op,
                i.args
            );
        }
    }
    assert_eq!(calls(&main), [guard, "copy_args", "silex_main"], "{entry}");
    // Five CPUID leaves, then XGETBV, then the message and _exit(126).
    let at = |op: &str| {
        (0..probe.len())
            .filter(|&n| probe[n].op == op)
            .collect::<Vec<_>>()
    };
    let (cpuid, xgetbv) = (at("cpuid"), at("xgetbv"));
    assert_eq!((cpuid.len(), xgetbv.len()), (5, 1), "{cpu}");
    let xgetbv = xgetbv[0];
    assert!(cpuid.iter().all(|&i| i < xgetbv), "{cpu}");
    // Each earlier branch skips XGETBV, so every check must pass to reach it.
    let checks: Vec<_> = branches(&probe)
        .into_iter()
        .filter(|&n| n < xgetbv)
        .collect();
    for &n in &checks {
        assert!(landing(&probe, n) > xgetbv, "{cpu}");
    }
    for pair in [&cpuid[..], &[xgetbv]].concat().windows(2) {
        let checked = checks.iter().any(|n| (pair[0]..pair[1]).contains(n));
        assert!(checked, "{cpu}");
    }
    // The fourth query is leaf 1: confirm `%eax` is loaded with `$0x1` before
    // `cpuid[3]`, then verify the exact flag-setting instruction checking
    // OSXSAVE (ECX bit 27) directly on the unmodified CPUID leaf-1 `%ecx`
    // result (including `%rcx`/`%cx`/`%cl`/`%ch` aliases) and the immediately
    // following conditional branch that skips XGETBV when bit 27 is missing.
    let writes_reg = |i: &Inst, regs: &[&str]| {
        let explicit_only = matches!(
            i.op.as_str(),
            "movb" | "movw" | "movl" | "movq" | "movzbl" | "movzwl" | "movsbl" | "movswl"
                | "movslq" | "leal" | "leaq" | "xorb" | "xorw" | "xorl" | "xorq" | "andb"
                | "andw" | "andl" | "andq" | "orb" | "orw" | "orl" | "orq" | "addl" | "addq"
                | "subl" | "subq" | "notb" | "notw" | "notl" | "notq" | "testb" | "testw"
                | "testl" | "testq" | "cmpb" | "cmpw" | "cmpl" | "cmpq" | "nop" | "nopl"
                | "nopw" | "nopq" | "je" | "jne" | "jb" | "jae" | "jbe" | "ja" | "jl" | "jle"
                | "jg" | "jge" | "js" | "jns" | "jmp" | "jmpq"
        );
        if i.op == "xchgq" {
            regs.iter().any(|r| i.args.contains(r))
        } else if explicit_only {
            !matches!(
                i.op.as_str(),
                "testb" | "testw" | "testl" | "testq" | "cmpb" | "cmpw" | "cmpl" | "cmpq"
                    | "nop" | "nopl" | "nopw" | "nopq" | "je" | "jne" | "jb" | "jae" | "jbe"
                    | "ja" | "jl" | "jle" | "jg" | "jge" | "js" | "jns" | "jmp" | "jmpq"
            ) && regs
                .iter()
                .any(|r| i.args == *r || i.args.ends_with(&format!(",{r}")))
        } else {
            // Fail closed on any opcode with implicit register writes (call, cpuid, rdtsc, rdtscp, div, etc.).
            true
        }
    };
    let leaf_regs = ["%rax", "%eax", "%ax", "%al", "%ah"];
    let feature_regs = ["%rcx", "%ecx", "%cx", "%cl", "%ch"];
    let leaf1_set = (cpuid[2] + 1..cpuid[3])
        .rfind(|&n| writes_reg(&probe[n], &leaf_regs))
        .is_some_and(|n| probe[n].op == "movl" && probe[n].args == "$0x1,%eax");
    assert!(leaf1_set, "{cpu}");
    let parse_ecx_mask = |i: &Inst| -> Option<u32> {
        let hex = i.args.strip_prefix("$0x")?.strip_suffix(",%ecx")?;
        u32::from_str_radix(hex, 16).ok()
    };
    let osxsave_guarded = (cpuid[3] + 1..cpuid[4]).any(|n| {
        let i = &probe[n];
        let ecx_unmodified = |range: std::ops::Range<usize>| {
            probe[range]
                .iter()
                .all(|m| !writes_reg(m, &feature_regs))
        };
        if i.op == "testl"
            && let Some(mask) = parse_ecx_mask(i)
            && (mask >> 27) & 1 == 1
        {
            // Pattern 1 (Clang ~ecx & MASK != 0): `notl %ecx` -> `testl $0xMASK,%ecx` -> `jne >xgetbv`.
            if n > cpuid[3] + 1
                && probe[n - 1].op == "notl"
                && probe[n - 1].args == "%ecx"
                && ecx_unmodified(cpuid[3] + 1..n - 1)
                && checks.contains(&(n + 1))
                && probe[n + 1].op == "jne"
                && landing(&probe, n + 1) > xgetbv
            {
                return true;
            }
            // Pattern 2 (single-bit check): `testl $0x8000000,%ecx` -> `je >xgetbv`.
            if mask == (1u32 << 27)
                && ecx_unmodified(cpuid[3] + 1..n)
                && checks.contains(&(n + 1))
                && probe[n + 1].op == "je"
                && landing(&probe, n + 1) > xgetbv
            {
                return true;
            }
        }
        // Pattern 3 (`(ecx & MASK) != MASK`): `andl $0xMASK,%ecx` -> `cmpl $0xMASK,%ecx` -> `jne >xgetbv`.
        if i.op == "andl"
            && let Some(mask) = parse_ecx_mask(i)
            && (mask >> 27) & 1 == 1
            && ecx_unmodified(cpuid[3] + 1..n)
        {
            return (n + 1..cpuid[4]).any(|c| {
                probe[c].op == "cmpl"
                    && parse_ecx_mask(&probe[c]) == Some(mask)
                    && ecx_unmodified(n + 1..c)
                    && checks.contains(&(c + 1))
                    && probe[c + 1].op == "jne"
                    && landing(&probe, c + 1) > xgetbv
            });
        }
        // Pattern 4 (`btl $27,%ecx` -> `jae`/`jnc >xgetbv`).
        if i.op == "btl"
            && i.args == "$0x1b,%ecx"
            && ecx_unmodified(cpuid[3] + 1..n)
        {
            return checks.contains(&(n + 1))
                && matches!(probe[n + 1].op.as_str(), "jae" | "jnc")
                && landing(&probe, n + 1) > xgetbv;
        }
        false
    });
    assert!(osxsave_guarded, "{cpu}");
    let symbols: Vec<_> = probe
        .iter()
        .filter(|i| i.op == "reloc" && matches!(&i.symbol[..], "write" | "_exit"))
        .map(|i| &i.symbol[..])
        .collect();
    assert_eq!(symbols, ["write", "_exit"], "{cpu}");
    let exit = probe
        .iter()
        .position(|i| i.symbol == "_exit" && i.op == "reloc")
        .unwrap();
    let status = probe[..exit]
        .iter()
        .rfind(|i| i.args.ends_with(",%edi"))
        .unwrap();
    assert_eq!(status.args, "$0x7e,%edi", "{cpu}");
}

/// The required bits come from the Intel SDM and the x86-64-v3 definition, not
/// from the runtime. `stop` is the query at which a failure must end the probe.
const CPU_MATRIX: &str = r#"
#include "cpu.c"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
static uint64_t rng;
static uint64_t next(void) {
    uint64_t z = rng += 0x9e3779b97f4a7c15u;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}
enum { MAX_STD, MAX_EXT, EXT_ECX, L1_ECX, L1_EDX, L7_EBX, L7_ECX, XCR0, FIELDS };
static const uint64_t need[FIELDS] = {
    7, 0x80000001u,
    1u << 0 | 1u << 5,                             /* LAHF, LZCNT */
    1u << 0 | 1u << 9 | 1u << 12 | 1u << 13 | 1u << 19 | 1u << 20 | 1u << 22 | 1u << 23 |
        1u << 27 | 1u << 28 | 1u << 29,            /* SSE3 to F16C, OSXSAVE */
    1u << 15 | 1u << 24 | 1u << 25 | 1u << 26,     /* CMOV, FXSR, SSE, SSE2 */
    1u << 3 | 1u << 5 | 1u << 8 |                  /* BMI1, AVX2, BMI2 */
        1u << 16 | 1u << 17 | 1u << 30 | 1u << 31, /* AVX512 F, DQ, BW, VL */
    1u << 11,                                      /* AVX512_VNNI */
    1u << 1 | 1u << 2 | 1u << 5 | 1u << 6 | 1u << 7 /* XMM, YMM, opmask, ZMM */
};
static const unsigned stop[FIELDS] = {1, 2, 3, 4, 4, 5, 5, 5};
static uint64_t f[FIELDS];
static unsigned reads, step, cases;
static uint64_t xcr(void) { assert(step == 5); reads++; return f[XCR0]; }
static silex_cpuid_regs query(unsigned leaf, unsigned sub) {
    static const unsigned order[] = {0, 0x80000000u, 0x80000001u, 1, 7};
    assert(!reads && sub == 0 && step < 5 && leaf == order[step]);
    /* The registers that a leaf does not define for this probe hold noise. */
    silex_cpuid_regs r = {(unsigned)next(), (unsigned)next(), (unsigned)next(), (unsigned)next()};
    switch (step++) {
    case 0: r.eax = (unsigned)f[MAX_STD]; break;
    case 1: r.eax = (unsigned)f[MAX_EXT]; break;
    case 2: r.ecx = (unsigned)f[EXT_ECX]; break;
    case 3: r.ecx = (unsigned)f[L1_ECX]; r.edx = (unsigned)f[L1_EDX]; break;
    default: r.ebx = (unsigned)f[L7_EBX]; r.ecx = (unsigned)f[L7_ECX]; break;
    }
    return r;
}
static void check(void) {
    int failed = FIELDS;
    for (int i = FIELDS - 1; i >= 0; i--)
        if (i <= MAX_EXT ? f[i] < need[i] : (f[i] & need[i]) != need[i]) failed = i;
    int want = failed == FIELDS;
    reads = step = 0;
    int got = silex_cpu_avx512_vnni_probe(query, xcr);
    int pure = silex_cpu_x86_64_avx512_vnni_features_ok((uint32_t)f[MAX_STD], (uint32_t)f[MAX_EXT],
        (uint32_t)f[L1_ECX], (uint32_t)f[L1_EDX], (uint32_t)f[L7_EBX], (uint32_t)f[L7_ECX],
        (uint32_t)f[EXT_ECX], f[XCR0]);
    unsigned queries = want ? 5 : stop[failed];
    /* XGETBV runs exactly once, and only after every CPUID condition holds. */
    unsigned xgets = failed >= XCR0;
    if (got != want || pure != want || step != queries || reads != xgets) {
        fprintf(stderr, "case %u failed=%d got=%d pure=%d queries=%u xgetbv=%u\n", cases, failed,
                got, pure, step, reads);
        for (int i = 0; i < FIELDS; i++) fprintf(stderr, " %#llx", (unsigned long long)f[i]);
        fputc('\n', stderr);
        exit(1);
    }
    cases++;
}
/* A capable CPU with random bits wherever the probe has no requirement. */
static void capable(void) {
    f[MAX_STD] = 7 + next() % 64;
    f[MAX_EXT] = 0x80000001u + next() % 64;
    for (int i = EXT_ECX; i < XCR0; i++) f[i] = need[i] | (uint32_t)next();
    f[XCR0] = need[XCR0] | next();
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    rng = strtoull(argv[1], NULL, 10);
    for (int i = 0; i < FIELDS; i++) f[i] = need[i];
    check(); /* The minimum is enough. */
    for (int round = 0; round < 64; round++) {
        capable();
        check();
        for (int i = EXT_ECX; i < FIELDS; i++)
            for (int bit = 0; bit < 64; bit++)
                if (need[i] >> bit & 1) {
                    f[i] ^= 1ull << bit;
                    check();
                    f[i] ^= 1ull << bit;
                }
        uint64_t max = f[MAX_STD];
        f[MAX_STD] = next() % 7;
        check();
        f[MAX_STD] = max;
        f[MAX_EXT] = round & 1 ? 0x80000000u : next() % 0x80000001u;
        check();
    }
    unsigned single = cases;
    /* Clear a few bits anywhere, then draw XCR0 values near the required one. */
    for (int i = 0; i < 100000; i++) {
        capable();
        for (uint64_t n = next() % 4; n; n--) f[EXT_ECX + next() % 6] &= ~(1ull << next() % 32);
        if (i & 1) f[XCR0] = next() & 0xff;
        check();
    }
    printf("%u %u\n", single, cases);
    return 0;
}
"#;

#[test]
fn cpuid_matrix() {
    let seed = seed();
    let lab = Lab::new("cpuid");
    lab.write("cpu.c", CPU_RUNTIME);
    lab.write("probe.c", CPU_MATRIX);
    let mut args = vec!["-std=c11", "-Wall", "-Wextra", "-Werror", "-O1"];
    args.extend(["probe.c", "-o", "probe"]);
    lab.run("clang", &args, &[]);
    let out = lab.output(&lab.exe("probe"), &[&seed.to_string()], &[]);
    assert!(
        out.status.success(),
        "SILEX_SIM_SEED={seed} lane=3-cpuid {}\n{}",
        out.status,
        text(&out.stderr)
    );
    // 1 + 64 rounds of the capable CPU, 30 single bits and two leaf limits.
    let single = 1 + 64 * (1 + 30 + 2);
    assert_eq!(
        text(&out.stdout),
        format!("{single} {}\n", single + 100_000)
    );
}
