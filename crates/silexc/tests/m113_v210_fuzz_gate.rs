#![forbid(unsafe_code)]
//! Seeded gate for the v2.10.0 evidence verifiers and the IGVM writer.
//! Lane 1 mutates frozen vectors, so a seed replays identical bytes.
//! Lane 2 signs fresh policy violations. Each re-signed violation has a control
//! that accepts the same evidence under a matching policy.
//! Lane 3 reads seeded IGVM images without using the writer's constants.
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
use silex_codegen_mlir::boot_image;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs,
    io::Write as _,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::Instant,
};

type Bytes = Vec<u8>;
const MODES: [&str; 2] = ["--dev", "--release"];

// Bit 0: hostile-input parse (SPDM, TDX) or pinned-VCEK signature (SNP).
// Bit 1: the complete policy verifier returned Some.
const PROBE: &str = r#"module m
import core.tee {UnverifiedSpdmMeasurementReport,UnverifiedTdxQuote,parse_spdm_measurement_report_v1,parse_tdx_quote_v4}
import std.tee {VerifiedGpuIdentity,VerifiedSevSnpIdentity,VerifiedTdxIdentity,
 verify_gpu_evidence_v1,verify_sev_snp_report_with_vcek,verify_sev_snp_report_with_chain_ex,verify_tdx_quote_v4_with_crls,
 verified_snp_version,verified_snp_guest_svn,verified_snp_policy,verified_snp_reported_tcb,
 verified_snp_chip_id,verified_snp_measurement,verified_snp_report_data,
 verified_tdx_tee_tcb_svn,verified_tdx_mrseam,verified_tdx_mrsignerseam,verified_tdx_seam_attributes,
 verified_tdx_td_attributes,verified_tdx_xfam,verified_tdx_mrtd,verified_tdx_mrconfigid,
 verified_tdx_mrowner,verified_tdx_mrownerconfig,verified_tdx_rtmr0,verified_tdx_rtmr1,
 verified_tdx_rtmr2,verified_tdx_rtmr3,verified_tdx_report_data,verified_tdx_qe_mrsigner,verified_tdx_qe_isvsvn}

// FNV-1a. Encode scalars as little-endian u64. Tag None as 0 and Some as 1.
fn bytes(inout h:u64,let b:Slice[u8]){
 for i in 0..b.len {h=wrapping_mul_u64(h ^ (b[i] as u64),1099511628211u64);}
}
fn scalar(inout h:u64,copy n:u64){
 let b=to_le_bytes_u64(n);
 bytes(inout h,b[..]);
}
fn hash_spdm(inout h:u64,let v:UnverifiedSpdmMeasurementReport){
 bytes(inout h,v.request_nonce[..]);
 bytes(inout h,v.responder_nonce[..]);
 scalar(inout h,v.slot_id as u64);
 scalar(inout h,v.measurement_block_count as u64);
 scalar(inout h,v.measurement_record_offset as u64);
 scalar(inout h,v.measurement_record_len as u64);
 scalar(inout h,v.opaque_data_offset as u64);
 scalar(inout h,v.opaque_data_len as u64);
 bytes(inout h,v.fwid[..]);
 scalar(inout h,v.signature_offset as u64);
}
fn hash_gpu(inout h:u64,let v:VerifiedGpuIdentity){
 scalar(inout h,v.unverified_device_ordinal() as u64);
 let nonce=v.nonce();
 bytes(inout h,nonce[..]);
 let responder=v.responder_nonce();
 bytes(inout h,responder[..]);
 let record=v.measurement_record_sha384();
 bytes(inout h,record[..]);
 let opaque=v.opaque_data_sha384();
 bytes(inout h,opaque[..]);
 let fwid=v.fwid();
 bytes(inout h,fwid[..]);
 let leaf=v.leaf_cert_sha256();
 bytes(inout h,leaf[..]);
 scalar(inout h,v.measurement_block_count() as u64);
}
fn hash_snp(inout h:u64,let v:VerifiedSevSnpIdentity){
 scalar(inout h,verified_snp_version(v) as u64);
 scalar(inout h,verified_snp_guest_svn(v) as u64);
 scalar(inout h,verified_snp_policy(v));
 scalar(inout h,verified_snp_reported_tcb(v));
 let chip=verified_snp_chip_id(v);
 bytes(inout h,chip[..]);
 let measurement=verified_snp_measurement(v);
 bytes(inout h,measurement[..]);
 let data=verified_snp_report_data(v);
 bytes(inout h,data[..]);
}
fn hash_quote(inout h:u64,let v:UnverifiedTdxQuote){
 bytes(inout h,v.tee_tcb_svn[..]);
 bytes(inout h,v.mrseam[..]);
 bytes(inout h,v.mrsignerseam[..]);
 scalar(inout h,v.seam_attributes);
 scalar(inout h,v.td_attributes);
 scalar(inout h,v.xfam);
 bytes(inout h,v.mrtd[..]);
 bytes(inout h,v.mrconfigid[..]);
 bytes(inout h,v.mrowner[..]);
 bytes(inout h,v.mrownerconfig[..]);
 bytes(inout h,v.rtmr0[..]);
 bytes(inout h,v.rtmr1[..]);
 bytes(inout h,v.rtmr2[..]);
 bytes(inout h,v.rtmr3[..]);
 bytes(inout h,v.report_data[..]);
}
fn hash_tdx(inout h:u64,let v:VerifiedTdxIdentity){
 let svn=verified_tdx_tee_tcb_svn(v);
 bytes(inout h,svn[..]);
 let seam=verified_tdx_mrseam(v);
 bytes(inout h,seam[..]);
 let signerseam=verified_tdx_mrsignerseam(v);
 bytes(inout h,signerseam[..]);
 scalar(inout h,verified_tdx_seam_attributes(v));
 scalar(inout h,verified_tdx_td_attributes(v));
 scalar(inout h,verified_tdx_xfam(v));
 let mrtd=verified_tdx_mrtd(v);
 bytes(inout h,mrtd[..]);
 let configid=verified_tdx_mrconfigid(v);
 bytes(inout h,configid[..]);
 let owner=verified_tdx_mrowner(v);
 bytes(inout h,owner[..]);
 let ownerconfig=verified_tdx_mrownerconfig(v);
 bytes(inout h,ownerconfig[..]);
 let r0=verified_tdx_rtmr0(v);
 bytes(inout h,r0[..]);
 let r1=verified_tdx_rtmr1(v);
 bytes(inout h,r1[..]);
 let r2=verified_tdx_rtmr2(v);
 bytes(inout h,r2[..]);
 let r3=verified_tdx_rtmr3(v);
 bytes(inout h,r3[..]);
 let data=verified_tdx_report_data(v);
 bytes(inout h,data[..]);
 let signer=verified_tdx_qe_mrsigner(v);
 bytes(inout h,signer[..]);
 scalar(inout h,verified_tdx_qe_isvsvn(v) as u64);
}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let crl2:Slice[u8],let leaf:Slice[u8],let ca:Slice[u8],let key:Slice[u8],let policy:Slice[u8],inout h:u64)->u32 {
 h=14695981039346656037u64;
 let now=1800000000u64;
 if op==0u32 {
  let parsed=match parse_spdm_measurement_report_v1(leaf){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_spdm(inout h,v);1u32}};
  let trusted=match verify_gpu_evidence_v1(raw,root,crl,crl2,now,policy[0..32],policy[32..80]){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_gpu(inout h,v);2u32}};
  return parsed+trusted;
 }
 if op==1u32 {
  let floor=from_le_bytes_u64([policy[112],policy[113],policy[114],policy[115],policy[116],policy[117],policy[118],policy[119]]);
  let pinned=match verify_sev_snp_report_with_vcek(raw,key,policy[0..64],policy[64..112]){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_snp(inout h,v);1u32}};
  let trusted=match verify_sev_snp_report_with_chain_ex(raw,leaf,ca,root,crl,now,policy[120],policy[0..64],policy[64..112],floor){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_snp(inout h,v);2u32}};
  return pinned+trusted;
 }
 let svn=from_le_bytes_u16([policy[160],policy[161]]);
 let parsed=match parse_tdx_quote_v4(raw){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_quote(inout h,v);1u32}};
 let trusted=match verify_tdx_quote_v4_with_crls(raw,root,crl,crl2,now,policy[0..64],policy[64..112],policy[112..144],svn,policy[144..160]){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_tdx(inout h,v);2u32}};
 parsed+trusted
}"#;

// Native-endian frames are local to this process and its child.
const DRIVER: &str = r#"
#include <stdint.h>
#include <stdio.h>
#define SLICE const uint8_t*,size_t
extern uint32_t probe(uint32_t,SLICE,SLICE,SLICE,SLICE,SLICE,SLICE,SLICE,SLICE,uint64_t*);
#define PART(i) data[i],n[i]
int main(void){
 static uint8_t data[8][65536];
 uint32_t op,n[8];
 while(fread(&op,sizeof op,1,stdin)==1){
  if(fread(n,sizeof n,1,stdin)!=1)return 2;
  for(int i=0;i<8;i++)
   if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
  uint64_t digest=0;
  uint32_t bits=probe(op,PART(0),PART(1),PART(2),PART(3),PART(4),PART(5),PART(6),PART(7),&digest);
  if(printf("%u:%016llx\n",bits,(unsigned long long)digest)<0 || fflush(stdout)==EOF)return 4;
 }
 return ferror(stdin)!=0;
}"#;

struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn pick(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
    /// A byte in `low..=255`.
    fn byte(&mut self, low: u8) -> u8 {
        low + u8::try_from(self.pick(256 - usize::from(low))).unwrap()
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.byte(0))
    }
    fn flip(&mut self, b: &mut [u8]) {
        let i = self.pick(b.len());
        b[i] ^= 1 << self.pick(8);
    }
}
fn seed() -> u64 {
    let seed = env::var("SILEX_SIM_SEED").map_or(0x511e_0210_0000_0113, |v| {
        let s = v.replace('_', "");
        s.strip_prefix("0x")
            .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
            .expect("SILEX_SIM_SEED must be a decimal or 0x-prefixed u64")
    });
    eprintln!("SILEX_SIM_SEED={seed}");
    seed
}

/// Scratch space. A failing test keeps it so the reported replay command works.
struct Lab(PathBuf);
impl Drop for Lab {
    fn drop(&mut self) {
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("m113-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn run(&self, program: &str, args: &[&str], input: &[u8]) -> Bytes {
        let mut child = Command::new(program)
            .current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{program}: {e}"));
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{program} {args:?} {} {} {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }
    fn silexc(&self, args: &[&str]) {
        self.run(env!("CARGO_BIN_EXE_silexc"), args, &[]);
    }
    fn openssl(&self, args: &[&str], input: &[u8]) -> Bytes {
        self.run("openssl", args, input)
    }
    fn probes(&self) {
        fs::write(self.0.join("driver.c"), DRIVER).unwrap();
        fs::write(self.0.join("m.sx"), PROBE).unwrap();
        thread::scope(|s| {
            for mode in MODES {
                s.spawn(move || {
                    let out = format!("out{mode}");
                    self.silexc(&[
                        "build",
                        "m.sx",
                        mode,
                        "--emit=obj",
                        "--no-cache",
                        "--out",
                        &out,
                        "--max-stack-bytes=98304",
                    ]);
                    self.run(
                        "cc",
                        &[
                            "driver.c",
                            &format!("{out}/m.o"),
                            "-o",
                            &format!("probe{mode}"),
                        ],
                        &[],
                    );
                });
            }
        });
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Gpu,
    Snp,
    Tdx,
}
/// One probe call. For GPU evidence, `leaf` is the bare SPDM transcript and
/// `digests` holds the opaque-data SHA-384 and leaf certificate SHA-256.
#[derive(Clone)]
struct Case {
    kind: Kind,
    raw: Bytes,
    root: Bytes,
    crl: Bytes,
    crl2: Bytes,
    leaf: Bytes,
    ca: Bytes,
    key: Bytes,
    policy: Bytes,
    digests: Bytes,
}
#[derive(Clone, Copy, Debug)]
enum Want {
    /// Exactly these status bits.
    Bits(u8),
    /// The verifier returns None. Parsing may go either way.
    Reject,
}
struct Fnv(u64);
impl Fnv {
    fn bytes(&mut self, b: &[u8]) {
        for &v in b {
            self.0 = (self.0 ^ u64::from(v)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    fn num(&mut self, n: usize) {
        self.bytes(&(n as u64).to_le_bytes());
    }
    /// Hash a little-endian field of at most eight bytes as a u64.
    fn le(&mut self, b: &[u8]) {
        self.bytes(b);
        self.bytes(&[0; 8][b.len()..]);
    }
}
impl Case {
    fn frame(&self) -> Bytes {
        let parts = [
            &self.raw,
            &self.root,
            &self.crl,
            &self.crl2,
            &self.leaf,
            &self.ca,
            &self.key,
            &self.policy,
        ];
        let mut out = (self.kind as u32).to_ne_bytes().to_vec();
        for p in parts {
            out.extend(u32::try_from(p.len()).unwrap().to_ne_bytes());
        }
        out.extend(parts.into_iter().flatten());
        out
    }
    /// Recompute the field hash from the input bytes for the reported status.
    /// None means that the input is too short to hold the accepted fields.
    fn model(&self, bits: u8) -> Option<u64> {
        let mut h = Fnv(0xcbf2_9ce4_8422_2325);
        for bit in [1, 2] {
            let some = bits & bit != 0;
            h.num(usize::from(some));
            if some {
                match self.kind {
                    Kind::Gpu => self.gpu_fields(&mut h, bit == 2)?,
                    Kind::Snp => self.snp_fields(&mut h)?,
                    Kind::Tdx => self.tdx_fields(&mut h, bit == 2)?,
                }
            }
        }
        Some(h.0)
    }
    fn gpu_fields(&self, h: &mut Fnv, trusted: bool) -> Option<()> {
        let r = &self.leaf;
        let size = r.get(42..45)?;
        let len = usize::from(size[0]) | usize::from(size[1]) << 8 | usize::from(size[2]) << 16;
        let end = 45 + len;
        let sig = r.len().checked_sub(96)?;
        let mut p = end + 34;
        while r.get(p..p + 2)? != [20, 0] {
            p += 4 + usize::from(u16_at(r.get(p + 2..p + 4)?, 0));
        }
        let fwid = r.get(p + 4..p + 52)?;
        if trusted {
            h.le(self.raw.get(8..12)?);
        }
        h.bytes(r.get(4..36)?);
        h.bytes(r.get(end..end + 32)?);
        if trusted {
            h.bytes(self.policy.get(32..80)?);
            h.bytes(self.digests.get(..48)?);
            h.bytes(fwid);
            h.bytes(self.digests.get(48..)?);
            h.le(r.get(41..42)?);
        } else {
            h.le(r.get(36..37)?);
            h.le(r.get(41..42)?);
            for n in [45, len, end + 34, sig.checked_sub(end + 34)?] {
                h.num(n);
            }
            h.bytes(fwid);
            h.num(sig);
        }
        Some(())
    }
    fn snp_fields(&self, h: &mut Fnv) -> Option<()> {
        for (at, n) in [(0, 4), (4, 4), (8, 8), (384, 8)] {
            h.le(self.raw.get(at..at + n)?);
        }
        for (at, n) in [(416, 64), (144, 48), (80, 64)] {
            h.bytes(self.raw.get(at..at + n)?);
        }
        Some(())
    }
    fn tdx_fields(&self, h: &mut Fnv, trusted: bool) -> Option<()> {
        // Bytes 48..632 are contiguous fields. The three u64s need no padding.
        h.bytes(self.raw.get(48..632)?);
        if trusted {
            h.bytes(self.raw.get(898..930)?);
            h.le(self.raw.get(1028..1030)?);
        }
        Some(())
    }
    /// Set the policy that exactly matches the evidence.
    fn honest(mut self, digest: &[u8]) -> Self {
        let r = &self.raw;
        self.policy = match self.kind {
            Kind::Gpu => [&r[12..44], digest].concat(),
            Kind::Snp => [&r[80..192], &r[384..392], &[u8::from(r[392] == 26)]].concat(),
            Kind::Tdx => [
                &r[568..632],
                &r[184..232],
                &r[898..930],
                &r[48..64],
                &r[1028..1030],
            ]
            .concat(),
        };
        self
    }
    fn with(&self, edit: impl FnOnce(&mut Self)) -> Self {
        let mut c = self.clone();
        edit(&mut c);
        c
    }
    /// Reframe a changed SPDM transcript without changing the certificate chain.
    fn with_report(&self, report: &[u8]) -> Self {
        let pem = &self.raw[52 + self.leaf.len()..];
        self.with(|c| {
            c.raw = envelope(report, pem, &self.raw[8..44]);
            c.leaf = report.to_vec();
        })
    }
    fn with_pem(&self, pem: &[u8]) -> Self {
        self.with(|c| c.raw = envelope(&self.leaf, pem, &self.raw[8..44]))
    }
}
/// `binding` is the ordinal and nonce, exactly as they appear in the header.
fn envelope(report: &[u8], pem: &[u8], binding: &[u8]) -> Bytes {
    let size = |b: &[u8]| u32::try_from(b.len()).unwrap().to_le_bytes();
    [
        b"SXGA\x01\0\0\0",
        binding,
        &size(report),
        &size(pem),
        report,
        pem,
    ]
    .concat()
}

#[derive(Default)]
struct Batch(Vec<(String, Case, Want)>);
impl Batch {
    fn add(&mut self, label: &str, c: Case, want: Want) {
        self.0.push((label.into(), c, want));
    }
    fn some(&mut self, label: &str, c: Case) {
        self.add(label, c, Want::Bits(3));
    }
    /// A policy rejection whose framing or pinned signature remains valid.
    fn none(&mut self, label: &str, c: Case) {
        self.add(label, c, Want::Bits(1));
    }
    fn check(&self, lab: &Lab, seed: u64, lane: &str) {
        // Every failure below reaches this one reporter.
        let report = |case: &str, expected: &str, actual: &str| -> ! {
            panic!(
                "SILEX_SIM_SEED={seed} lane={lane} case={case}\n expected: {expected}\n actual: {actual}"
            )
        };
        let frames: Vec<_> = self.0.iter().map(|(_, c, _)| c.frame()).collect();
        if let Err(e) = fs::write(lab.0.join("cases"), frames.concat()) {
            report("pre-batch", "a saved case file", &e.to_string());
        }
        let results = thread::scope(|s| {
            MODES
                .map(|mode| {
                    s.spawn(move || {
                        let start = Instant::now();
                        let out = fs::File::open(lab.0.join("cases")).and_then(|cases| {
                            Command::new(lab.0.join(format!("probe{mode}")))
                                .stdin(cases)
                                .output()
                        });
                        let n = self.0.len();
                        eprintln!("{lane} {mode}: {n} cases in {:?}", start.elapsed());
                        out
                    })
                })
                .map(|t| t.join().unwrap())
        });
        let outputs = results.map(|out| {
            out.unwrap_or_else(|e| report("pre-batch", "a probe process", &e.to_string()))
        });
        // Invalid UTF-8 becomes U+FFFD, which no valid status line contains.
        let texts = outputs
            .each_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout));
        let lines = texts.each_ref().map(|t| t.lines().collect::<Vec<_>>());
        for (i, (label, c, want)) in self.0.iter().enumerate() {
            let actual = [0, 1].map(|m| lines[m].get(i).copied());
            let fail = |expected: &str| -> ! {
                let file = lab.0.join(format!("case-{i}"));
                let saved = fs::write(&file, &frames[i]);
                report(
                    &format!("{i} ({label}, {:?})", c.kind),
                    expected,
                    &format!(
                        "dev={:?} ({}) release={:?} ({})\n replay: {dir}/probe--dev < {path} && {dir}/probe--release < {path} (saved: {saved:?})",
                        actual[0],
                        outputs[0].status,
                        actual[1],
                        outputs[1].status,
                        dir = lab.0.display(),
                        path = file.display()
                    ),
                )
            };
            let [Some(dev), Some(release)] = actual else {
                fail("a result from both backends without a crash");
            };
            if dev != release {
                fail("identical status and field hash on both backends");
            }
            let Some(bits) = dev
                .split_once(':')
                .and_then(|(bits, _)| bits.parse::<u8>().ok())
            else {
                fail("a `status:hash` line");
            };
            let ok = match want {
                Want::Bits(b) => bits == *b,
                Want::Reject => bits & 2 == 0,
            };
            if !ok || bits > 3 {
                fail(&format!("{want:?}"));
            }
            let Some(hash) = c.model(bits) else {
                fail("a rejection, as the input is too short for the accepted fields");
            };
            let expected = format!("{bits}:{hash:016x}");
            if dev != expected {
                fail(&expected);
            }
        }
        for (mode, (o, l)) in MODES.iter().zip(outputs.iter().zip(&lines)) {
            if !o.status.success() || l.len() != self.0.len() {
                report(
                    &format!("post-batch ({mode})"),
                    &format!("a zero exit after {} results", self.0.len()),
                    &format!(
                        "{} after {} results: {}",
                        o.status,
                        l.len(),
                        String::from_utf8_lossy(&o.stderr)
                    ),
                );
            }
        }
    }
}

// ---- Lane 1 ----

fn hex(s: &str) -> Bytes {
    s.lines()
        .flat_map(|line| line.as_bytes().chunks(2))
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn frozen() -> [Case; 3] {
    let empty = Case {
        kind: Kind::Gpu,
        raw: vec![],
        root: vec![],
        crl: vec![],
        crl2: vec![],
        leaf: vec![],
        ca: vec![],
        key: vec![],
        policy: vec![],
        digests: vec![],
    };
    let digests = hex(GPU_DIGESTS);
    let leaf = hex(GPU_REPORT);
    let gpu = Case {
        raw: envelope(
            &leaf,
            GPU_PEM.as_bytes(),
            &[&[3, 0, 0, 0], &leaf[4..36]].concat(),
        ),
        root: hex(GPU_ROOT),
        crl: hex(GPU_ROOT_CRL),
        crl2: hex(GPU_L1_CRL),
        leaf,
        digests: digests[48..].to_vec(),
        ..empty.clone()
    }
    .honest(&digests[..48]);
    let snp = Case {
        kind: Kind::Snp,
        raw: hex(SNP_REPORT),
        root: hex(SNP_ARK),
        crl: hex(SNP_CRL),
        leaf: hex(SNP_VCEK),
        ca: hex(SNP_ASK),
        key: hex(SNP_KEY),
        ..empty.clone()
    }
    .honest(&[]);
    let tdx = Case {
        kind: Kind::Tdx,
        raw: [&hex(TDX_QUOTE), TDX_PEM.as_bytes()].concat(),
        root: hex(TDX_ROOT),
        crl: hex(TDX_PCK_CRL),
        crl2: hex(TDX_CA_CRL),
        ..empty
    }
    .honest(&[]);
    [gpu, snp, tdx]
}
/// An unsigned transcript with valid framing at the requested total length.
fn structural(r: &mut SplitMix, len: usize) -> Bytes {
    let value = len - 234;
    let mut b = vec![17, 224, 1, 255];
    b.extend(r.array::<32>());
    b.extend([0, 17, 96, 0, 0, 1]);
    b.extend(&(value + 7).to_le_bytes()[..3]);
    b.extend([1, 1]);
    b.extend(u16::try_from(value + 3).unwrap().to_le_bytes());
    b.push(1);
    b.extend(u16::try_from(value).unwrap().to_le_bytes());
    b.extend((0..value).map(|_| r.byte(0)));
    b.extend(r.array::<32>());
    b.extend([52, 0, 20, 0, 48, 0]);
    b.extend(r.array::<48>());
    b.extend(r.array::<96>());
    assert_eq!(
        b.len(),
        len,
        "SILEX_SIM_SEED={} lane=lane1 case=spdm_of_len({len}): generated length mismatch",
        seed()
    );
    b
}
/// Mutate one signed DER object. Every resulting encoding must be rejected.
fn der_edit(r: &mut SplitMix, b: &mut Bytes) {
    match r.pick(5) {
        0 => b.truncate(1 + r.pick(b.len() - 1)),
        1 => b.push(r.byte(0)),
        // A tag or length near the start of the outer structures.
        2 => {
            let i = r.pick(12);
            b[i] ^= r.byte(1);
        }
        _ => r.flip(b),
    }
}
const BEGIN: &str = "-----BEGIN CERTIFICATE-----\n";
const END: &str = "-----END CERTIFICATE-----\n";
fn gpu_mutations(batch: &mut Batch, r: &mut SplitMix, good: &Case) {
    let report = &good.leaf;
    let pem = &good.raw[52 + report.len()..];
    let text = std::str::from_utf8(pem).unwrap();
    let starts: Vec<_> = text.match_indices(BEGIN).map(|m| m.0).collect();
    let ends: Vec<_> = text.match_indices(END).map(|m| m.0).collect();
    assert_eq!(
        (starts.len(), ends.len()),
        (5, 5),
        "SILEX_SIM_SEED={} lane=lane1 case=gpu_mutations(pem_markers): expected 5 PEM blocks",
        seed()
    );
    for i in 0..100 {
        let mut b = report.clone();
        if i < 60 {
            r.flip(&mut b);
            batch.add("SPDM bit", good.with_report(&b), Want::Reject);
        } else {
            let at = r.pick(b.len());
            b[at] ^= r.byte(1);
            batch.add("SPDM byte", good.with_report(&b), Want::Reject);
        }
    }
    for _ in 0..20 {
        let n = 1 + r.pick(report.len() - 1);
        batch.add(
            "SPDM truncated",
            good.with_report(&report[..n]),
            Want::Bits(0),
        );
    }
    for _ in 0..10 {
        let mut b = report.clone();
        b.extend((0..=r.pick(64)).map(|_| r.byte(0)));
        batch.add("SPDM trailing", good.with_report(&b), Want::Bits(0));
    }
    for _ in 0..5 {
        let n = r.pick(good.raw.len());
        batch.none("SXGA truncated", good.with(|c| c.raw.truncate(n)));
        batch.none("SXGA trailing", good.with(|c| c.raw.push(r.byte(0))));
    }
    for _ in 0..5 {
        for (len, ok) in [(233, 0), (234, 1), (8192, 1), (8193, 0)] {
            let mut b = structural(r, len.max(234));
            b.truncate(len);
            batch.add("SPDM boundary", good.with_report(&b), Want::Bits(ok));
        }
    }
    for _ in 0..40 {
        let mut p = pem.to_vec();
        r.flip(&mut p);
        batch.none("PEM bit", good.with_pem(&p));
    }
    for _ in 0..20 {
        // Dropping only the final root is valid, so also cut the L1 issuer.
        batch.none("PEM truncated", good.with_pem(&pem[..r.pick(starts[3])]));
    }
    for i in 0..10 {
        let mut p = pem.to_vec();
        let (at, n) = if i % 2 == 0 {
            (starts[r.pick(5)], BEGIN.len() - 1)
        } else {
            (ends[r.pick(5)], END.len() - 1)
        };
        r.flip(&mut p[at..at + n]);
        batch.none("PEM marker", good.with_pem(&p));
    }
    for i in 0..20 {
        let mut p = pem.to_vec();
        let cert = r.pick(5);
        if i == 0 {
            let crlf = text.replace('\n', "\r\n");
            batch.some("PEM CRLF", good.with_pem(crlf.as_bytes()));
        } else if i < 10 {
            // Whitespace is permitted before each BEGIN marker.
            let gap: Bytes = (0..=r.pick(8)).map(|_| b" \t\r\n"[r.pick(4)]).collect();
            p.splice(starts[cert]..starts[cert], gap);
            batch.some("PEM whitespace", good.with_pem(&p));
        } else {
            let at = starts[cert] + BEGIN.len() + 1 + r.pick(62);
            p.insert(at, b" \t\x0b\0"[r.pick(4)]);
            batch.none("PEM interior whitespace", good.with_pem(&p));
        }
    }
    for _ in 0..10 {
        let mut p = pem.to_vec();
        p[starts[r.pick(5)] + BEGIN.len() + r.pick(64)] = b"=!-_*"[r.pick(5)];
        batch.none("PEM alphabet", good.with_pem(&p));
    }
    for _ in 0..20 {
        batch.none("root CRL DER", good.with(|c| der_edit(r, &mut c.crl)));
        batch.none("L1 CRL DER", good.with(|c| der_edit(r, &mut c.crl2)));
    }
}
fn snp_mutations(batch: &mut Batch, r: &mut SplitMix, good: &Case) {
    let mut change = |label: &str, count, at: usize, n: usize, bits| {
        for _ in 0..count {
            let c = good.with(|c| r.flip(&mut c.raw[at..at + n]));
            batch.add(label, c, Want::Bits(bits));
        }
    };
    change("SNP report bit", 25, 0, 816, 0);
    // These trailing bytes are outside both the signature and the identity.
    change("SNP unsigned tail", 5, 816, 368, 3);
    change("SNP TCB", 12, 384, 8, 0);
    change("SNP chip_id", 8, 416, 64, 0);
    change("SNP CPUID", 6, 392, 3, 0);
    for n in [0, 1, 671, 672, 1183, 1185, 1186, 8192] {
        batch.add(
            "SNP boundary",
            good.with(|c| c.raw.resize(n, 0)),
            Want::Bits(0),
        );
    }
    for _ in 0..2 {
        let n = r.pick(1184);
        batch.add(
            "SNP truncated",
            good.with(|c| c.raw.truncate(n)),
            Want::Bits(0),
        );
    }
    for i in 0..34 {
        let mut c = good.clone();
        let (label, b) = match i {
            0..6 => ("ARK DER", &mut c.root),
            6..14 => ("ASK DER", &mut c.ca),
            14..24 => ("VCEK DER", &mut c.leaf),
            _ => ("ASK CRL DER", &mut c.crl),
        };
        der_edit(r, b);
        batch.none(label, c);
    }
}
fn tdx_mutations(batch: &mut Batch, r: &mut SplitMix, good: &Case) {
    for i in 0..45 {
        let mut c = good.clone();
        if i < 30 {
            r.flip(&mut c.raw);
        } else {
            let at = r.pick(1229);
            c.raw[at] ^= r.byte(1);
        }
        batch.add("TDX quote", c, Want::Reject);
    }
    for n in [0, 1, 635, 636, 1226, 1227, 24576, 24577] {
        batch.add(
            "TDX boundary",
            good.with(|c| c.raw.resize(n, 0)),
            Want::Bits(0),
        );
    }
    for i in 0..10 {
        let mut c = good.clone();
        if i < 5 {
            c.raw.truncate(r.pick(good.raw.len()));
        } else {
            c.raw.extend((0..=r.pick(64)).map(|_| r.byte(0)));
        }
        batch.add("TDX length", c, Want::Bits(0));
    }
    for i in 0..37 {
        let mut c = good.clone();
        let label = match i {
            0..12 => {
                // Substitute a different valid character to change only the DER.
                let at = loop {
                    let at = 1229 + r.pick(good.raw.len() - 1229);
                    let line = good.raw[..at].iter().rposition(|&b| b == b'\n').unwrap();
                    if good.raw[at].is_ascii_alphanumeric() && good.raw[line + 1] != b'-' {
                        break at;
                    }
                };
                c.raw[at] = if c.raw[at] == b'A' { b'B' } else { b'A' };
                "PCK chain DER"
            }
            12..17 => {
                der_edit(r, &mut c.root);
                "Intel root DER"
            }
            17..27 => {
                der_edit(r, &mut c.crl);
                "PCK CRL DER"
            }
            _ => {
                der_edit(r, &mut c.crl2);
                "intermediate CRL DER"
            }
        };
        batch.none(label, c);
    }
}
fn lane1(lab: &Lab, seed: u64) {
    let lane = "1-mutation-parity";
    let context = format!("SILEX_SIM_SEED={seed} lane={lane} case=pre-batch: case count");
    let mut r = SplitMix(seed);
    let bases = frozen();
    let mut batch = Batch::default();
    for c in &bases {
        batch.some("valid base", c.clone());
    }
    gpu_mutations(&mut batch, &mut r, &bases[0]);
    assert_eq!(batch.0.len(), 3 + 300, "{context}");
    snp_mutations(&mut batch, &mut r, &bases[1]);
    assert_eq!(batch.0.len(), 3 + 400, "{context}");
    tdx_mutations(&mut batch, &mut r, &bases[2]);
    assert_eq!(batch.0.len(), 3 + 500, "{context}");
    batch.check(lab, seed, lane);
}

// ---- Lane 2 ----

// Build signed DER directly, as OpenSSL normalizes the extensions under test.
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
fn int(n: u8) -> Bytes {
    if n < 128 {
        der(2, &[n])
    } else {
        der(2, &[0, n])
    }
}
/// A positive INTEGER with the 21 content octets used by Intel PCK serials.
fn serial(r: &mut SplitMix) -> Bytes {
    let mut v = [0; 21];
    v[1..].copy_from_slice(&r.array::<20>());
    v[1] |= 128;
    der(2, &v)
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
fn ca_ext(path: u8) -> [Bytes; 2] {
    [
        ext(&[85, 29, 19], true, &seq(&[der(1, &[255]), int(path)])),
        ext(&[85, 29, 15], true, &der(3, &[1, 6])),
    ]
}
#[derive(Clone, Copy, PartialEq)]
enum Alg {
    P256,
    P384,
    Pss,
}
impl Alg {
    fn der(self) -> Bytes {
        let ecdsa = |n| seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, n])]);
        match self {
            Self::P256 => ecdsa(2),
            Self::P384 => ecdsa(3),
            Self::Pss => {
                let hash = seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), der(5, &[])]);
                let mgf = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 8]), hash.clone()]);
                let params = seq(&[
                    der(160, &hash),
                    der(161, &mgf),
                    der(162, &int(48)),
                    der(163, &int(1)),
                ]);
                seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 10]), params])
            }
        }
    }
}
/// A named signer. The name is both its key file and its distinguished name.
struct Signer {
    name: &'static str,
    alg: Alg,
    spki: Bytes,
}
impl Lab {
    fn rsa(&self, name: &'static str) -> Signer {
        let args = ["genpkey", "-algorithm", "RSA", "-pkeyopt"];
        self.openssl(
            &[&args[..], &["rsa_keygen_bits:4096", "-out", name]].concat(),
            &[],
        );
        self.signer(name, Alg::Pss)
    }
    /// Derive an EC key from the seed through a SEC 1 private-key encoding.
    fn ec(&self, r: &mut SplitMix, name: &'static str, alg: Alg) -> Signer {
        let mut scalar = r.array::<48>();
        scalar[0] = 1 + (scalar[0] & 63); // Stay in 1..n for both curves.
        let (size, curve) = if alg == Alg::P256 {
            (32, &[42, 134, 72, 206, 61, 3, 1, 7][..])
        } else {
            (48, &[43, 129, 4, 0, 34][..])
        };
        let key = seq(&[int(1), der(4, &scalar[..size]), der(160, &oid(curve))]);
        self.openssl(&["pkey", "-inform", "DER", "-out", name], &key);
        self.signer(name, alg)
    }
    fn signer(&self, name: &'static str, alg: Alg) -> Signer {
        let spki = self.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[]);
        Signer { name, alg, spki }
    }
    fn sign(&self, key: &Signer, msg: &[u8]) -> Bytes {
        let hash = if key.alg == Alg::P256 {
            "-sha256"
        } else {
            "-sha384"
        };
        let mut args = vec!["dgst", hash, "-sign", key.name];
        if key.alg == Alg::Pss {
            args.extend(["-sigopt", "rsa_padding_mode:pss"]);
            args.extend(["-sigopt", "rsa_pss_saltlen:48"]);
        }
        self.openssl(&args, msg)
    }
    /// Raw big-endian `r || s`, each padded to the curve width.
    fn scalars(&self, key: &Signer, msg: &[u8]) -> Bytes {
        let width = if key.alg == Alg::P256 { 32 } else { 48 };
        let sig = self.sign(key, msg);
        let mut out = Vec::new();
        let mut p = 2;
        for i in 1..=2 {
            assert_eq!(sig[p], 2);
            let end = p + 2 + usize::from(sig[p + 1]);
            let digits = &sig[(p + 2).max(end.saturating_sub(width))..end];
            out.resize(i * width - digits.len(), 0);
            out.extend(digits);
            p = end;
        }
        assert_eq!(p, sig.len());
        out
    }
    fn signed(&self, key: &Signer, tbs: Bytes) -> Bytes {
        let mut sig = vec![0];
        sig.extend(self.sign(key, &tbs));
        seq(&[tbs, key.alg.der(), der(3, &sig)])
    }
    fn cert(
        &self,
        issuer: &Signer,
        subject: &Signer,
        number: &[u8],
        extensions: &[Bytes],
    ) -> Bytes {
        let tbs = seq(&[
            der(160, &int(2)),
            number.to_vec(),
            issuer.alg.der(),
            dn(issuer.name),
            seq(&[der(23, b"240101000000Z"), der(23, b"340101000000Z")]),
            dn(subject.name),
            subject.spki.clone(),
            der(163, &seq(extensions)),
        ]);
        self.signed(issuer, tbs)
    }
    /// A current CRL that revokes `number`, optionally with one policy extension.
    fn crl(&self, issuer: &Signer, number: &[u8], extension: Option<Bytes>) -> Bytes {
        let date = der(23, b"250101000000Z");
        let mut extensions = vec![ext(&[85, 29, 20], false, &int(5))];
        extensions.extend(extension);
        let tbs = seq(&[
            int(1),
            issuer.alg.der(),
            dn(issuer.name),
            date.clone(),
            der(23, b"320101000000Z"),
            seq(&[seq(&[number.to_vec(), date])]),
            der(160, &seq(&extensions)),
        ]);
        self.signed(issuer, tbs)
    }
    /// Signed CRLs that differ from an accepted CRL in one respect.
    fn bad_crls(
        &self,
        r: &mut SplitMix,
        issuer: &Signer,
        target: &[u8],
    ) -> [(&'static str, Bytes); 5] {
        let other = serial(r);
        let delta = ext(&[85, 29, 27], false, &int(r.byte(1)));
        // onlyContainsUserCerts, onlyContainsCACerts or indirectCRL.
        let scope = der([129, 130, 132][r.pick(3)], &[255]);
        let idp = ext(&[85, 29, 28], false, &seq(std::slice::from_ref(&scope)));
        // RFC 5280 form: critical, with a delta base below CRL number 5.
        let critical_delta = ext(&[85, 29, 27], true, &int(4));
        let critical_idp = ext(&[85, 29, 28], true, &seq(&[scope]));
        [
            ("delta", self.crl(issuer, &other, Some(delta))),
            ("IDP", self.crl(issuer, &other, Some(idp))),
            (
                "critical delta",
                self.crl(issuer, &other, Some(critical_delta)),
            ),
            ("critical IDP", self.crl(issuer, &other, Some(critical_idp))),
            ("revoked", self.crl(issuer, target, None)),
        ]
    }
    fn pem(&self, cert: &[u8]) -> Bytes {
        let body = self.openssl(&["base64"], cert);
        [BEGIN.as_bytes(), &body, END.as_bytes()].concat()
    }
    fn digest(&self, hash: &str, msg: &[u8]) -> Bytes {
        self.openssl(&["dgst", hash, "-binary"], msg)
    }
}

struct Hopper {
    /// Root, L1, L2, L3, leaf, then an unrelated key.
    keys: [Signer; 6],
}
impl Hopper {
    fn leaf(&self, lab: &Lab, number: &[u8], fwid: &[u8], bound: &Signer) -> Bytes {
        let hash = oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]);
        let binding = seq(&[int(1), bound.spki.clone(), seq(&[hash, der(4, fwid)])]);
        let extensions = [
            ext(&[85, 29, 15], true, &der(3, &[7, 128])),
            ext(&[103, 129, 5, 5, 4, 1], false, &binding),
        ];
        lab.cert(&self.keys[3], &self.keys[4], number, &extensions)
    }
    fn report(&self, lab: &Lab, nonces: &[u8; 64], record: &[u8], fwid: &[u8]) -> Bytes {
        let mut b = [&[17, 224, 1, 255], &nonces[..32], &[3, 17, 96, 0, 3, 2]].concat();
        b.extend(&record.len().to_le_bytes()[..3]);
        b.extend(record);
        b.extend(&nonces[32..]);
        b.extend([57, 0]);
        b.extend([&[7, 0, 1, 0, 12, 20, 0, 48, 0], fwid].concat());
        let sig = lab.scalars(&self.keys[4], &b);
        b.extend(sig);
        b
    }
}
fn gpu_policies(lab: &Lab, r: &mut SplitMix, h: &Hopper, batch: &mut Batch) {
    let [root, l1, l2, l3, _, other] = &h.keys;
    let numbers: [Bytes; 5] = std::array::from_fn(|_| serial(r));
    let fwid = r.array::<48>();
    let nonces = r.array::<64>();
    let record = [
        &[1, 1, 7, 0, 1, 4, 0],
        &r.array::<4>()[..],
        &[254, 1, 3, 0, 128, 0, 0],
    ]
    .concat();
    let root_der = lab.cert(root, root, &numbers[0], &ca_ext(4));
    let cas = [
        lab.pem(&lab.cert(l2, l3, &numbers[3], &ca_ext(0))),
        lab.pem(&lab.cert(l1, l2, &numbers[2], &ca_ext(1))),
        lab.pem(&lab.cert(root, l1, &numbers[1], &ca_ext(2))),
        lab.pem(&root_der),
    ]
    .concat();
    let leaf_der = h.leaf(lab, &numbers[4], &fwid, l3);
    let ordinal = r.array::<4>();
    let build = |leaf_der: &[u8], nonces: &[u8; 64], fwid: &[u8; 48]| {
        let report = h.report(lab, nonces, &record, fwid);
        let opaque = &report[45 + record.len() + 34..report.len() - 96];
        Case {
            kind: Kind::Gpu,
            raw: envelope(
                &report,
                &[&lab.pem(leaf_der)[..], &cas].concat(),
                &[&ordinal, &nonces[..32]].concat(),
            ),
            root: root_der.clone(),
            crl: vec![],
            crl2: vec![],
            digests: [
                lab.digest("-sha384", opaque),
                lab.digest("-sha256", leaf_der),
            ]
            .concat(),
            leaf: report,
            ca: vec![],
            key: vec![],
            policy: vec![],
        }
        .honest(&lab.digest("-sha384", &record))
    };
    let mut good = build(&leaf_der, &nonces, &fwid);
    batch.some("Hopper without CRLs", good.clone());
    good.crl = lab.crl(root, &serial(r), None);
    good.crl2 = lab.crl(l1, &serial(r), None);
    batch.some("Hopper", good.clone());
    let crls = |mut c: Case| {
        c.crl.clone_from(&good.crl);
        c.crl2.clone_from(&good.crl2);
        c
    };

    let mut changed = fwid;
    r.flip(&mut changed);
    batch.none(
        "signed FWID mismatch",
        crls(build(&leaf_der, &nonces, &changed)),
    );
    let matching = h.leaf(lab, &numbers[4], &changed, l3);
    batch.some("matching FWID", crls(build(&matching, &nonces, &changed)));
    let unbound = h.leaf(lab, &numbers[4], &fwid, other);
    batch.none("leaf SPKI mismatch", crls(build(&unbound, &nonces, &fwid)));

    let mut wrong = nonces;
    r.flip(&mut wrong[..32]);
    let fresh = crls(build(&leaf_der, &wrong, &fwid));
    batch.some("other nonce, matching policy", fresh.clone());
    let report = fresh.leaf.clone();
    batch.none("signed SPDM nonce", good.with_report(&report));
    batch.none(
        "SXGA nonce",
        good.with(|c| c.raw[12..44].copy_from_slice(&wrong[..32])),
    );
    batch.none(
        "expected nonce",
        good.with(|c| c.policy[..32].copy_from_slice(&wrong[..32])),
    );
    batch.none(
        "expected measurement",
        good.with(|c| r.flip(&mut c.policy[32..])),
    );

    batch.none(
        "swapped CRLs",
        good.with(|c| std::mem::swap(&mut c.crl, &mut c.crl2)),
    );
    batch.none("duplicate root CRL", good.with(|c| c.crl2 = c.crl.clone()));
    batch.none("duplicate L1 CRL", good.with(|c| c.crl = c.crl2.clone()));
    // Replace one slot with a fresh CRL from the other slot's issuer.
    let list = lab.crl(l1, &serial(r), None);
    batch.none("root CRL slot, L1 issuer", good.with(|c| c.crl = list));
    let list = lab.crl(root, &serial(r), None);
    batch.none("L1 CRL slot, root issuer", good.with(|c| c.crl2 = list));
    for (case, list) in lab.bad_crls(r, root, &numbers[1]) {
        batch.none(&format!("root CRL {case}"), good.with(|c| c.crl = list));
    }
    for (case, list) in lab.bad_crls(r, l1, &numbers[2]) {
        batch.none(&format!("L1 CRL {case}"), good.with(|c| c.crl2 = list));
    }
}

struct Amd {
    ark: Signer,
    ask: Signer,
    vcek: Signer,
    root: Bytes,
    ca: Bytes,
    ask_serial: Bytes,
}
#[derive(Clone)]
struct Snp {
    turin: bool,
    tcb: [u8; 8],
    chip: [u8; 64],
    data: [u8; 64],
    measurement: [u8; 48],
    svn: u8,
}
/// Component name, VCEK extension suffix and byte in the reported TCB.
type Spl = (&'static str, u8, usize);
const TURIN_TCB: [Spl; 5] = [
    ("fmc", 9, 0),
    ("bl", 1, 1),
    ("tee", 2, 2),
    ("snp", 3, 3),
    ("ucode", 8, 7),
];
const MILAN_TCB: [Spl; 4] = [("bl", 1, 0), ("tee", 2, 1), ("snp", 3, 6), ("ucode", 8, 7)];
impl Snp {
    fn new(r: &mut SplitMix, turin: bool) -> Self {
        let mut s = Self {
            turin,
            tcb: [0; 8],
            chip: r.array(),
            data: r.array(),
            measurement: r.array(),
            svn: r.byte(0),
        };
        for &(_, _, at) in s.components() {
            s.tcb[at] = r.byte(1);
        }
        if turin {
            s.chip[8..].fill(0);
        }
        s
    }
    fn components(&self) -> &'static [Spl] {
        if self.turin { &TURIN_TCB } else { &MILAN_TCB }
    }
}
impl Amd {
    fn vcek(&self, lab: &Lab, s: &Snp) -> Bytes {
        let field = |suffix: &[u8], v: &[u8]| {
            let id = [&[43, 6, 1, 4, 1, 156, 120, 1], suffix].concat();
            ext(&id, false, v)
        };
        let chip = &s.chip[..if s.turin { 8 } else { 64 }];
        let mut fields = vec![field(&[1], &int(u8::from(s.turin))), field(&[4], chip)];
        for &(_, id, at) in s.components() {
            fields.push(field(&[3, id], &int(s.tcb[at])));
        }
        lab.cert(&self.ask, &self.vcek, &int(0), &fields)
    }
    fn case(&self, lab: &Lab, s: &Snp) -> Case {
        let mut b = vec![0; 1184];
        b[0] = 3;
        b[4] = s.svn;
        b[8] = 1;
        b[52] = 1;
        b[80..144].copy_from_slice(&s.data);
        b[144..192].copy_from_slice(&s.measurement);
        b[384..392].copy_from_slice(&s.tcb);
        b[392] = if s.turin { 26 } else { 25 };
        b[393] = 1;
        b[416..480].copy_from_slice(&s.chip);
        let mut sig = lab.scalars(&self.vcek, &b[..672]);
        sig[..48].reverse();
        sig[48..].reverse();
        b[672..720].copy_from_slice(&sig[..48]);
        b[744..792].copy_from_slice(&sig[48..]);
        let spki = &self.vcek.spki;
        Case {
            kind: Kind::Snp,
            raw: b,
            root: self.root.clone(),
            crl: vec![],
            crl2: vec![],
            leaf: self.vcek(lab, s),
            ca: self.ca.clone(),
            key: spki[spki.len() - 97..].to_vec(),
            policy: vec![],
            digests: vec![],
        }
        .honest(&[])
    }
}
fn snp_policies(lab: &Lab, r: &mut SplitMix, amd: &Amd, batch: &mut Batch) {
    let list = lab.crl(&amd.ark, &serial(r), None);
    let spec = Snp::new(r, true);
    let mut good = amd.case(lab, &spec);
    batch.some("Turin without CRL", good.clone());
    good.crl.clone_from(&list);
    batch.some("Turin", good.clone());
    let mut milan = amd.case(lab, &Snp::new(r, false));
    milan.crl.clone_from(&list);
    batch.some("Milan", milan.clone());

    for &(name, _, at) in spec.components() {
        // Reissue the VCEK and report below an unchanged floor.
        let mut old = spec.clone();
        old.tcb[at] = u8::try_from(r.pick(usize::from(spec.tcb[at]))).unwrap();
        let mut c = amd.case(lab, &old);
        c.crl.clone_from(&list);
        batch.some(&format!("Turin {name} at its own floor"), c.clone());
        c.policy.clone_from(&good.policy);
        batch.none(&format!("Turin {name} rollback"), c);
    }
    // Lower one component while the most significant one rises. The packed TCB
    // then exceeds the floor, so only a comparison by component rejects it.
    let (&(_, _, top), lower) = spec.components().split_last().unwrap();
    let mut floor = spec.tcb;
    floor[top] = floor[top].min(254);
    for &(name, _, at) in lower {
        let mut mixed = spec.clone();
        mixed.tcb[at] = u8::try_from(r.pick(usize::from(floor[at]))).unwrap();
        mixed.tcb[top] = r.byte(floor[top] + 1);
        assert!(mixed.tcb[at] < floor[at] && mixed.tcb[top] > floor[top]);
        assert!(u64::from_le_bytes(mixed.tcb) > u64::from_le_bytes(floor));
        let mut c = amd.case(lab, &mixed);
        c.crl.clone_from(&list);
        batch.some(
            &format!("Turin {name} below, ucode above, at its own floor"),
            c.clone(),
        );
        c.policy[112..120].copy_from_slice(&floor);
        batch.none(&format!("Turin {name} rollback under newer ucode"), c);
    }
    batch.none("MILAN_GENOA on Turin", good.with(|c| c.policy[120] = 0));
    batch.none("TURIN on Milan", milan.with(|c| c.policy[120] = 1));
    batch.none("unknown generation 2", milan.with(|c| c.policy[120] = 2));

    let mut tail = spec.clone();
    tail.chip[8 + r.pick(56)] = r.byte(1);
    let mut c = amd.case(lab, &tail);
    c.crl.clone_from(&list);
    assert_eq!(tail.chip[..8], spec.chip[..8]);
    batch.none("signed nonzero chip_id tail", c);
    for (case, list) in lab.bad_crls(r, &amd.ark, &amd.ask_serial) {
        batch.none(&format!("ASK CRL {case}"), good.with(|c| c.crl = list));
    }
}

struct Intel {
    /// Root, platform CA, PCK, then the quote attestation key.
    keys: [Signer; 4],
}
struct Quote {
    data: [u8; 64],
    mrtd: [u8; 48],
    signer: [u8; 32],
    svn: u16,
    rtmrs: [u8; 192],
    auth: [u8; 3],
}
impl Intel {
    fn quote(&self, lab: &Lab, pem: &[u8], s: &Quote) -> Bytes {
        let [_, _, pck, key] = &self.keys;
        let mut q = vec![0; 1229];
        q[..8].copy_from_slice(&[4, 0, 2, 0, 129, 0, 0, 0]);
        q[48..64].fill(3);
        q[169] = 1;
        q[176] = 3;
        q[184..232].copy_from_slice(&s.mrtd);
        q[376..568].copy_from_slice(&s.rtmrs);
        q[568..632].copy_from_slice(&s.data);
        q[700..764].copy_from_slice(&key.spki[key.spki.len() - 64..]);
        q[764] = 6;
        q[898..930].copy_from_slice(&s.signer);
        q[1026] = 2;
        q[1028..1030].copy_from_slice(&s.svn.to_le_bytes());
        q[1218] = 3;
        q[1220..1223].copy_from_slice(&s.auth);
        q[1223] = 5;
        let digest = lab.digest("-sha256", &[&q[700..764], &s.auth].concat());
        q[1090..1122].copy_from_slice(&digest);
        let sig = lab.scalars(key, &q[..632]);
        q[636..700].copy_from_slice(&sig);
        let sig = lab.scalars(pck, &q[770..1154]);
        q[1154..1218].copy_from_slice(&sig);
        q.extend(pem);
        let n = u32::try_from(q.len()).unwrap();
        for (at, base) in [(632, 636), (766, 770), (1225, 1229)] {
            q[at..at + 4].copy_from_slice(&(n - base).to_le_bytes());
        }
        q
    }
}
fn tdx_policies(lab: &Lab, r: &mut SplitMix, intel: &Intel, batch: &mut Batch) {
    let [root, platform, pck, _] = &intel.keys;
    let [ca_serial, leaf_serial] = [serial(r), serial(r)];
    let id = [42, 134, 72, 134, 248, 77, 1, 13, 1];
    let sgx = seq(&[seq(&[
        oid(&[&id[..], &[1]].concat()),
        der(4, &r.array::<16>()),
    ])]);
    let extensions = [
        ext(&[85, 29, 15], true, &der(3, &[7, 128])),
        ext(&id, false, &sgx),
    ];
    let pem = [
        lab.pem(&lab.cert(platform, pck, &leaf_serial, &extensions)),
        lab.pem(&lab.cert(root, platform, &ca_serial, &ca_ext(0))),
    ]
    .concat();
    let mut spec = Quote {
        data: r.array(),
        mrtd: r.array(),
        signer: r.array(),
        svn: 1 + u16::from(r.byte(0)),
        rtmrs: r.array(),
        auth: r.array(),
    };
    let good = Case {
        kind: Kind::Tdx,
        raw: intel.quote(lab, &pem, &spec),
        root: lab.cert(root, root, &serial(r), &ca_ext(1)),
        crl: lab.crl(platform, &serial(r), None),
        crl2: lab.crl(root, &serial(r), None),
        leaf: vec![],
        ca: vec![],
        key: vec![],
        policy: vec![],
        digests: vec![],
    }
    .honest(&[]);
    batch.some("TDX", good.clone());

    let mut resigned = |label: &str, spec: &Quote| {
        let c = good.with(|c| c.raw = intel.quote(lab, &pem, spec));
        batch.none(label, c.clone());
        batch.some(&format!("{label}, matching policy"), c.honest(&[]));
    };
    let signer = spec.signer;
    r.flip(&mut spec.signer);
    resigned("signed QE MRSIGNER", &spec);
    spec.signer = signer;
    spec.svn = u16::try_from(r.pick(usize::from(spec.svn))).unwrap();
    resigned("signed QE SVN", &spec);

    batch.none(
        "swapped CRLs",
        good.with(|c| std::mem::swap(&mut c.crl, &mut c.crl2)),
    );
    batch.none("duplicate PCK CRL", good.with(|c| c.crl2 = c.crl.clone()));
    batch.none(
        "duplicate intermediate CRL",
        good.with(|c| c.crl = c.crl2.clone()),
    );
    batch.none("empty PCK CRL", good.with(|c| c.crl.clear()));
    batch.none("empty intermediate CRL", good.with(|c| c.crl2.clear()));
    // Replace one slot with a fresh CRL from the other slot's issuer.
    let list = lab.crl(root, &serial(r), None);
    batch.none("PCK CRL slot, root issuer", good.with(|c| c.crl = list));
    let list = lab.crl(platform, &serial(r), None);
    batch.none(
        "intermediate CRL slot, platform issuer",
        good.with(|c| c.crl2 = list),
    );
    for (case, list) in lab.bad_crls(r, platform, &leaf_serial) {
        batch.none(&format!("PCK CRL {case}"), good.with(|c| c.crl = list));
    }
    for (case, list) in lab.bad_crls(r, root, &ca_serial) {
        batch.none(
            &format!("intermediate CRL {case}"),
            good.with(|c| c.crl2 = list),
        );
    }
}
fn lane2(lab: &Lab, seed: u64, [ark, ask]: [Signer; 2]) {
    let mut r = SplitMix(seed ^ 0x6c61_6e65_3200_0000);
    let names = [
        "gpu-root",
        "gpu-l1",
        "gpu-l2",
        "gpu-l3",
        "gpu-leaf",
        "gpu-other",
    ];
    let hopper = Hopper {
        keys: names.map(|n| lab.ec(&mut r, n, Alg::P384)),
    };
    let ask_serial = serial(&mut r);
    let amd = Amd {
        root: lab.cert(&ark, &ark, &serial(&mut r), &ca_ext(1)),
        ca: lab.cert(&ark, &ask, &ask_serial, &ca_ext(0)),
        vcek: lab.ec(&mut r, "vcek", Alg::P384),
        ark,
        ask,
        ask_serial,
    };
    let names = ["tdx-root", "tdx-platform", "tdx-pck", "tdx-quote"];
    let intel = Intel {
        keys: names.map(|n| lab.ec(&mut r, n, Alg::P256)),
    };
    let mut batch = Batch::default();
    for _ in 0..2 {
        gpu_policies(lab, &mut r, &hopper, &mut batch);
        snp_policies(lab, &mut r, &amd, &mut batch);
        tdx_policies(lab, &mut r, &intel, &mut batch);
    }
    batch.check(lab, seed, "2-signed-policy");
}

#[test]
fn evidence() {
    let start = Instant::now();
    let seed = seed();
    let lab = Lab::new("evidence");
    let signers = thread::scope(|s| {
        let keys = ["ark", "ask"].map(|name| {
            let lab = &lab;
            s.spawn(move || lab.rsa(name))
        });
        lab.probes();
        keys.map(|k| k.join().unwrap())
    });
    eprintln!("probes and RSA keys in {:?}", start.elapsed());
    lane1(&lab, seed);
    lane2(&lab, seed, signers);
    eprintln!("lanes 1 and 2 in {:?}", start.elapsed());
}

// ---- Lane 3 ----

const PAGE: u64 = 4096;
const BASE: u64 = 0x0010_0000;
const LIMIT: u64 = 0x0100_0000;
const C_BIT: u64 = 1 << 51;
const NX: u64 = 1 << 63;
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
/// IEEE CRC-32 by table, unlike the writer's bit loop.
fn crc32(b: &[u8]) -> u32 {
    let table: [u32; 256] = std::array::from_fn(|i| {
        (0..8).fold(u32::try_from(i).unwrap(), |r, _| {
            (r >> 1) ^ (0xedb8_8320 * (r & 1))
        })
    });
    !b.iter().fold(u32::MAX, |r, &v| {
        (r >> 8) ^ table[((r ^ u32::from(v)) & 255) as usize]
    })
}

/// Page data type and optional file contents, keyed by guest-physical address.
type Pages<'a> = BTreeMap<u64, (u16, Option<&'a [u8]>)>;
fn read_igvm(b: &[u8]) -> (Pages<'_>, &[u8]) {
    let header = [0, 4, 8].map(|o| u32_at(b, o));
    assert_eq!(
        header,
        [0x4d56_4749, 1, 24],
        "magic, version, header offset"
    );
    assert_eq!(u32_at(b, 16) as usize, b.len(), "total file size");
    let end = 24 + u32_at(b, 12) as usize;
    assert_eq!(end % 8, 0);
    let mut headers = b[..end].to_vec();
    headers[20..24].fill(0);
    assert_eq!(crc32(&headers), u32_at(b, 20), "header CRC-32");
    // SEV-SNP platform, compatibility mask 1, highest VTL 0, version 1.
    assert_eq!([24, 28].map(|o| u32_at(b, o)), [0x0001, 16]);
    assert_eq!(
        b[32..48],
        [1, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        "platform"
    );
    assert_eq!([48, 52].map(|o| u32_at(b, o)), [0x0101, 16]);
    assert_eq!([56, 64].map(|o| u64_at(b, o)), [0x0003_0000, 1], "policy");

    let mut pages = Pages::new();
    let mut files = BTreeSet::new();
    let mut context = None;
    let mut pos = 72;
    while pos < end {
        let kind = u32_at(b, pos);
        let len = u32_at(b, pos + 4) as usize;
        let body = &b[pos + 8..pos + 8 + len];
        let gpa = u64_at(body, 0);
        assert_eq!(u32_at(body, 8), 1, "compatibility mask");
        let at = u32_at(body, 12) as usize;
        let data = (at != 0).then(|| {
            assert!(
                at >= end && at.is_multiple_of(4096) && files.insert(at),
                "{at:#x}"
            );
            &b[at..at + 4096]
        });
        match kind {
            0x0302 => {
                assert_eq!(len, 24, "PAGE_DATA length");
                assert!(
                    gpa.is_multiple_of(PAGE) && (BASE..LIMIT).contains(&gpa),
                    "{gpa:#x}"
                );
                assert_eq!((u32_at(body, 16), u16_at(body, 22)), (0, 0));
                let data_type = u16_at(body, 20);
                assert!(data_type == 0 || (data_type <= 2 && data.is_none()));
                let old = pages.insert(gpa, (data_type, data));
                assert!(old.is_none(), "duplicate page {gpa:#x}");
            }
            0x0304 => {
                assert_eq!(len, 20, "VP_CONTEXT length");
                assert_eq!(gpa, 0xffff_ffff_f000, "VMSA address");
                assert_eq!(u32_at(body, 16), 0, "VP index and reserved");
                assert!(context.replace(data.unwrap()).is_none());
            }
            _ => panic!("unexpected directive {kind:#x}"),
        }
        let next = pos + 8 + len.next_multiple_of(8);
        assert!(b[pos + 8 + len..next].iter().all(|&v| v == 0), "padding");
        pos = next;
    }
    assert_eq!(pos, end);
    let expected = (end.next_multiple_of(4096)..b.len()).step_by(4096);
    assert!(files.into_iter().eq(expected), "unreferenced file page");
    (pages, context.expect("one VP_CONTEXT"))
}
/// Compare the whole VMSA, so every byte without a listed value must be zero.
fn check_vmsa(vmsa: &[u8], cr3: u64, idt: u64, top: u64) {
    // PE, MP, ET, NE, WP and PG.
    let cr0 = [0, 1, 4, 5, 16, 31]
        .iter()
        .fold(0, |v, bit| v | 1u64 << bit);
    assert_eq!(cr0, 0x8001_0033);
    assert_eq!(u64_at(vmsa, 0x158), cr0, "CR0");
    assert_eq!(u64_at(vmsa, 0x3b0), 0x0001, "SEV_FEATURES");
    let mut expected = [0; 4096];
    let data = 0xffff_ffff_0093_0010;
    for (at, value) in [
        (0x00, data),                  // ES
        (0x10, 0xffff_ffff_029b_0008), // CS
        (0x20, data),                  // SS
        (0x30, data),                  // DS
        (0x40, data),                  // FS
        (0x50, data),                  // GS
        (0x60, 23 << 32),              // GDT limit
        (0x68, idt + 512),
        (0x80, 511 << 32), // IDT limit
        (0x88, idt),
        (0xd0, 0x1d00),  // EFER
        (0x148, 0x0660), // CR4
        (0x150, cr3),
        (0x158, cr0),
        (0x160, 0x0400),                // DR7
        (0x168, 0xffff_0ff0),           // DR6
        (0x170, 2),                     // RFLAGS
        (0x178, BASE),                  // RIP
        (0x1d8, top),                   // RSP
        (0x268, 0x0007_0406_0007_0406), // PAT
        (0x3b0, 1),                     // SEV_FEATURES
        (0x3e8, 1),                     // XCR0
        (0x408, 0x1f80),                // MXCSR
        (0x410, 0x037f),                // x87 control word
    ] {
        expected[at..at + 8].copy_from_slice(&u64::to_le_bytes(value));
    }
    assert_eq!(vmsa.len(), expected.len());
    for (at, (actual, want)) in vmsa.iter().zip(&expected).enumerate() {
        assert_eq!(actual, want, "VMSA byte {at:#x}");
    }
}
fn walk(
    pages: &Pages,
    table: u64,
    shift: u32,
    prefix: u64,
    tables: &mut BTreeSet<u64>,
    leaves: &mut BTreeMap<u64, u64>,
) {
    assert!(tables.insert(table), "shared page table {table:#x}");
    for (i, entry) in pages[&table].1.unwrap().chunks_exact(8).enumerate() {
        let raw = u64_at(entry, 0);
        if raw == 0 {
            continue;
        }
        assert_eq!(raw & (C_BIT | 1), C_BIT | 1, "C-bit at shift {shift}");
        let va = prefix | (i as u64) << shift;
        let addr = raw & 0x0007_ffff_ffff_f000;
        if shift == 12 {
            assert_eq!(addr, va, "identity map");
            leaves.insert(va, raw & !addr);
        } else {
            assert_eq!(raw, addr | C_BIT | 3, "table entry");
            walk(pages, addr, shift - 9, va, tables, leaves);
        }
    }
}

#[derive(Debug)]
struct Shape {
    unrolled: usize,
    table: Vec<u64>,
    stack: u64,
    data: Bytes,
    bss: u64,
}
/// Check one image. Return its code and read-only page counts.
fn inspect(image: &[u8], shape: &Shape, writable: bool) -> [u64; 2] {
    let (pages, vmsa) = read_igvm(image);
    assert_eq!(u64_at(vmsa, 0xd0), 0x1d00, "EFER");
    assert_eq!(u64_at(vmsa, 0x148), 0x0660, "CR4");
    assert_eq!(u64_at(vmsa, 0x178), BASE, "RIP");
    let cr3 = u64_at(vmsa, 0x150);
    assert_eq!(cr3 & C_BIT, C_BIT, "CR3 C-bit");
    let (root, idt, top) = (cr3 & !C_BIT, u64_at(vmsa, 0x88), u64_at(vmsa, 0x1d8));
    assert_eq!((root % PAGE, idt % PAGE, top % 16), (0, 0, 0));
    assert_eq!(u32_at(vmsa, 0x84), 511, "IDT limit");
    assert_eq!(u32_at(vmsa, 0x64), 23, "GDT limit");
    assert_eq!(u64_at(vmsa, 0x68), idt + 512, "GDT base");
    check_vmsa(vmsa, cr3, idt, top);

    let mut tables = BTreeSet::new();
    let mut leaves = BTreeMap::new();
    walk(&pages, root, 39, 0, &mut tables, &mut leaves);
    assert!(
        pages.keys().eq(leaves.keys()),
        "launch pages equal mappings"
    );
    assert!(tables.into_iter().eq((root..idt).step_by(4096)));
    let stack_pages = shape.stack.div_ceil(PAGE) + 1;
    let stack = top - stack_pages * PAGE;
    let guard = stack - PAGE;
    assert!(!pages.contains_key(&guard), "guard page is mapped");
    let end = idt + 3 * PAGE;
    assert!(end <= LIMIT);
    let expected = (BASE..end).step_by(4096).filter(|&a| a != guard);
    assert!(
        pages.keys().copied().eq(expected),
        "only the guard is absent"
    );

    // Permission bits are present 1, writable 2 and the no-execute bit.
    let exec = leaves.values().take_while(|&&f| f == C_BIT | 1).count() as u64;
    let ro = BASE + exec * PAGE;
    assert!(exec > 0 && ro < guard);
    for (&addr, &flags) in &leaves {
        assert!(flags & 2 == 0 || flags & NX != 0, "W^X at {addr:#x}");
        let want = match addr {
            _ if addr < ro => C_BIT | 1,
            _ if (stack..root).contains(&addr) => C_BIT | NX | 3,
            _ => C_BIT | NX | 1,
        };
        assert_eq!(flags, want, "permissions at {addr:#x}");
        let kind = match addr {
            _ if addr == idt + PAGE => 1,     // SECRETS
            _ if addr == idt + 2 * PAGE => 2, // CPUID
            _ => 0,
        };
        assert_eq!(pages[&addr].0, kind, "data type at {addr:#x}");
    }
    let bytes = |range: std::ops::Range<u64>| -> Bytes {
        pages
            .range(range)
            .flat_map(|(a, p)| p.1.unwrap_or_else(|| panic!("no data at {a:#x}")))
            .copied()
            .collect()
    };
    let rodata = bytes(ro..guard);
    let table: Bytes = shape.table.iter().flat_map(|v| v.to_le_bytes()).collect();
    assert!(
        rodata.windows(table.len()).any(|w| w == table),
        "constant table"
    );
    let zero = |mut r: std::ops::Range<u64>| r.all(|a| a % PAGE != 0 || pages[&a].1.is_none());
    assert!(zero(stack..top), "stack has file contents");
    if writable {
        // The first eight bytes hold the relocated address of the payload.
        let bss = top + (8 + shape.data.len() as u64).next_multiple_of(PAGE);
        let data = bytes(top..bss);
        assert_eq!(u64_at(&data, 0), top + 8, "data relocation");
        assert_eq!(data[8..8 + shape.data.len()], shape.data);
        assert!(data[8 + shape.data.len()..].iter().all(|&v| v == 0));
        assert_eq!(root - bss, shape.bss.next_multiple_of(PAGE), "BSS size");
        assert!(zero(bss..root), "BSS has file contents");
    } else {
        assert_eq!(top, root, "unexpected writable section");
    }

    let descriptors = pages[&idt].1.unwrap();
    let gdt = [512, 520, 528].map(|o| u64_at(descriptors, o));
    assert_eq!(gdt, [0, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff]);
    assert!(gdt[1..].iter().all(|d| d >> 40 & 1 == 1), "accessed bits");
    let code = bytes(BASE..ro);
    // mov ecx, 0xc0010130; mov eax, 0x100; xor edx, edx; wrmsr;
    // rep vmmcall (VMGEXIT); jmp to itself. No HLT.
    let stub = [
        0xb9, 0x30, 1, 1, 0xc0, 0xb8, 0, 1, 0, 0, 0x31, 0xd2, 0x0f, 0x30, 0xf3, 0x0f, 1, 0xd9,
        0xeb, 0xfe,
    ];
    let check_stub = |at: usize, name: &str| {
        let emitted_stub = &code[at..at + stub.len()];
        assert!(!emitted_stub.contains(&0xF4), "{name} contains HLT");
        assert_eq!(emitted_stub, stub, "{name}");
    };
    for (i, gate) in descriptors[..512].chunks_exact(16).enumerate() {
        assert_eq!(gate[2..6], [8, 0, 0, 0x8e], "gate {i} selector and type");
        assert_eq!(u32_at(gate, 12), 0);
        let target = u64::from(u16_at(gate, 0))
            | u64::from(u16_at(gate, 6)) << 16
            | u64::from(u32_at(gate, 8)) << 32;
        assert!((BASE..ro).contains(&target), "gate {i} target {target:#x}");
        let at = usize::try_from(target - BASE).unwrap();
        check_stub(at, &format!("gate {i} stub"));
    }
    // Entry is `call rel32` to main, which returns into the same stub.
    assert_eq!(code[0], 0xe8);
    check_stub(5, "entry stub");
    let main = 5 + i64::from(u32_at(&code, 1).cast_signed());
    assert!((1024..i64::try_from(code.len()).unwrap()).contains(&main));
    [exec, (guard - ro) / PAGE]
}
impl Shape {
    /// Pick each size from a different eighth of its range in every case. Odd
    /// steps give the dimensions unrelated orders.
    fn new(r: &mut SplitMix, i: usize) -> Self {
        let mut size = |max: usize, step: usize| 1 + (r.pick(max) + i * step % 8 * max) / 8;
        let (unrolled, table, stack) = (size(1200, 1), size(1500, 3), size(60, 5));
        let (data, bss) = (size(20_000, 7), size(100_000, 3));
        Self {
            unrolled,
            table: (0..table).map(|_| r.next()).collect(),
            // Deliberately not page aligned.
            stack: 16384 + 4096 * stack as u64 - r.pick(4096) as u64,
            data: (0..data).map(|_| r.byte(0)).collect(),
            bss: bss as u64,
        }
    }
    fn source(&self, r: &mut SplitMix) -> String {
        let n = self.table.len();
        let table: Vec<_> = self.table.iter().map(|v| format!("{v}u64")).collect();
        let mut steps = String::new();
        for _ in 0..self.unrolled {
            let [mul, xor] = [r.next() | 1, r.next()];
            writeln!(steps, " x=wrapping_mul_u64(x,{mul}u64) ^ {xor}u64;").unwrap();
        }
        // The boot build drops unreachable exports. Feed the code and table from an
        // atomic load, which the optimizer must treat as an unknown value.
        format!(
            "module m\nconst TABLE:[u64;{n}]=[{}];\nfn mix(copy seed:u64)->u64 {{\n var x=seed;\n{steps} x\n}}\nfn main(sink root:RootCap)->i32 {{\n let cell=atomic_u32_new({}u32);\n let i=atomic_load(cell,Relaxed) as u64;\n (mix(TABLE[(i%{n}u64) as usize])&255u64) as i32\n}}\n",
            table.join(","),
            r.pick(1000)
        )
    }
    fn assembly(&self) -> String {
        let data: Vec<_> = self.data.iter().map(ToString::to_string).collect();
        format!(
            ".data\n.quad payload\npayload:\n.byte {}\n.bss\n.zero {}\n",
            data.join(","),
            self.bss
        )
    }
}

#[test]
fn igvm() {
    const X86: &str = "--target=x86_64-unknown-none-elf";
    let start = Instant::now();
    let seed = seed();
    let lab = Lab::new("igvm");
    let mut r = SplitMix(seed ^ 0x6c61_6e65_3300_0000);
    let mut counts = BTreeSet::new();
    for i in 0..8 {
        let shape = Shape::new(&mut r, i);
        let context = format!(
            "SILEX_SIM_SEED={seed} lane=3-igvm case={i} unrolled={} table={} stack={} data={} bss={}",
            shape.unrolled,
            shape.table.len(),
            shape.stack,
            shape.data.len(),
            shape.bss
        );
        // Assertions below report expected and actual values after this line.
        eprintln!("{context}");
        let source = shape.source(&mut r);
        fs::write(lab.0.join("m.sx"), &source).unwrap();
        let limit = format!("--max-stack-bytes={}", shape.stack);
        let build = |opts: &[&str]| {
            let common = ["build", "m.sx", "--out", "out", "--no-cache", "--release"];
            lab.silexc(&[&common[..], &["--freestanding", X86, &limit], opts].concat());
        };
        let image = || {
            build(&["--emit=exe", "--boot-format=igvm", "--boot-tee=sev-snp"]);
            fs::read(lab.0.join("out/m")).unwrap()
        };
        let first = image();
        counts.insert(inspect(&first, &shape, false));
        if i < 2 {
            let hashes = [first.clone(), image()].map(sha256::digest);
            assert_eq!(hashes[0], hashes[1], "{context}: repeat build SHA-256");
        }
        // Silex source has only immutable globals. Link the same program with
        // seeded .data and .bss through the production boot linker. An object
        // build needs the boot entry symbol that an executable build supplies.
        let entry = "export \"C\" fn silex_main()";
        let source = source.replace("fn main(sink root:RootCap)", entry);
        fs::write(lab.0.join("m.sx"), source).unwrap();
        build(&["--emit=obj"]);
        let object = |path: &str| (path.to_string(), fs::read(lab.0.join(path)).unwrap());
        let compiled = object("out/m.o");
        let link = |objects: &[(String, Bytes)]| {
            boot_image::build(objects, boot_image::Format::IgvmSevSnp, shape.stack)
                .unwrap_or_else(|e| panic!("{context}: {e}"))
        };
        assert!(
            link(std::slice::from_ref(&compiled)) == first,
            "{context}: the CLI and linker images differ"
        );
        fs::write(lab.0.join("data.s"), shape.assembly()).unwrap();
        lab.run(
            "clang",
            &["-target", &X86[9..], "-c", "data.s", "-o", "data.o"],
            &[],
        );
        inspect(&link(&[compiled, object("data.o")]), &shape, true);
    }
    assert!(
        counts.len() > 2,
        "SILEX_SIM_SEED={seed} lane=3-igvm: section sizes did not vary: {counts:?}"
    );
    eprintln!(
        "lane 3 in {:?}, code and rodata pages {counts:?}",
        start.elapsed()
    );
}

// Public test vectors produced by the lane 2 builders. Keep the signed bytes
// fixed for replay. No private keys are stored.
const GPU_DIGESTS: &str = "\
34cc8f604aaeca4b0ffc55421701fff0ff1c39aea655e6e83b7d4e2259dd6b526c536546156ac7b4a3b8e6b76f5fcb35
440813d83f05a852605f5c3ec09530c7b7bae237fe8666938aebcdef7c62cff87744521f20d07b2e8f327d69bd968381
e4625841e8f903696f507d13670c29853947b644c19f5871e645c1cf104a7eea";
const GPU_REPORT: &str = "\
11e001ffed1a240d104ffb49d03a29e1950118b7b481091df56be64a1806c814f750317a031160000302120000010107
00010400b30cb2a1fe01030080000027e1886d2803876556d8e118784f2165f5cc6d91ded6fb37a8dda443ed345e3539
00070001000c14003000d8d524c58438fc253586d9be15a2de82b12d80f3d2931a9dc81a525190326880af944784ad67
f849c549f31a9aa896598f3b72dab16f98cdbde596baa59bb4b72194a912c5570e99fd847809a8c3a6c03da3939cf4ba
c08fabc7a836beb63ac867a8307387e1a05211a2cd22638da906e3c388501b11c524d7bd509b22b29629106e176d079a
8d6b9a5553c0a2003275";
const GPU_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICQzCCAcmgAwIBAgIVAKCtBgaXabnj/PfFmjMTKGw4OGk2MAoGCCqGSM49BAMD
MBExDzANBgNVBAMMBmdwdS1sMzAeFw0yNDAxMDEwMDAwMDBaFw0zNDAxMDEwMDAw
MDBaMBMxETAPBgNVBAMMCGdwdS1sZWFmMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE
OYsE64qHJw9eDjZtdJu7UfI9jy2caTrj8LyQOwui2rJXJvB9mtcK7UdTvAhbe4WS
7g90ntWlWWNKXnky3F+yxcyKjItoNT5DFrsgyJS7oZWDY69CixZswa/YfsrMUHc8
o4HeMIHbMA4GA1UdDwEB/wQEAwIHgDCByAYGZ4EFBQQBBIG9MIG6AgEBMHYwEAYH
KoZIzj0CAQYFK4EEACIDYgAEwRYi8SBE/LHVlg2RybQiFRuJXbwOnYTYmVLI1NGh
hkfqSttYM6SQIoAK8lRVf84bux4ttj+vNyI49l2HJCD78zGflghQLp1RPXGtw27H
z3JHrgjXBIXoUxnV2fcAbklSMD0GCWCGSAFlAwQCAgQw2NUkxYQ4/CU1htm+FaLe
grEtgPPSkxqdyBpSUZAyaICvlEeErWf4ScVJ8xqaqJZZMAoGCCqGSM49BAMDA2gA
MGUCMGHx1GPopsYeAU2Q6cflSw9o6jWwMKqbF+teQRBsJ6AF7kAVkQltTbDkZU37
40HbxgIxAKFe8VOACLBV0UuWD/gElQQCpTp4SpMdiJNrGRu7RkUi2wLiiDOOTHTn
mKX3Pw9m/g==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBiDCCAQ6gAwIBAgIVAL6rjEmsX/Jxal3Ktk0QS5e1a520MAoGCCqGSM49BAMD
MBExDzANBgNVBAMMBmdwdS1sMjAeFw0yNDAxMDEwMDAwMDBaFw0zNDAxMDEwMDAw
MDBaMBExDzANBgNVBAMMBmdwdS1sMzB2MBAGByqGSM49AgEGBSuBBAAiA2IABMEW
IvEgRPyx1ZYNkcm0IhUbiV28Dp2E2JlSyNTRoYZH6krbWDOkkCKACvJUVX/OG7se
LbY/rzciOPZdhyQg+/Mxn5YIUC6dUT1xrcNux89yR64I1wSF6FMZ1dn3AG5JUqMm
MCQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0E
AwMDaAAwZQIxALhp6YIaadjGrhKGpNsAkAvYiD2lNBi1kY0jtcBEZzNooMJK12LW
Chd5v8MYpRb+bQIwV4KLldreP4EQQb97wqGOpfo8NY7egtChdFl5YNFax8KO5w9d
C1uvrWSULLqR+yhx
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBhzCCAQ6gAwIBAgIVAIrmuBLYAgX7RHZWfS0tgJcu7rkCMAoGCCqGSM49BAMD
MBExDzANBgNVBAMMBmdwdS1sMTAeFw0yNDAxMDEwMDAwMDBaFw0zNDAxMDEwMDAw
MDBaMBExDzANBgNVBAMMBmdwdS1sMjB2MBAGByqGSM49AgEGBSuBBAAiA2IABJKx
O3JQZTt16n4XB4623IeEo8aoh+8SZgcoYS9mas7P+9hpBd/EhbUu4siOoUR7QSpl
BsFa+DmGNMagqajIjT2AjGp231UnVqHBT8hVnQxtev7sUzILSozAGukVZSWgEqMm
MCQwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0E
AwMDZwAwZAIwFiBjLYkQ1vKPBQie18A5UyV1Rtw7UMQpzxCP4z1H0enOtiDZVUc7
h6r6+vBSz30TAjBIDVd9Zkl/9MPazRryXGWIV5dAlkOklTaOxzsKCurtg2YpK+je
wTWcU5PNsLXgKBk=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBijCCARCgAwIBAgIVAJ3/z5uLtmqVRE9b23/5Skp9I663MAoGCCqGSM49BAMD
MBMxETAPBgNVBAMMCGdwdS1yb290MB4XDTI0MDEwMTAwMDAwMFoXDTM0MDEwMTAw
MDAwMFowETEPMA0GA1UEAwwGZ3B1LWwxMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE
5i0voRvhgbXKIbINexzPvFF9oZ8fC9hrv3CQ+zL7hEEUR6T4N98JrvKpAQRYWmOy
9FZtSeKzvm4dcqHi3mruA4EHIiMD1QzH2VnynS+qZa7lXsXSsTcj6IvAZGSLHmzO
oyYwJDASBgNVHRMBAf8ECDAGAQH/AgECMA4GA1UdDwEB/wQEAwIBBjAKBggqhkjO
PQQDAwNoADBlAjEA45X3sH7Ee/9SpKyjOSs9p2nX6SeVo6bty1+lPn579HbqgNwa
u+n4uk7pivY6X8aLAjBiPYSrLxHchXnzz0IQySlhBXkrcWx+TuHpq05sfpLDrPtF
rOy9rZCAXQPszUek2ho=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBjTCCARKgAwIBAgIVALiQSkixXtBc8RlUMs04KtcPXbPTMAoGCCqGSM49BAMD
MBMxETAPBgNVBAMMCGdwdS1yb290MB4XDTI0MDEwMTAwMDAwMFoXDTM0MDEwMTAw
MDAwMFowEzERMA8GA1UEAwwIZ3B1LXJvb3QwdjAQBgcqhkjOPQIBBgUrgQQAIgNi
AARZN/G6bIfqitLqkPnieAvU99hydkZLz/yRJV4EHezjfoEGHD0yTHnk5Bj3D/38
JwWklSi3vYdPwwle04TCuwkg529fUm6JNhO2CrGSK1TATPD0Cx9inNoP7tJBusnx
grqjJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQQwDgYDVR0PAQH/BAQDAgEGMAoGCCqG
SM49BAMDA2kAMGYCMQDG6Yr+lBHHz+kniRm1KRA6dLV7+Ljpg+e5VAAMTnYAdAdU
/+bWnRZIfBtuFFUF58QCMQCTVStA27RjIaNLG7KNLNiQ8yz+S4knklABF6bpSKPT
4tF8xcQm4LPIpg9ABLugSNY=
-----END CERTIFICATE-----
";
const GPU_ROOT: &str = "\
3082018d30820112a003020102021500b8904a48b15ed05cf1195432cd382ad70f5db3d3300a06082a8648ce3d040303
30133111300f06035504030c086770752d726f6f74301e170d3234303130313030303030305a170d3334303130313030
303030305a30133111300f06035504030c086770752d726f6f743076301006072a8648ce3d020106052b810400220362
00045937f1ba6c87ea8ad2ea90f9e2780bd4f7d87276464bcffc91255e041dece37e81061c3d324c79e4e418f70ffdfc
2705a49528b7bd874fc3095ed384c2bb0920e76f5f526e893613b60ab1922b54c04cf0f40b1f629cda0feed241bac9f1
82baa326302430120603551d130101ff040830060101ff020104300e0603551d0f0101ff040403020106300a06082a86
48ce3d0403030369003066023100c6e98afe9411c7cfe9278919b529103a74b57bf8b8e983e7b954000c4e7600740754
ffe6d69d16487c1b6e145505e7c402310093552b40dbb46321a34b1bb28d2cd890f32cfe4b892792500117a6e948a3d3
e2d17cc5c426e0b3c8a60f4004bba048d6";
const GPU_ROOT_CRL: &str = "\
3081f5307c020101300a06082a8648ce3d04030330133111300f06035504030c086770752d726f6f74170d3235303130
313030303030305a170d3332303130313030303030305a30283026021500c11632a61d73fb14b535fa7fd96d0849d3f6
c5fb170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d040303036900
3066023100b085a97eed5ccb5b3cfbc578d12dbe22f96073489e0973e84b45fa5f0538cc5115091e7b507d23503a5fca
542664da7402310084fa221c7ac3091e947979e0b9d90d18ba82f4c4ccfbbbe3e365b35922fa9ae7328f52ac2ce682da
ace8a327e0c22f78";
const GPU_L1_CRL: &str = "\
3081f2307a020101300a06082a8648ce3d0403033011310f300d06035504030c066770752d6c31170d32353031303130
30303030305a170d3332303130313030303030305a30283026021500e365d38a55ff3fb8ef85cb01d9b14832fadd8647
170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d0403030368003065
02300e43975cbf8ef5661da7e9ec62f0031cfd11b40f5663918e39f15a87bd2d30fc33e01e92129964faa4cf74f806a5
9eb8023100c34939fd16b59afb040fac36225a2abe059af75392c901eeeb1faca4b7817401c387feeb8654aeb19d4b30
14eb136346";
const SNP_REPORT: &str = "\
03000000ab00000001000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000100000000000000000000000000000000000000000000000000000096fb17fd78cbc90a1cdecfe85353c679
0967ef6ad0e38f3b32fcdf9824ba9e5ed3d7969df0d213b091a22eef4556e0ea61d17699bddf57e5de45fbf04cddecf0
7a74060bccb1b76b77c0b3f603034ce6c1aa2f947f8bc3c6e662da5501049621f37e9af845946d5e4be8b091c4cdc691
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
edf7bde20000003a1a0100000000000000000000000000000000000000000000a67f0fbebd31bb620000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
0e9a4b555c14ee83ca53829c6413ba2a16645738041c03e9fd1bd20dbcfbe6604639ad0466c3e3ac3abb2d6d25011c74
000000000000000000000000000000000000000000000000d11fb17aed0c9e9bf70738332564e167ab083c3ba29fedac
e22baa2896ad6cddf8fefd82b143de29a29b7dc18497369d000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000";
const SNP_ARK: &str = "\
30820543308202f2a003020102021500fec9599b6b50e49859aeda47652d54f9c406c318304606092a864886f70d0101
0a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648016503040202
0500a203020130a303020101300e310c300a06035504030c0361726b301e170d3234303130313030303030305a170d33
34303130313030303030305a300e310c300a06035504030c0361726b30820222300d06092a864886f70d010101050003
82020f003082020a0282020100a57b0257e5ed73e4f9a653ca3128263eb019027be3e3cf0847f7f8a10122d41bbbb7c2
36e6e2e8f1a5dcfa5fe1c671302efb250bdcd075365beca9443555ebb05ca6899728660e03efc8a60afce9c7e47bf9eb
92658946f9a979f78ce29161be59dddda1194e50a9fdcaedaf2ff67fb61ded80491351eac31509d5a586b66dd137a117
4fa6ea8c0756d670115980e9a5740ed2bdf6cbd6ccd2030ac11ce238ce8a537a4514f72d52ca89ef9dca6f1ee88ea282
b1cdb5297f900169117d2aee77f18e1843269abacb7c4fb400525d2261e816c37d84c3a3b4bad31b0c9ad1a9ed640476
07e2cd59f7ceaf76db18096628c750e0ff7455cf49b18aef54f0f99502836c85abac311cca59ee2ceeeea88007716225
9edc3085399fa6403b77075abf64796556c09b98a32dfc58646a80050b69aeefbd11c641e6c489cee54437d091132cf8
8e5cc45f03bfd86791deefbd3ae21ff83efc67f77ca247d29e49ff5e9d5e777711115567e73bd74e4a54a1e8595b427c
89b83c2f7ede2d40fa31a95a60926b28185b0fbe4221a8a21ae4ede00e28c87fd0005f1b7ecac10946292265adc89713
d2e0e3657fef6d061c534ea8579a176bcfa3da17646827011c6ba60b300256610e0c2bc259a53e18dc9a4869bb4527da
0b199486fd06a25cff84bbe045cd9ad4865b92175d1a9353df5ba97e851ea52475fadbbb4e67be9b23847cbd83020301
0001a326302430120603551d130101ff040830060101ff020101300e0603551d0f0101ff040403020106304606092a86
4886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648
0165030402020500a203020130a3030201010382020100a3dcfdccf7fc6b3e6a53823ddab09320672dcf2d4ac6b4f1b0
0658d95d55ac4934333d23b37b164bf3d7172aea754392dff041b36496dc53c55eaa9d4cb2cee6107144da49109e708e
44389a2fd37b1cb5988682d1950ff69607696dce0bc66fbba61ae4eb52b7ff2b55456f4f53e114fb31c5b12b523eefd5
c67275d5dfba10f1646e9d949057cafb3e27cb4c2455dbcec9b86ad9938472e8ee4594a690d6258e34e98855dc62f00b
5d12675c5cef88e4452d4b5c0e55fd2f40a716fe2e4c1b8f7a8c6c42d4e0301d0e8ee68c81a133777b92b23b16d0c7da
887b77513494ba7d673562c253ae496473d3145cc2381f1579ead27819b12d5f0ea0d9ef716dad1b995abec072ce5b0a
3c98cbaa3d09ed585b85208e91eafce2e48baa2f24f45c9cff586ab60ea78231e586388273f6b8776c00e653ec13bd14
227fb050d1b2c49d4219add9b5bb95746aa671dd366b3d3a0fc0a991e1e167dfc4ae5fd4d9889bb5ab2dda6551a41849
8b76ca9aeaf6d50ed67aa96a16d4f5170a02e6c87b171e9826241c052b3d6460d0fe48e978f448fdab61e40a02c0ede1
f64e7fcdd16efbdd800863fab1ef29d4e9a1624fb06f5d20c79fa3d4335b120719983b720a8a8c2b83b0f3b121e8959a
5b5bf8ad84f6f623724655705edbb7fb384ae447df8eb9fbcdda53663d98a419354cc66aa91fbba69c08fe524bed8569
635e0f8524593c";
const SNP_CRL: &str = "\
308203033081b3020101304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a0609
2a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a06035504030c0361
726b170d3235303130313030303030305a170d3332303130313030303030305a30283026021500d150f1debf55cc6df0
fae0435caee1ec5c2129a9170d3235303130313030303030305aa00e300c300a0603551d140403020105304606092a86
4886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648
0165030402020500a203020130a30302010103820201002327f3e3f4b1c099c5a456cfbd153a1d1d0b7e86fffb402166
d5a23186e66523471a493859b92a486678de42ca3361927b9aa76118a27af30e524a00a820d45c04a73196807e1f3307
19ac461348a39f65fa31ddf3c68d04c084297599313cc1b3857129aa70fee1595167be2ab76b4579f9df37292cc9b4d3
eab19b805348d3a1b1a738c7a3413e44ed40bc0f66c2e7193da7c49952525348c151f5447e692a1a530b7d03791169c2
7e10747b3793fd80b6d4b4a6401cd52f76b408da52ba8f9cfe7d8e665567fabc9d827c4f6c75dd47f3dc44a6ec5c0324
d4dc6e5d84643a19f79f6599346faa4c9e1bf6bd628db5e3198bdd95dff668e7bbdd24f8acc9310a505f9a0aa03b63fa
ebcdb37a1ac184cfa500df46f02c43b0d614a7e7177be1aaf61168fa5ac19ef459e7e036911250e0df51095e771289c4
5d878eb81b08d0ff8cf7cfeff0b1cb2e06132749a4f582122d61e854f2f458ec1a1da77549c3ed9c71cb372310e16609
7771de3775fbd7b69ada17fbaa52659e7d8531922663c2d04446073d46fd61b01085f2a53c69bcd92c734d3b7b8a36a9
389ddaa1bdaa827a4d1b301fa0b0c17f394aed53c073c121e83b3a42fbc153d4bbedaf78095d26ae9fff286401f90d67
8089a6fd2de29913a9487ef1a37fc9923a45bd90b61a156c158bf835c7e546a0135a587e0f938c7dc12eaf73ef2b542e
364fcb60fb9ed6";
const SNP_VCEK: &str = "\
308203ec3082019ba003020102020100304606092a864886f70d01010a3039a00f300d06096086480165030402020500
a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a0603
5504030c0361736b301e170d3234303130313030303030305a170d3334303130313030303030305a300f310d300b0603
5504030c047663656b3076301006072a8648ce3d020106052b81040022036200040ba6d20732b6e94a61324f5298bdde
90802ebfe6eaf00458988c50ee978a1c21f1ac42a22a80cc9deb5933822d665fd2acfbe90e3356851819ace4380cfcee
ffd7684b00f9f31ece339c647adc17539671bb240dca753c764a55ac5a284a4f55a3818f30818c301006092b06010401
9c7801010403020101301506092b060104019c7801040408a67f0fbebd31bb623012060a2b060104019c780103090404
020200ed3012060a2b060104019c780103010404020200f73012060a2b060104019c780103020404020200bd3012060a
2b060104019c780103030404020200e23011060a2b060104019c78010308040302013a304606092a864886f70d01010a
3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d060960864801650304020205
00a203020130a303020101038202010008fad35f26ddf9ad805ef90db2d38704eb111d1ae09e673fde8c7fb916c5e9de
8b489f9427a1cf5e1f9b69406106425d31a83c3865044e35fbcbd815c06cec66700bb4369070fc21c9aa47e9f98b87d0
735b189851ca9789fa643f14adcdb08bd71bf061225d9ad2f8a5a91b03d2b42cace0a71f6336120fc62c1bb7dac595ef
6f6003e8ec37fd5bb3851d838113d7bb43e98dbf3896890a2cf5433a9ace0e540d6bab028780eaea1c1680c6943a6d32
8ffb6b7296e2f624ca28959d0d18db9b4e9b4828e602e39a2b991116e51646d2f9f9c4377bd961dc61fdc622a130414b
68134fff91bb822fd80073e92db3d4bc608302cfe71feb20218411c7df3d30044124b0ca5a7364239194596c59448ca8
e50955ef3901d01d0c196863c00290781a7f98691afd09abe9f3566da0a8cd6c254c7e79a67e62c6d010433e372f0008
0bf87a4b1b7c3781815e8c9f0c922d030a963ee6538b93ab4e1f64f5d71dac9bcc42f676bec7872ed3707ea7362c1752
e1ace5642b43016bb1397015a0254563fd3835c352b079121c102e8e48eb25b0b6eb7f498f915f9f509bd34038a6dd04
ad4dcc9d891578e6d27f4350d1ecb10e4f388f948960f996f5fca06b4b046057d19bdb89c4b322fa9072cb3d2292badc
19f49633ea9b93cd0b9b2ba86dc71e3025c9bd58d5ecf8ce3db3e6efae859579cb653deb50c40b6375b2e9edd5521713";
const SNP_ASK: &str = "\
30820543308202f2a003020102021500cbd3cb0ff26e0c231c3f43623a585dc29edabefe304606092a864886f70d0101
0a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648016503040202
0500a203020130a303020101300e310c300a06035504030c0361726b301e170d3234303130313030303030305a170d33
34303130313030303030305a300e310c300a06035504030c0361736b30820222300d06092a864886f70d010101050003
82020f003082020a0282020100b01af993f2b7ca882b41986879423e1c73ff1b253d1af507540f1730405857809fc618
e5b7eafa09c9347e65c3d9e25ef909a87cde223ed5a83e30fc5aeccb22366ad90400d9593d91b7b905d62b8a77b75c1b
ae9b04908005d3e0096eff2924d5ebaf9e808079e19470af4cc572ade73d57273db596a6a9ed29d42f62676605720ab8
e11411d1e11adda1c5815dc24c2da6fbaa1a41a343ab65f3e5a37f4b9b48170eea1bd2784753bb3f8518eb4f6cd1b811
892dffae328fbf725c56590f01837494a2db8b4f757decabfdf657d28293239bd94a482b3c707fbd17b78269b5a237e2
224f3691262a1c05b6013ba916234e389fd8dc560493356cbef4e9c554a5e879910fc669242a9e2e465ace91eaa4d435
a9fdaf0740aa27529e382e801f11c1df3ab70408e8def69009ae16f7a5849a03a5666ce003b94b3f554d3796d12cb39b
fd5f3c7ef9e891e0dcf07e26756cf0926fd8de44d6fc9c41c161afb211a89211333f1ffa575d02426fe74e882149750f
c51d22cfd57d7331b7d240915ce27e2381e4583c6b14ae1b7e8301b321de41a8f316734f727b829ee62cee4869fa8e75
f5e874d8078ca190982cdbf31b84acc5754566a6a90c11fa19034e71467170662e8f7eacfc4fae3db6e32c9bddcb1d00
7291f5eb739b0121179a37b254c36237f76c5bd53e17750420858ba1518e0ca89449118986b2fb215016ce822d020301
0001a326302430120603551d130101ff040830060101ff020100300e0603551d0f0101ff040403020106304606092a86
4886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648
0165030402020500a203020130a303020101038202010048fe1400ddb578cf2226ee8041931eb613aecc42e086b02443
649382bd7b79803c0488cd2e0273ec32c78541b9ca4b524c81960b415af0b73ec1d235c39560f29e9fea88e6fe8db6ce
9dcf514fd4d063f0236575b973142e05781e2a159a870da4b6b98d411319c7127a517ee9827ce8c900f42aaf37c85093
0bed73083503baacbc9e162dd1e4f76cea8e4ead06cb50198cc5704c8d529cbf95e5fa84c8e6a54f268022e74bac24d9
39536242dd027dfb40107c41f07c99dc08a7aadff98b36e6bc9932a004111ef31c213e1a61645361fa67fdd9607b434f
5701a9a6aab35fceedb5a3261cb9c9592768aefc61aa4842cf9181ae0f5b069f55c5d44059f76fc75661fe75e1294406
cc5d640951d7261339ca3d76093fc47f0fcd2cebe51834f376b93e9455a6aacffa9d555fc58f21eeb6d6329f5bb89250
0f3049dde10588b3f5e29bc3fdce3e2659c16c23075925e57682fcb602bdbff13c185cb221ec3540878a87bc25ec4f95
3ff0cb8cdeae3ba0f3ed780ff8a854b9fcfab3dee4ff724ec78cd8b3817efe7ac73a629e53a8e3e1493d192747c5e5a1
cf668698fc1ffeecb01a130ce24e7414b1fcd41a0f6ac67486808352bee94e45d81356e722e78f25939da964e0173966
77748ff1f61e102c94dd17f664923f6d7450f7e7102e242c551169f15c7eb6b785444ec822ffd686c1bbc5ebad45c31e
4d8511a97ac204";
const SNP_KEY: &str = "\
040ba6d20732b6e94a61324f5298bdde90802ebfe6eaf00458988c50ee978a1c21f1ac42a22a80cc9deb5933822d665f
d2acfbe90e3356851819ace4380cfceeffd7684b00f9f31ece339c647adc17539671bb240dca753c764a55ac5a284a4f
55";
const TDX_QUOTE: &str = "\
040002008100000000000000000000000000000000000000000000000000000000000000000000000000000000000000
030303030303030303030303030303030000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000010000000000000300000000000000c973f96ee6b9b611
31669580b55fa4afad71298bd891315c6553e29532b1d430a7503d9e6b029ec6a256c7736fec612a0000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000000000000000000011d509ebdda6cf7a
0902e39772e5097386b43274bb37d79638d68e50fb09867d89bc7df168563cdf892adca4afaee4f765f3c010b49c2d2f
785fe96390820b2888ca40476a4a6f7af3e51bd19008fbfb7942fcfaf0316d591c65b2d3059baa2ae0d88a70f878660e
b3245ca3cab19ce13f5101db7e038d46d2889762abba409fbf55a0db755080fa6a7db1a15b800249a7fc3aa4a708caf9
3ca186f357db8b29914ddc07f6d947c63873178ef02a5945b6d97232874a5b98d79948890909157adc87cea98aab2823
a397788d5d370a2c8232d7ac30f63fe51454095fb862de36c182ae56035a7fee90e350731f8bb65662cf95fcedf293d6
81a162a185ab80b3890600000cf1a3e5a134553d07f32c0973760fd630ca29bf2d3e65b2c4d44ae3f735ca6a3a6facf8
9074911966a640424ada4fbd69dee8f202bf956802e87facce725efa26a23abeb60e8f128f68b036a124b66a7111cf70
b796d3782d681f51e16eeb5d9ccd20cc596255aa5c67f113dc94624900b827f48d6c355b47f61eac9e960f6a06000306
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000000048535614beb09af25aea24b95845
8180bc1e59eeb9e27135d5bb780ec53404fe000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000002004f000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000000079e4f038944763cff2849ddaf451
0d9586097e8c303ec6f82a60b2937a32e1da000000000000000000000000000000000000000000000000000000000000
0000269c153ae77825aa8b99bf467c96f39431cb4b8e5cd2aa7ff22763fb0ccd139cd05e1f0ac660de49eb9c9d35ef29
64697e3c071e3b0951f6fdeecf6782e2f3550300f02d3d050038040000";
const TDX_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBbzCCARWgAwIBAgIVAOEvZlHq+CCWSNmpC55bv/e7EQTWMAoGCCqGSM49BAMC
MBcxFTATBgNVBAMMDHRkeC1wbGF0Zm9ybTAeFw0yNDAxMDEwMDAwMDBaFw0zNDAx
MDEwMDAwMDBaMBIxEDAOBgNVBAMMB3RkeC1wY2swWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAToWJl/Wsic/TQK6hcOKOczV7ACOh+/NWB/bbDB7VpX1xm1c3IN9Ct+
/Zpunhrzp+7kM4UGdrJXL6s01Rr3WS0eo0MwQTAOBgNVHQ8BAf8EBAMCB4AwLwYJ
KoZIhvhNAQ0BBCIwIDAeBgoqhkiG+E0BDQEBBBCHQYfp6r0YarD3ZW9G578oMAoG
CCqGSM49BAMCA0gAMEUCIQCu8nhXtDn6Sfc0L5H9sPjqA2ohHMCLNIpY5OzVLeOt
lwIgIwywdXH+WI0nOWYY5p4fUPmDyGpcRcO6h3MyJ7DPHfo=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBUzCB+aADAgECAhUA9rMUyypjGvDOWhxemFvqS2ZkkRcwCgYIKoZIzj0EAwIw
EzERMA8GA1UEAwwIdGR4LXJvb3QwHhcNMjQwMTAxMDAwMDAwWhcNMzQwMTAxMDAw
MDAwWjAXMRUwEwYDVQQDDAx0ZHgtcGxhdGZvcm0wWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAARG3J8X3o2Y46qC47gqNKJq1yjcmL2Sc2CnNe9qV/CbvXtTWaL9U2ML
zKAWNw1KD2+BbDhTqgPuNUDd31n+3/I0oyYwJDASBgNVHRMBAf8ECDAGAQH/AgEA
MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNJADBGAiEA+y8frebw4mmsqux9
TecQCceqipJRN17HtWOFhz9T/q4CIQCaouyqfuY95aN6GyHeyJj0YYLO31bLyyO4
ljVnc3rkDQ==
-----END CERTIFICATE-----
";
const TDX_ROOT: &str = "\
3082014f3081f5a003020102021500ab4afe2b2cf1b1fddf20f4cf16ee4cd4ad2a8dc8300a06082a8648ce3d04030230
133111300f06035504030c087464782d726f6f74301e170d3234303130313030303030305a170d333430313031303030
3030305a30133111300f06035504030c087464782d726f6f743059301306072a8648ce3d020106082a8648ce3d030107
03420004d786b60760d984ebdab06bad62dbbeb19542c9aa85d5df8a380ea7afc6fcb8a2351c4f407c908312b1c9032f
24c9218e6bdb4cd63cc923944a9c696d64178a1aa326302430120603551d130101ff040830060101ff020101300e0603
551d0f0101ff040403020106300a06082a8648ce3d0403020349003046022100c5523805f98bccaeed2dad60549ab8d9
2337ef9003ac724fa58fc2bcb6b5bc760221008582a1ff78bc17e6238085f3655f6c995985272ed8b84f836aa96e99f9
f4e695";
const TDX_PCK_CRL: &str = "\
3081da308180020101300a06082a8648ce3d04030230173115301306035504030c0c7464782d706c6174666f726d170d
3235303130313030303030305a170d3332303130313030303030305a3028302602150087acca3bb7737288607484e520
80c9c7baa6390b170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d04
03020349003046022100f2245143f8295d8cceb8683dd91fc4ed5f59adcd5b4d74f0346c2857edd8cd70022100ce078b
ebf5ef8d8411c6a07204cd9f5a37889f29adb8894a77579c612ef61d6b";
const TDX_CA_CRL: &str = "\
3081d4307c020101300a06082a8648ce3d04030230133111300f06035504030c087464782d726f6f74170d3235303130
313030303030305a170d3332303130313030303030305a30283026021500edaaa3a436a1f6ddf20934022cd5f8f8b7c5
f921170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d040302034800
3045022059d0e829f3ba8e84203e3ef9ffbbb16edea3d1799a43cbaaa01a5c210c622276022100ad0a3c69747598d412
9e5d804fe5e755e40ce267d99a45ba724db467954dcf1e";
