#![forbid(unsafe_code)]
//! Seeded gate for the v2.11 evidence verifiers and the IGVM writer.
//! Lane 1 mutates frozen vectors, so a seed replays identical bytes.
//! Lane 2 signs fresh violations of one policy field each, next to controls
//! that the same builders sign and the verifiers accept.
//! Lane 3 reads seeded IGVM images without using the writer's constants.
//! Rust recomputes every status and field hash from the input bytes alone.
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
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

type Bytes = Vec<u8>;
const MODES: [&str; 2] = ["--dev", "--release"];
/// A probe that reports no further result for this long counts as hung.
const CASE_LIMIT: Duration = Duration::from_secs(30);

const NOT_RUN: &str = "not run after three crashes or hangs";

// Bit 0: the hostile-input parser returned Some.
// Bit 1: the complete policy verifier returned Some.
const PROBE: &str = r#"module m
import core.tee {UnverifiedSpdmMeasurementReport,UnverifiedSevSnpReport,UnverifiedTdxQuote,
 parse_spdm_measurement_report_v1,parse_sev_snp_report,parse_tdx_quote_v4}
import std.tee {VerifiedBlackwellGpuIdentity,VerifiedSevSnpIdentity,VerifiedTdxPcsIdentity,
 verify_blackwell_gpu_evidence_v1,verify_sev_snp_report_with_chain_ex,verify_tdx_quote_v4_with_pcs,
 verified_snp_version,verified_snp_guest_svn,verified_snp_policy,verified_snp_reported_tcb,
 verified_snp_launch_mit_vector,verified_snp_current_mit_vector,
 verified_snp_chip_id,verified_snp_measurement,verified_snp_report_data,
 verified_tdx_pcs_tee_tcb_svn,verified_tdx_pcs_mrseam,verified_tdx_pcs_mrsignerseam,verified_tdx_pcs_seam_attributes,
 verified_tdx_pcs_td_attributes,verified_tdx_pcs_xfam,verified_tdx_pcs_mrtd,verified_tdx_pcs_mrconfigid,
 verified_tdx_pcs_mrowner,verified_tdx_pcs_mrownerconfig,verified_tdx_pcs_rtmr0,verified_tdx_pcs_rtmr1,
 verified_tdx_pcs_rtmr2,verified_tdx_pcs_rtmr3,verified_tdx_pcs_report_data,verified_tdx_pcs_qe_mrsigner,
 verified_tdx_pcs_qe_isvsvn,verified_tdx_pcs_tcb_eval_data_number,verified_tdx_pcs_qe_eval_data_number}

// FNV-1a. Encode scalars as little-endian u64. Tag None as 0 and Some as 1.
fn bytes(inout h:u64,let b:Slice[u8]){
 for i in 0..b.len {h=wrapping_mul_u64(h ^ (b[i] as u64),1099511628211u64);}
}
fn scalar(inout h:u64,copy n:u64){
 let b=to_le_bytes_u64(n);
 bytes(inout h,b[..]);
}
fn option(inout h:u64,let v:Option[u64]){
 match v {Option::None=>{scalar(inout h,0u64);},Option::Some(n)=>{scalar(inout h,1u64);scalar(inout h,n);}}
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
fn hash_gpu(inout h:u64,let v:VerifiedBlackwellGpuIdentity){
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
 let envelope=v.envelope_sha256();
 bytes(inout h,envelope[..]);
 scalar(inout h,v.measurement_block_count() as u64);
}
fn hash_report(inout h:u64,let v:UnverifiedSevSnpReport){
 scalar(inout h,v.version as u64);
 scalar(inout h,v.guest_svn as u64);
 scalar(inout h,v.policy);
 scalar(inout h,v.reported_tcb);
 option(inout h,v.launch_mit_vector);
 option(inout h,v.current_mit_vector);
 bytes(inout h,v.chip_id[..]);
 bytes(inout h,v.measurement[..]);
 bytes(inout h,v.report_data[..]);
 bytes(inout h,v.family_id[..]);
 bytes(inout h,v.image_id[..]);
 bytes(inout h,v.sig_r[..]);
 bytes(inout h,v.sig_s[..]);
}
fn hash_snp(inout h:u64,let v:VerifiedSevSnpIdentity){
 scalar(inout h,verified_snp_version(v) as u64);
 scalar(inout h,verified_snp_guest_svn(v) as u64);
 scalar(inout h,verified_snp_policy(v));
 scalar(inout h,verified_snp_reported_tcb(v));
 option(inout h,verified_snp_launch_mit_vector(v));
 option(inout h,verified_snp_current_mit_vector(v));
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
fn hash_pcs(inout h:u64,let v:VerifiedTdxPcsIdentity){
 let svn=verified_tdx_pcs_tee_tcb_svn(v);
 bytes(inout h,svn[..]);
 let seam=verified_tdx_pcs_mrseam(v);
 bytes(inout h,seam[..]);
 let signerseam=verified_tdx_pcs_mrsignerseam(v);
 bytes(inout h,signerseam[..]);
 scalar(inout h,verified_tdx_pcs_seam_attributes(v));
 scalar(inout h,verified_tdx_pcs_td_attributes(v));
 scalar(inout h,verified_tdx_pcs_xfam(v));
 let mrtd=verified_tdx_pcs_mrtd(v);
 bytes(inout h,mrtd[..]);
 let configid=verified_tdx_pcs_mrconfigid(v);
 bytes(inout h,configid[..]);
 let owner=verified_tdx_pcs_mrowner(v);
 bytes(inout h,owner[..]);
 let ownerconfig=verified_tdx_pcs_mrownerconfig(v);
 bytes(inout h,ownerconfig[..]);
 let r0=verified_tdx_pcs_rtmr0(v);
 bytes(inout h,r0[..]);
 let r1=verified_tdx_pcs_rtmr1(v);
 bytes(inout h,r1[..]);
 let r2=verified_tdx_pcs_rtmr2(v);
 bytes(inout h,r2[..]);
 let r3=verified_tdx_pcs_rtmr3(v);
 bytes(inout h,r3[..]);
 let data=verified_tdx_pcs_report_data(v);
 bytes(inout h,data[..]);
 let signer=verified_tdx_pcs_qe_mrsigner(v);
 bytes(inout h,signer[..]);
 scalar(inout h,verified_tdx_pcs_qe_isvsvn(v) as u64);
 scalar(inout h,verified_tdx_pcs_tcb_eval_data_number(v) as u64);
 scalar(inout h,verified_tdx_pcs_qe_eval_data_number(v) as u64);
}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let crl2:Slice[u8],let signer:Slice[u8],let info:Slice[u8],let qe:Slice[u8],let policy:Slice[u8],inout h:u64)->u32 {
 h=14695981039346656037u64;
 let now=1800000000u64;
 if op==0u32 {
  let parsed=match parse_spdm_measurement_report_v1(signer){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_spdm(inout h,v);1u32}};
  let trusted=match verify_blackwell_gpu_evidence_v1(raw,root,crl,crl2,now,policy[0..32],policy[80..128],policy[32..80]){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_gpu(inout h,v);2u32}};
  return parsed+trusted;
 }
 if op==1u32 {
  let floor=from_le_bytes_u64([policy[112],policy[113],policy[114],policy[115],policy[116],policy[117],policy[118],policy[119]]);
  let parsed=match parse_sev_snp_report(raw){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_report(inout h,v);1u32}};
  let trusted=match verify_sev_snp_report_with_chain_ex(raw,signer,info,root,crl,now,policy[120],policy[0..64],policy[64..112],floor){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_snp(inout h,v);2u32}};
  return parsed+trusted;
 }
 let floor=from_le_bytes_u32([policy[112],policy[113],policy[114],policy[115]]);
 let parsed=match parse_tdx_quote_v4(raw){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_quote(inout h,v);1u32}};
 let trusted=match verify_tdx_quote_v4_with_pcs(raw,root,crl,crl2,signer,info,qe,now,floor,policy[0..64],policy[64..112]){Option::None=>{scalar(inout h,0u64);0u32},Option::Some(v)=>{scalar(inout h,1u64);hash_pcs(inout h,v);2u32}};
 parsed+trusted
}"#;

// Native-endian frames are local to this machine.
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
    let seed = env::var("SILEX_SIM_SEED").map_or(0x511e_0211_0000_0119, |v| {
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
            .join(format!("m119-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }
    fn run(&self, program: &str, args: &[&str], input: &[u8]) -> Bytes {
        let out = self.output(program, args, input);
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
                        "--max-stack-bytes=131072",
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
    /// Return one line for each frame. A crash or hang takes the place of the
    /// result it prevented, and a new process resumes at the next frame. The
    /// second list names every unsuccessful exit and every surplus line, and
    /// must be empty.
    fn replay(&self, mode: &str, lane: &str, frames: &[Bytes]) -> (Vec<String>, Vec<String>) {
        let start = Instant::now();
        let file = |kind: &str| self.0.join(format!("{lane}{mode}.{kind}"));
        let mut lines: Vec<String> = Vec::new();
        let mut faults = Vec::new();
        let mut failures = 0;
        while lines.len() < frames.len() && failures < 3 {
            fs::write(file("in"), frames[lines.len()..].concat()).unwrap();
            let mut child = Command::new(self.0.join(format!("probe{mode}")))
                .stdin(fs::File::open(file("in")).unwrap())
                .stdout(fs::File::create(file("out")).unwrap())
                .spawn()
                .unwrap();
            let mut progress = (0, Instant::now());
            let (ok, ending) = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break (status.success(), status.to_string());
                }
                let size = fs::metadata(file("out")).unwrap().len();
                if size != progress.0 {
                    progress = (size, Instant::now());
                } else if progress.1.elapsed() > CASE_LIMIT {
                    let _ = child.kill();
                    child.wait().unwrap();
                    break (false, format!("hang: no result in {CASE_LIMIT:?}"));
                }
                thread::sleep(Duration::from_millis(2));
            };
            let text = fs::read(file("out")).unwrap();
            lines.extend(String::from_utf8_lossy(&text).lines().map(String::from));
            if !ok {
                faults.push(format!(
                    "{mode} probe after {} lines: {ending}",
                    lines.len()
                ));
            }
            if lines.len() < frames.len() {
                lines.push(format!("no result ({ending})"));
                failures += 1;
            } else if lines.len() > frames.len() {
                faults.push(format!(
                    "{mode} probe: {} lines for {} frames, surplus {:?}",
                    lines.len(),
                    frames.len(),
                    &lines[frames.len()..]
                ));
            }
        }
        eprintln!(
            "{lane} {mode}: {} cases in {:?}",
            lines.len(),
            start.elapsed()
        );
        // Only pad. Surplus lines stay and are reported as a fault.
        while lines.len() < frames.len() {
            lines.push(NOT_RUN.into());
        }
        (lines, faults)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Gpu,
    Snp,
    Pcs,
}
/// One probe call. `signer` is the bare SPDM transcript, the VCEK or the TCB
/// signing chain. `info` is the ASK or the `TcbInfo` document. For GPU evidence
/// `digests` holds the opaque-data SHA-384 and leaf certificate SHA-256.
#[derive(Clone)]
struct Case {
    kind: Kind,
    raw: Bytes,
    root: Bytes,
    crl: Bytes,
    crl2: Bytes,
    signer: Bytes,
    info: Bytes,
    qe: Bytes,
    policy: Bytes,
    digests: Bytes,
}
struct Fnv(u64);
impl Fnv {
    const NEW: Self = Self(0xcbf2_9ce4_8422_2325);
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

// Reference parsers, written against the published layouts.
fn spdm_parses(r: &[u8]) -> bool {
    if !(234..=8192).contains(&r.len()) {
        return false;
    }
    let (sig, slot, count) = (r.len() - 96, r[36], r[41]);
    let end = 45 + (u32_at(r, 41) >> 8) as usize;
    if r[..4] != [17, 224, 1, 255]
        || slot > 7
        || r[37..41] != [17, 96, 0, slot]
        || !(1..=64).contains(&count)
        || end + 34 > sig
    {
        return false;
    }
    let mut blocks = &r[45..end];
    for _ in 0..count {
        if blocks.len() < 7 || matches!(blocks[0], 0 | 255) || blocks[1] != 1 {
            return false;
        }
        let size = usize::from(u16_at(blocks, 2));
        if size != usize::from(u16_at(blocks, 5)) + 3 || 4 + size > blocks.len() {
            return false;
        }
        blocks = &blocks[4 + size..];
    }
    let mut opaque = &r[end + 34..sig];
    let len = usize::from(u16_at(r, end + 32));
    if !blocks.is_empty() || len != opaque.len() || len > 1024 {
        return false;
    }
    let (mut entries, mut fwids) = (0, 0);
    while !opaque.is_empty() {
        if opaque.len() < 4 {
            return false;
        }
        let size = usize::from(u16_at(opaque, 2));
        if 4 + size > opaque.len() || (u16_at(opaque, 0) == 20 && size != 48) {
            return false;
        }
        entries += 1;
        fwids += usize::from(u16_at(opaque, 0) == 20);
        opaque = &opaque[4 + size..];
    }
    fwids == 1 && entries <= 64
}
fn snp_parses(r: &[u8]) -> bool {
    r.len() == 1184
        && matches!(u32_at(r, 0), 2 | 3 | 5)
        && r[10] & 0x0c == 0
        && u64_at(r, 0x30) == 1 << 32
        && (r[0] != 5 || r[0x208..0x2a0].iter().all(|&v| v == 0))
        && r[0x2d0..0x2e8]
            .iter()
            .chain(&r[0x318..0x330])
            .all(|&v| v == 0)
}
fn quote_parses(r: &[u8]) -> bool {
    if r.len() < 1227 || r[..8] != [4, 0, 2, 0, 129, 0, 0, 0] || r[168] & 1 != 0 {
        return false;
    }
    let at = 1220 + usize::from(u16_at(r, 1218));
    u32_at(r, 632) as usize == r.len() - 636
        && u16_at(r, 764) == 6
        && u32_at(r, 766) as usize == r.len() - 770
        && at + 6 < r.len()
        && (1..=5).contains(&u16_at(r, at))
        && u32_at(r, at + 2) as usize == r.len() - at - 6
}

impl Case {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            raw: vec![],
            root: vec![],
            crl: vec![],
            crl2: vec![],
            signer: vec![],
            info: vec![],
            qe: vec![],
            policy: vec![],
            digests: vec![],
        }
    }
    fn frame(&self) -> Bytes {
        let parts = [
            &self.raw,
            &self.root,
            &self.crl,
            &self.crl2,
            &self.signer,
            &self.info,
            &self.qe,
            &self.policy,
        ];
        let mut out = (self.kind as u32).to_ne_bytes().to_vec();
        for p in parts {
            out.extend(u32::try_from(p.len()).unwrap().to_ne_bytes());
        }
        out.extend(parts.into_iter().flatten());
        out
    }
    /// The complete expected line: status bits and field hash.
    fn expected(&self, accept: bool) -> String {
        let parses = match self.kind {
            Kind::Gpu => spdm_parses(&self.signer),
            Kind::Snp => snp_parses(&self.raw),
            Kind::Pcs => quote_parses(&self.raw),
        };
        assert!(parses || !accept, "an accepted case must parse");
        let mut h = Fnv::NEW;
        for (some, trusted) in [(parses, false), (accept, true)] {
            h.num(usize::from(some));
            if some {
                match self.kind {
                    Kind::Gpu => self.gpu_fields(&mut h, trusted),
                    Kind::Snp => self.snp_fields(&mut h, trusted),
                    Kind::Pcs => self.pcs_fields(&mut h, trusted),
                }
            }
        }
        let bits = u8::from(parses) | u8::from(accept) << 1;
        format!("{bits}:{:016x}", h.0)
    }
    fn gpu_fields(&self, h: &mut Fnv, trusted: bool) {
        let r = &self.signer;
        let len = (u32_at(r, 41) >> 8) as usize;
        let end = 45 + len;
        let sig = r.len() - 96;
        let mut p = end + 34;
        while r[p..p + 2] != [20, 0] {
            p += 4 + usize::from(u16_at(r, p + 2));
        }
        let fwid = &r[p + 4..p + 52];
        if trusted {
            h.le(&self.raw[8..12]);
        }
        h.bytes(&r[4..36]);
        h.bytes(&r[end..end + 32]);
        if trusted {
            h.bytes(&self.policy[32..80]);
            h.bytes(&self.digests[..48]);
            h.bytes(fwid);
            h.bytes(&self.digests[48..]);
            h.bytes(&hex(&sha256::digest(self.raw.clone())));
            h.le(&r[41..42]);
        } else {
            h.le(&r[36..37]);
            h.le(&r[41..42]);
            for n in [45, len, end + 34, sig - end - 34] {
                h.num(n);
            }
            h.bytes(fwid);
            h.num(sig);
        }
    }
    fn snp_fields(&self, h: &mut Fnv, trusted: bool) {
        let r = &self.raw;
        for (at, n) in [(0, 4), (4, 4), (8, 8), (0x180, 8)] {
            h.le(&r[at..at + n]);
        }
        for at in [0x1f8, 0x200] {
            h.num(usize::from(r[0] == 5));
            if r[0] == 5 {
                h.bytes(&r[at..at + 8]);
            }
        }
        for (at, n) in [(0x1a0, 64), (0x90, 48), (0x50, 64)] {
            h.bytes(&r[at..at + n]);
        }
        if !trusted {
            for (at, n) in [(0x10, 32), (0x2a0, 48), (0x2e8, 48)] {
                h.bytes(&r[at..at + n]);
            }
        }
    }
    fn pcs_fields(&self, h: &mut Fnv, trusted: bool) {
        // Bytes 48..632 are contiguous fields. The three u64s need no padding.
        h.bytes(&self.raw[48..632]);
        if trusted {
            h.bytes(&self.raw[898..930]);
            h.le(&self.raw[1028..1030]);
            for doc in [&self.info, &self.qe] {
                let text = std::str::from_utf8(doc).unwrap();
                let (_, rest) = text.split_once(r#""tcbEvaluationDataNumber":"#).unwrap();
                h.num(rest.split(',').next().unwrap().parse().unwrap());
            }
        }
    }
    fn with(&self, edit: impl FnOnce(&mut Self)) -> Self {
        let mut c = self.clone();
        edit(&mut c);
        c
    }
    /// Reframe a changed SPDM transcript without changing the certificates.
    fn with_report(&self, report: &[u8]) -> Self {
        let pem = &self.raw[52 + self.signer.len()..];
        self.with(|c| {
            c.raw = sxga(report, pem, &self.raw[8..44]);
            c.signer = report.to_vec();
        })
    }
    fn with_pem(&self, pem: &[u8]) -> Self {
        self.with(|c| c.raw = sxga(&self.signer, pem, &self.raw[8..44]))
    }
}
/// `binding` is the ordinal and nonce, exactly as they appear in the header.
fn sxga(report: &[u8], pem: &[u8], binding: &[u8]) -> Bytes {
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

/// Cases with the pinned verdict of the complete verifier.
#[derive(Default)]
struct Batch(Vec<(String, Case, bool)>);
impl Batch {
    fn some(&mut self, label: &str, c: Case) {
        self.0.push((label.into(), c, true));
    }
    fn none(&mut self, label: &str, c: Case) {
        self.0.push((label.into(), c, false));
    }
    fn check(&self, lab: &Lab, seed: u64, lane: &str) {
        let frames: Vec<_> = self.0.iter().map(|(_, c, _)| c.frame()).collect();
        let mut inputs = Fnv::NEW;
        for f in &frames {
            inputs.bytes(f);
        }
        let accepts = self.0.iter().filter(|c| c.2).count();
        eprintln!(
            "{lane}: {} cases, {accepts} accepts, input FNV-1a {:016x}",
            frames.len(),
            inputs.0
        );
        let frames = &frames[..];
        let [(dev, dev_faults), (release, release_faults)] = thread::scope(|s| {
            MODES
                .map(|mode| s.spawn(move || lab.replay(mode, lane, frames)))
                .map(|t| t.join().unwrap())
        });
        // Report every failure, each with its exact input frame.
        let mut report = String::new();
        for fault in dev_faults.iter().chain(&release_faults) {
            writeln!(report, "SILEX_SIM_SEED={seed} lane={lane}: {fault}").unwrap();
        }
        let mut skipped = 0;
        for (i, (label, c, accept)) in self.0.iter().enumerate() {
            let expected = c.expected(*accept);
            if dev[i] == expected && release[i] == expected {
                continue;
            }
            if [&dev[i], &release[i]].iter().all(|&l| l == NOT_RUN) {
                skipped += 1;
                continue;
            }
            let path = lab.0.join(format!("{lane}-case-{i}"));
            let saved = fs::write(&path, &frames[i]);
            writeln!(
                report,
                "SILEX_SIM_SEED={seed} lane={lane} case={i} ({label}, {:?})\n expected: {expected}\n actual: dev={} release={}\n replay: {dir}/probe--dev < {path} && {dir}/probe--release < {path} (saved: {saved:?})",
                c.kind,
                dev[i],
                release[i],
                dir = lab.0.display(),
                path = path.display()
            )
            .unwrap();
        }
        assert!(
            report.is_empty() && skipped == 0,
            "{report}{skipped} later cases {NOT_RUN}"
        );
    }
}

// ---- Lane 1 ----

fn hex(s: &str) -> Bytes {
    s.lines()
        .flat_map(|line| line.as_bytes().chunks(2))
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn to_hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, v| {
        write!(s, "{v:02x}").unwrap();
        s
    })
}
const BEGIN: &str = "-----BEGIN CERTIFICATE-----\n";
const END: &str = "-----END CERTIFICATE-----\n";
fn pem(cert: &[u8]) -> Bytes {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = BEGIN.as_bytes().to_vec();
    for line in cert.chunks(48) {
        for group in line.chunks(3) {
            let word =
                group.iter().fold(0, |v, &b| v << 8 | usize::from(b)) << (24 - 8 * group.len());
            for i in 0..4 {
                out.push(if i <= group.len() {
                    ALPHABET[word >> (18 - 6 * i) & 63]
                } else {
                    b'='
                });
            }
        }
        out.push(b'\n');
    }
    out.extend(END.as_bytes());
    out
}
fn pems(certs: &[Bytes]) -> Bytes {
    certs.iter().flat_map(|c| pem(c)).collect()
}
/// The end of the DER value that starts at `at`.
fn der_end(b: &[u8], at: usize) -> usize {
    match b[at + 1] {
        n @ 0..=127 => at + 2 + usize::from(n),
        129 => at + 3 + usize::from(b[at + 2]),
        130 => at + 4 + usize::from(b[at + 2]) * 256 + usize::from(b[at + 3]),
        n => panic!("unexpected DER length {n}"),
    }
}
/// Split concatenated DER values.
fn split(mut b: &[u8]) -> Vec<Bytes> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (first, rest) = b.split_at(der_end(b, 0));
        out.push(first.to_vec());
        b = rest;
    }
    out
}
fn find(b: &[u8], needle: &[u8]) -> usize {
    b.windows(needle.len()).position(|w| w == needle).unwrap()
}
/// Mutate one signed or pinned DER object. The result must be rejected.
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
/// Substitute a different valid base64 character to change only the DER.
fn pem_edit(r: &mut SplitMix, b: &mut [u8], from: usize) {
    let at = loop {
        let at = from + r.pick(b.len() - from);
        let line = b[..at]
            .iter()
            .rposition(|&v| v == b'\n')
            .map_or(0, |i| i + 1);
        if b[at].is_ascii_alphanumeric() && b[line] != b'-' {
            break at;
        }
    };
    b[at] = if b[at] == b'A' { b'B' } else { b'A' };
}

fn gpu_mutations(batch: &mut Batch, r: &mut SplitMix, good: &Case, certs: &[Bytes]) {
    let report = &good.signer;
    let chain = good.raw[52 + report.len()..].to_vec();
    let starts: Vec<_> = (0..5).map(|i| pems(&certs[..i]).len()).collect();
    assert_eq!(chain, pems(certs));
    for i in 0..60 {
        let mut b = report.clone();
        if i < 40 {
            r.flip(&mut b);
        } else {
            let at = r.pick(b.len());
            b[at] ^= r.byte(1);
        }
        batch.none("SPDM edit", good.with_report(&b));
    }
    for i in 0..15 {
        let mut b = report.clone();
        if i < 10 {
            b.truncate(1 + r.pick(report.len() - 1));
        } else {
            b.extend((0..=r.pick(64)).map(|_| r.byte(0)));
        }
        batch.none("SPDM length", good.with_report(&b));
    }
    for _ in 0..5 {
        // The ordinal is local metadata outside the signed transcript.
        batch.some("SXGA ordinal", good.with(|c| r.flip(&mut c.raw[8..12])));
    }
    for i in 0..12 {
        let range = [0..8, 44..52, 12..44][i % 3].clone();
        batch.none("SXGA header", good.with(|c| r.flip(&mut c.raw[range])));
    }
    for _ in 0..4 {
        let n = r.pick(good.raw.len());
        batch.none("SXGA truncated", good.with(|c| c.raw.truncate(n)));
        batch.none("SXGA trailing", good.with(|c| c.raw.push(r.byte(0))));
    }
    let reissued = |i: usize, cert: Bytes| {
        let mut certs = certs.to_vec();
        certs[i] = cert;
        good.with_pem(&pems(&certs))
    };
    // From the DiceTcbInfo OID through the end of its OCTET STRING.
    let dice = find(&certs[0], DICE);
    let end = der_end(&certs[0], dice + DICE.len() + 3);
    for _ in 0..22 {
        let mut leaf = certs[0].clone();
        r.flip(&mut leaf[dice..end]);
        batch.none("DiceTcbInfo bit", reissued(0, leaf));
    }
    for i in 0..20 {
        let mut cert = certs[i % 5].clone();
        der_edit(r, &mut cert);
        batch.none("GPU certificate DER", reissued(i % 5, cert));
    }
    for _ in 0..8 {
        batch.none("root CRL DER", good.with(|c| der_edit(r, &mut c.crl)));
        batch.none(
            "intermediate CRL DER",
            good.with(|c| der_edit(r, &mut c.crl2)),
        );
    }
    batch.none(
        "swapped CRLs",
        good.with(|c| std::mem::swap(&mut c.crl, &mut c.crl2)),
    );
    batch.none("root CRL twice", good.with(|c| c.crl2 = c.crl.clone()));
    batch.none(
        "intermediate CRL twice",
        good.with(|c| c.crl = c.crl2.clone()),
    );
    for _ in 0..4 {
        let n = 1 + r.pick(starts[4]);
        batch.none("PEM truncated", good.with_pem(&chain[..n]));
        // Whitespace is permitted before each BEGIN marker.
        let mut p = chain.clone();
        let at = starts[r.pick(5)];
        p.splice(at..at, (0..=r.pick(8)).map(|_| b" \t\r\n"[r.pick(4)]));
        batch.some("PEM whitespace", good.with_pem(&p));
        let mut p = chain.clone();
        p[starts[r.pick(5)] + BEGIN.len() + r.pick(64)] = b"=!-_*"[r.pick(5)];
        batch.none("PEM alphabet", good.with_pem(&p));
    }
    let crlf = String::from_utf8(chain).unwrap().replace('\n', "\r\n");
    batch.some("PEM CRLF", good.with_pem(crlf.as_bytes()));
    for i in 0..6 {
        let range = [0..32, 32..80, 80..128][i % 3].clone();
        batch.none(
            "GPU policy bit",
            good.with(|c| r.flip(&mut c.policy[range])),
        );
    }
}
fn snp_mutations(batch: &mut Batch, r: &mut SplitMix, bases: [&Case; 2]) {
    let mut turn = 0;
    let mut base = || {
        turn += 1;
        bases[turn % 2]
    };
    for (label, count, range, ok) in [
        ("SNP signed bit", 36, 0..0x2a0, false),
        ("SNP signature r", 6, 0x2a0..0x2d0, false),
        ("SNP signature s", 6, 0x2e8..0x318, false),
        ("SNP mitigation vectors", 14, 0x1f8..0x208, false),
        ("SNP v5 reserved", 20, 0x208..0x2a0, false),
        ("SNP signature r padding", 2, 0x2d0..0x2e8, false),
        ("SNP signature s padding", 2, 0x318..0x330, false),
        // These trailing bytes are outside both the signature and the identity.
        ("SNP unsigned tail", 8, 0x330..0x4a0, true),
    ] {
        for _ in 0..count {
            let c = base().with(|c| r.flip(&mut c.raw[range.clone()]));
            batch.0.push((label.into(), c, ok));
        }
    }
    for n in [0, 1, 671, 1183, 1185, 8192] {
        batch.none("SNP length", base().with(|c| c.raw.resize(n, 0)));
    }
    for v in [0, 1, 2, 3, 4, 6, 7, 255] {
        batch.none("SNP unsigned version", base().with(|c| c.raw[0] = v));
    }
    for i in 0..24 {
        let mut c = base().clone();
        let (label, b) = match i {
            0..4 => ("ARK DER", &mut c.root),
            4..10 => ("ASK DER", &mut c.info),
            10..18 => ("VCEK DER", &mut c.signer),
            _ => ("ASK CRL DER", &mut c.crl),
        };
        der_edit(r, b);
        batch.none(label, c);
    }
    for range in [0..64, 64..112] {
        for c in bases {
            batch.none(
                "SNP policy bit",
                c.with(|c| r.flip(&mut c.policy[range.clone()])),
            );
        }
    }
    for c in bases {
        batch.none("SNP generation", c.with(|c| c.policy[120] ^= 1));
        batch.none("SNP TCB floor", c.with(|c| c.policy[119] += 1));
    }
}
/// Repeat the signed member or the signature of an envelope.
fn duplicate(doc: &str, signature: bool) -> String {
    let at = doc.rfind(",\"signature\"").unwrap();
    if signature {
        format!("{}{}", &doc[..doc.len() - 1], &doc[at..])
    } else {
        format!("{{{},{}", &doc[1..at], &doc[1..])
    }
}
/// Escape the I in `tcbInfo` or `enclaveIdentity`.
fn escape(doc: &str) -> String {
    edit(doc, "I", r"\u0049")
}
/// Replace the first match, which must exist.
fn edit(s: &str, from: &str, to: &str) -> String {
    assert!(s.contains(from), "{from} is missing");
    s.replacen(from, to, 1)
}
fn pcs_mutations(batch: &mut Batch, r: &mut SplitMix, bases: [&Case; 2]) {
    let mut turn = 0;
    let mut base = || {
        turn += 1;
        bases[turn % 2]
    };
    for i in 0..45 {
        let c = base().with(|c| {
            if i < 30 {
                r.flip(&mut c.raw);
            } else {
                let at = r.pick(1229);
                c.raw[at] ^= r.byte(1);
            }
        });
        batch.none("TDX quote", c);
    }
    for n in [0, 1, 1226, 1227, 24576, 24577] {
        batch.none("TDX length", base().with(|c| c.raw.resize(n, 0)));
    }
    for _ in 0..5 {
        let n = r.pick(base().raw.len());
        batch.none("TDX truncated", base().with(|c| c.raw.truncate(n)));
        let tail: Bytes = (0..=r.pick(64)).map(|_| r.byte(0)).collect();
        batch.none("TDX trailing", base().with(|c| c.raw.extend(tail)));
    }
    for i in 0..21 {
        let mut c = base().clone();
        let (label, b) = match i {
            0..5 => ("Intel root DER", &mut c.root),
            5..13 => ("PCK CRL DER", &mut c.crl),
            _ => ("Intel root CRL DER", &mut c.crl2),
        };
        der_edit(r, b);
        batch.none(label, c);
    }
    for _ in 0..8 {
        batch.none(
            "PCK chain DER",
            base().with(|c| pem_edit(r, &mut c.raw, 1229)),
        );
        batch.none(
            "TCB signer DER",
            base().with(|c| pem_edit(r, &mut c.signer, 0)),
        );
    }
    // Edit one JSON document as text, alternating between the two.
    let mut json = |label: &str, i: usize, ok, change: &mut dyn FnMut(&str) -> Bytes| {
        let c = bases[i / 2 % 2].with(|c| {
            let doc = if i.is_multiple_of(2) {
                &mut c.info
            } else {
                &mut c.qe
            };
            *doc = change(std::str::from_utf8(doc).unwrap());
        });
        batch.0.push((label.into(), c, ok));
    };
    for i in 0..40 {
        json("JSON bit", i, false, &mut |s| {
            let mut b = s.as_bytes().to_vec();
            loop {
                let (at, bit) = (r.pick(b.len()), r.pick(8));
                // Changing the case of a signature digit keeps its value.
                if at < s.rfind(':').unwrap() || bit != 5 {
                    b[at] ^= 1 << bit;
                    return b;
                }
            }
        });
    }
    for i in 0..4 {
        json("signature in capitals", i, true, &mut |s| {
            let (head, tail) = s.split_at(s.rfind(':').unwrap());
            [head, &tail.to_uppercase()].concat().into()
        });
    }
    for i in 0..6 {
        let gap: String = (0..=r.pick(8))
            .map(|_| [' ', '\t', '\r', '\n'][r.pick(4)])
            .collect();
        json("whitespace outside the signed body", i, true, &mut |s| {
            format!("{{{gap}{}", &s[1..]).into()
        });
        json("whitespace inside the signed body", i, false, &mut |s| {
            edit(s, ":{", &format!(":{{{gap}")).into()
        });
        let cut = r.next();
        json("JSON truncated", i, false, &mut |s| {
            s.as_bytes()[..usize::try_from(cut % s.len() as u64).unwrap()].to_vec()
        });
    }
    for i in 0..2 {
        json("BOM", i, false, &mut |s| format!("\u{feff}{s}").into());
        json("trailing garbage", i, false, &mut |s| {
            format!("{s}x").into()
        });
        json("trailing space", i, false, &mut |s| format!("{s} ").into());
        json("duplicate signature", i, false, &mut |s| {
            duplicate(s, true).into()
        });
        json("duplicate signed member", i, false, &mut |s| {
            duplicate(s, false).into()
        });
        json("escaped member name", i, false, &mut |s| escape(s).into());
        json("escaped signature name", i, false, &mut |s| {
            edit(s, r#""signature""#, r#""s\u0069gnature""#).into()
        });
    }
    for c in bases {
        let swapped = c.with(|c| std::mem::swap(&mut c.info, &mut c.qe));
        batch.none("swapped JSON documents", swapped);
        batch.none("TDX policy bit", c.with(|c| r.flip(&mut c.policy[..112])));
        batch.none("evaluation floor", c.with(|c| c.policy[112] += 1));
    }
}
fn lane1(lab: &Lab, seed: u64) {
    let lane = "1-mutation-parity";
    let mut r = SplitMix(seed);
    let (gpu, certs, snp, pcs) = frozen(lab);
    let mut batch = Batch::default();
    for c in [&gpu, &snp[0], &snp[1], &pcs[0], &pcs[1]] {
        batch.some("valid base", c.clone());
    }
    let mut total = batch.0.len();
    let mut count = |batch: &Batch, added: usize| {
        total += added;
        assert_eq!(
            batch.0.len(),
            total,
            "SILEX_SIM_SEED={seed} lane={lane}: case count"
        );
    };
    gpu_mutations(&mut batch, &mut r, &gpu, &certs);
    count(&batch, 180);
    snp_mutations(&mut batch, &mut r, snp.each_ref());
    count(&batch, 140);
    pcs_mutations(&mut batch, &mut r, pcs.each_ref());
    count(&batch, 180);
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
/// A positive INTEGER with 21 content octets, as in Intel PCK serials.
fn serial(r: &mut SplitMix) -> Bytes {
    let mut v = [0; 21];
    v[1..].copy_from_slice(&r.array::<20>());
    v[1] |= 128;
    der(2, &v)
}
/// One `AttributeTypeAndValue`: 3 is commonName and 11 organizationalUnitName.
fn attribute(id: u8, value: &str) -> Bytes {
    seq(&[oid(&[85, 4, id]), der(12, value.as_bytes())])
}
fn dn(name: &str) -> Bytes {
    seq(&[der(49, &attribute(3, name))])
}
fn ext(id: &[u8], critical: bool, v: &[u8]) -> Bytes {
    let mut fields = vec![oid(id)];
    if critical {
        fields.push(der(1, &[255]));
    }
    fields.push(der(4, v));
    seq(&fields)
}
fn usage(bits: [u8; 2]) -> Bytes {
    ext(&[85, 29, 15], true, &der(3, &bits))
}
fn constraints(path: u8) -> Bytes {
    ext(&[85, 29, 19], true, &seq(&[der(1, &[255]), int(path)]))
}
/// A CA with keyCertSign and cRLSign.
fn ca_ext(path: u8) -> [Bytes; 2] {
    [constraints(path), usage([1, 6])]
}
/// notBefore and notAfter around the fixed test time, 2027-01-15.
const CURRENT: [&str; 2] = ["240101000000Z", "340101000000Z"];
const EXPIRED: [&str; 2] = ["240101000000Z", "260101000000Z"];
const SHA384: [u8; 9] = [96, 134, 72, 1, 101, 3, 4, 2, 2];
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
                let hash = seq(&[oid(&SHA384), der(5, &[])]);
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
        (subject, spki): (Bytes, &[u8]),
        number: &[u8],
        dates: [&str; 2],
        extensions: &[Bytes],
    ) -> Bytes {
        let tbs = seq(&[
            der(160, &int(2)),
            number.to_vec(),
            issuer.alg.der(),
            dn(issuer.name),
            seq(&dates.map(|d| der(23, d.as_bytes()))),
            subject,
            spki.to_vec(),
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
    fn digest(&self, hash: &str, msg: &[u8]) -> Bytes {
        self.openssl(&["dgst", hash, "-binary"], msg)
    }
}
impl Signer {
    fn subject(&self) -> (Bytes, &[u8]) {
        (dn(self.name), &self.spki)
    }
}

/// The critical tcg-dice-TcbInfo OID (2.23.133.5.4.1.1) as encoded in DER.
const DICE: &[u8] = &[6, 7, 103, 129, 5, 5, 4, 1, 1];
/// Certificate positions in the full chain. The spare CA extends it to six.
const LEAF: usize = 0;
const BROM: usize = 1;
const IDENTITY: usize = 2;
const INTERMEDIATE: usize = 3;
const ROOT: usize = 4;
const SPARE: usize = 5;
struct Blackwell {
    keys: [Signer; 6],
    numbers: [Bytes; 6],
}
#[derive(Clone)]
struct Chain {
    /// Leaf first. Each certificate is signed by the next one.
    order: Vec<usize>,
    expired: Option<usize>,
    /// A CA whose pathLenConstraint is one too small.
    short: Option<usize>,
    /// The identity extensions of the leaf.
    identity: Vec<Bytes>,
}
#[derive(Clone)]
struct Spdm {
    version: [u8; 2],
    nonces: [u8; 64],
    record: Bytes,
    prefix: Bytes,
    fwid: [u8; 48],
}
/// The value of a `DiceTcbInfo` with two SHA-384 FWIDs, as in a GB100 GSP leaf.
fn dice_info(fwid: &[u8], second: &[u8], flags: u8) -> Bytes {
    let digest = |v: &[u8]| seq(&[oid(&SHA384), der(4, v)]);
    seq(&[
        der(128, b"NVIDIA"),
        der(129, b"GB100"),
        der(130, b"GSP"),
        der(131, &[1]),
        der(166, &[digest(fwid), digest(second)].concat()),
        der(135, &[0, flags]),
    ])
}
fn dice(info: &[u8]) -> Bytes {
    ext(&DICE[2..], true, info)
}
impl Blackwell {
    fn chain(&self, lab: &Lab, spec: &Chain) -> Vec<Bytes> {
        let last = spec.order.len() - 1;
        let one = |(at, &i): (usize, &usize)| {
            let mut extensions = if at == 0 {
                vec![ext(&[85, 29, 19], true, &seq(&[])), usage([7, 128])]
            } else {
                let path = at - 1 - usize::from(spec.short == Some(i));
                // The on-die BROM and the device identity CA lack cRLSign.
                let bits = if matches!(i, INTERMEDIATE | ROOT) {
                    [1, 6]
                } else {
                    [2, 4]
                };
                vec![constraints(u8::try_from(path).unwrap()), usage(bits)]
            };
            if at == 0 {
                extensions.extend(spec.identity.clone());
            }
            lab.cert(
                &self.keys[spec.order[(at + 1).min(last)]],
                self.keys[i].subject(),
                &self.numbers[i],
                if spec.expired == Some(i) {
                    EXPIRED
                } else {
                    CURRENT
                },
                &extensions,
            )
        };
        spec.order.iter().enumerate().map(one).collect()
    }
    fn report(&self, lab: &Lab, s: &Spdm) -> Bytes {
        let opaque = [&s.prefix[..], &[20, 0, 48, 0], &s.fwid].concat();
        let blocks = u8::try_from(s.record.len() / 9).unwrap();
        let mut b = [
            &[s.version[0], 224, 1, 255],
            &s.nonces[..32],
            &[3, s.version[1], 96, 0, 3, blocks],
            &s.record.len().to_le_bytes()[..3],
            &s.record,
            &s.nonces[32..],
            &opaque.len().to_le_bytes()[..2],
            &opaque,
        ]
        .concat();
        let sig = lab.scalars(&self.keys[LEAF], &b);
        b.extend(sig);
        b
    }
}
/// Frame GPU evidence and set the policy that exactly matches it.
fn gpu_case(lab: &Lab, report: &[u8], certs: &[Bytes], ordinal: &[u8], crls: [&Bytes; 2]) -> Case {
    let end = 45 + (u32_at(report, 41) >> 8) as usize;
    let record = lab.digest("-sha384", &report[45..end]);
    let opaque = &report[end + 34..report.len() - 96];
    Case {
        raw: sxga(report, &pems(certs), &[ordinal, &report[4..36]].concat()),
        root: certs.last().unwrap().clone(),
        crl: crls[0].clone(),
        crl2: crls[1].clone(),
        signer: report.to_vec(),
        policy: [&report[4..36], &record, &opaque[opaque.len() - 48..]].concat(),
        digests: [
            lab.digest("-sha384", opaque),
            lab.digest("-sha256", &certs[0]),
        ]
        .concat(),
        ..Case::new(Kind::Gpu)
    }
}
fn gpu_policies(lab: &Lab, r: &mut SplitMix) -> Batch {
    let mut batch = Batch::default();
    let names = [
        "gpu-leaf",
        "gpu-brom",
        "gpu-identity",
        "gpu-intermediate",
        "gpu-root",
        "gpu-spare",
    ];
    let gpu = Blackwell {
        keys: names.map(|n| lab.ec(r, n, Alg::P384)),
        numbers: std::array::from_fn(|_| serial(r)),
    };
    let [root, intermediate] = [ROOT, INTERMEDIATE].map(|i| &gpu.keys[i]);
    let crls = [root, intermediate].map(|k| lab.crl(k, &serial(r), None));
    let crls = crls.each_ref();
    let fwid = r.array::<48>();
    let full = Chain {
        order: vec![LEAF, BROM, IDENTITY, INTERMEDIATE, ROOT],
        expired: None,
        short: None,
        identity: vec![dice(&dice_info(&fwid, &[0; 48], 128))],
    };
    let spdm = Spdm {
        version: [17, 17],
        nonces: r.array(),
        record: (1..=64)
            .flat_map(|i| [i, 1, 5, 0, r.byte(0), 2, 0, r.byte(0), r.byte(0)])
            .collect(),
        prefix: vec![],
        fwid,
    };
    let ordinal = r.array::<4>();
    let certs = gpu.chain(lab, &full);
    let report = gpu.report(lab, &spdm);
    let good = gpu_case(lab, &report, &certs, &ordinal, crls);
    batch.some("GB100 GSP", good.clone());

    // Each entry signs a complete chain and pins its own root.
    let mut chain = |label: &str, change: &dyn Fn(&mut Chain)| {
        let mut spec = full.clone();
        change(&mut spec);
        let certs = gpu.chain(lab, &spec);
        batch.none(label, gpu_case(lab, &report, &certs, &ordinal, crls));
    };
    for (i, name) in ["leaf", "BROM", "Identity CA", "Intermediate CA", "root"]
        .iter()
        .enumerate()
    {
        chain(&format!("expired {name}"), &|c| c.expired = Some(i));
        if i >= IDENTITY {
            chain(&format!("short pathLenConstraint in {name}"), &|c| {
                c.short = Some(i);
            });
        }
    }
    for (name, flags) in [("notSecure", 192), ("recovery", 160), ("debug", 144)] {
        let info = dice_info(&fwid, &[0; 48], flags);
        chain(&format!("DICE {name}"), &|c| c.identity = vec![dice(&info)]);
    }
    let mut second = [0; 48];
    second[r.pick(48)] = r.byte(1);
    let info = dice_info(&fwid, &second, 128);
    chain("nonzero second FWID", &|c| c.identity = vec![dice(&info)]);
    chain("three certificates", &|c| {
        c.order = vec![LEAF, INTERMEDIATE, ROOT];
    });
    chain("four certificates", &|c| {
        c.order = vec![LEAF, IDENTITY, INTERMEDIATE, ROOT];
    });
    chain("six certificates", &|c| {
        c.order = vec![LEAF, BROM, SPARE, IDENTITY, INTERMEDIATE, ROOT];
    });
    // The Hopper binding and MultiTcbInfo, each alone and beside a valid TcbInfo.
    let info = dice_info(&fwid, &[0; 48], 128);
    let binding = seq(&[
        int(1),
        gpu.keys[BROM].spki.clone(),
        seq(&[oid(&SHA384), der(4, &fwid)]),
    ]);
    for (name, arc, value) in [
        (".5.4.1", 1, binding),
        (".5.4.5", 5, seq(std::slice::from_ref(&info))),
    ] {
        let other = ext(&[103, 129, 5, 5, 4, arc], false, &value);
        chain(&format!("{name} alone"), &|c| {
            c.identity = vec![other.clone()];
        });
        chain(&format!("{name} beside TcbInfo"), &|c| {
            c.identity.push(other.clone());
        });
    }
    batch.none("omitted root", good.with_pem(&pems(&certs[..ROOT])));

    // Leave one policy at its good value and re-sign the evidence under it.
    let mut changed = fwid;
    r.flip(&mut changed);
    let mut spec = full.clone();
    spec.identity = vec![dice(&dice_info(&changed, &[0; 48], 128))];
    let other_certs = gpu.chain(lab, &spec);
    let mut other = spdm.clone();
    other.fwid = changed;
    let other_report = gpu.report(lab, &other);
    batch.some(
        "other FWID on both sides",
        gpu_case(lab, &other_report, &other_certs, &ordinal, crls),
    );
    batch.none(
        "leaf FWID",
        gpu_case(lab, &report, &other_certs, &ordinal, crls),
    );
    batch.none("SPDM FWID", good.with_report(&other_report));
    batch.none("expected FWID", good.with(|c| r.flip(&mut c.policy[80..])));

    let mut other = spdm.clone();
    let at = 9 * r.pick(64) + 7 + r.pick(2);
    other.record[at] ^= r.byte(1);
    let c = gpu_case(lab, &gpu.report(lab, &other), &certs, &ordinal, crls);
    batch.none("signed measurement", good.with_report(&c.signer));
    batch.some("signed measurement, matching policy", c);
    batch.none(
        "expected measurement",
        good.with(|c| r.flip(&mut c.policy[32..80])),
    );

    let mut other = spdm.clone();
    r.flip(&mut other.nonces[..32]);
    let c = gpu_case(lab, &gpu.report(lab, &other), &certs, &ordinal, crls);
    batch.none("signed nonce", good.with_report(&c.signer));
    batch.some("signed nonce, matching policy", c);
    batch.none("SXGA nonce", good.with(|c| r.flip(&mut c.raw[12..44])));
    batch.none("expected nonce", good.with(|c| r.flip(&mut c.policy[..32])));

    for (label, version, prefix) in [
        ("SPDM 1.2", [18, 18], &b""[..]),
        ("SPDM 1.2 request", [18, 17], b""),
        ("SPDM 1.2 response", [17, 18], b""),
        ("NVDAOD opaque data", [17, 17], b"NVDAOD"),
    ] {
        let mut other = spdm.clone();
        other.version = version;
        other.prefix = prefix.to_vec();
        batch.none(label, good.with_report(&gpu.report(lab, &other)));
    }

    let revoked = lab.crl(root, &gpu.numbers[INTERMEDIATE], None);
    batch.none("revoked chain[3]", good.with(|c| c.crl = revoked));
    let revoked = lab.crl(intermediate, &gpu.numbers[IDENTITY], None);
    batch.none("revoked chain[2]", good.with(|c| c.crl2 = revoked));
    // The per-chip certificates are documented as outside CRL coverage.
    let list = lab.crl(intermediate, &gpu.numbers[BROM], None);
    batch.some("CRL naming only the BROM", good.with(|c| c.crl2 = list));
    batch.none("empty root CRL", good.with(|c| c.crl.clear()));
    batch.none("empty intermediate CRL", good.with(|c| c.crl2.clear()));
    batch.none(
        "both CRLs empty",
        good.with(|c| {
            c.crl.clear();
            c.crl2.clear();
        }),
    );
    batch.none(
        "swapped CRLs",
        good.with(|c| std::mem::swap(&mut c.crl, &mut c.crl2)),
    );
    for (name, extension) in [
        ("delta", ext(&[85, 29, 27], true, &int(4))),
        (
            "partitioned",
            ext(&[85, 29, 28], true, &seq(&[der(130, &[255])])),
        ),
    ] {
        let list = lab.crl(root, &serial(r), Some(extension.clone()));
        batch.none(&format!("{name} root CRL"), good.with(|c| c.crl = list));
        let list = lab.crl(intermediate, &serial(r), Some(extension));
        batch.none(
            &format!("{name} intermediate CRL"),
            good.with(|c| c.crl2 = list),
        );
    }
    batch
}

struct Amd {
    ark: Signer,
    ask: Signer,
    vcek: Signer,
}
#[derive(Clone)]
struct Snp {
    version: u8,
    /// Family and model. Family 26 is Turin.
    cpu: [u8; 2],
    tcb: [u8; 8],
    chip: [u8; 64],
    data: [u8; 64],
    measurement: [u8; 48],
    id_ma: [u8; 32],
    mitigations: [u8; 16],
    reserved: [u8; 152],
}
/// VCEK extension suffix and byte in the reported TCB.
type Spl = (u8, usize);
const TURIN_TCB: [Spl; 5] = [(9, 0), (1, 1), (2, 2), (3, 3), (8, 7)];
const MILAN_TCB: [Spl; 4] = [(1, 0), (2, 1), (3, 6), (8, 7)];
impl Snp {
    fn new(r: &mut SplitMix, cpu: [u8; 2]) -> Self {
        let mut s = Self {
            version: 5,
            cpu,
            tcb: [0; 8],
            chip: r.array(),
            data: r.array(),
            measurement: r.array(),
            id_ma: r.array(),
            mitigations: r.array(),
            reserved: [0; 152],
        };
        for i in [0, 8] {
            s.mitigations[i] |= 1;
        }
        s.id_ma[0] |= 1;
        for &(_, at) in s.components() {
            // Leave room for a floor above every component.
            s.tcb[at] = r.byte(56) - 55;
        }
        if s.turin() {
            s.chip[8..].fill(0);
        }
        s
    }
    fn turin(&self) -> bool {
        self.cpu[0] == 26
    }
    fn components(&self) -> &'static [Spl] {
        if self.turin() { &TURIN_TCB } else { &MILAN_TCB }
    }
}
impl Amd {
    fn cert(&self, lab: &Lab, s: &Snp) -> Bytes {
        let field = |suffix: &[u8], v: &[u8]| {
            let id = [&[43, 6, 1, 4, 1, 156, 120, 1], suffix].concat();
            ext(&id, false, v)
        };
        let chip = &s.chip[..if s.turin() { 8 } else { 64 }];
        let mut fields = vec![field(&[1], &int(u8::from(s.turin()))), field(&[4], chip)];
        for &(id, at) in s.components() {
            fields.push(field(&[3, id], &int(s.tcb[at])));
        }
        lab.cert(&self.ask, self.vcek.subject(), &int(0), CURRENT, &fields)
    }
    fn report(&self, lab: &Lab, s: &Snp) -> Bytes {
        let mut b = vec![0; 1184];
        b[0] = s.version;
        b[4] = 5;
        b[8] = 1;
        b[0x34] = 1;
        b[0x50..0x90].copy_from_slice(&s.data);
        b[0x90..0xc0].copy_from_slice(&s.measurement);
        b[0x160..0x180].copy_from_slice(&s.id_ma);
        b[0x180..0x188].copy_from_slice(&s.tcb);
        if s.version != 2 {
            b[0x188..0x18a].copy_from_slice(&s.cpu);
        }
        b[0x1a0..0x1e0].copy_from_slice(&s.chip);
        b[0x1f8..0x208].copy_from_slice(&s.mitigations);
        b[0x208..0x2a0].copy_from_slice(&s.reserved);
        let mut sig = lab.scalars(&self.vcek, &b[..0x2a0]);
        sig[..48].reverse();
        sig[48..].reverse();
        b[0x2a0..0x2d0].copy_from_slice(&sig[..48]);
        b[0x2e8..0x318].copy_from_slice(&sig[48..]);
        b
    }
}
fn snp_case(report: &[u8], [ark, ask, vcek, crl]: [&Bytes; 4]) -> Case {
    Case {
        raw: report.to_vec(),
        root: ark.clone(),
        crl: crl.clone(),
        signer: vcek.clone(),
        info: ask.clone(),
        policy: [
            &report[0x50..0xc0],
            &report[0x180..0x188],
            &[u8::from(report[0x188] == 26)],
        ]
        .concat(),
        ..Case::new(Kind::Snp)
    }
}
fn snp_policies(lab: &Lab, r: &mut SplitMix, [ark, ask]: [Signer; 2]) -> Batch {
    let mut batch = Batch::default();
    let amd = Amd {
        vcek: lab.ec(r, "vcek", Alg::P384),
        ark,
        ask,
    };
    let ask_serial = serial(r);
    let root = lab.cert(&amd.ark, amd.ark.subject(), &serial(r), CURRENT, &ca_ext(1));
    let ca = lab.cert(
        &amd.ark,
        amd.ask.subject(),
        &ask_serial,
        CURRENT,
        &ca_ext(0),
    );
    let crl = lab.crl(&amd.ark, &serial(r), None);
    let revoked = lab.crl(&amd.ark, &ask_serial, None);
    for (name, cpu) in [("Milan", [25, 1]), ("Genoa", [25, 17]), ("Turin", [26, 2])] {
        let spec = Snp::new(r, cpu);
        let vcek = amd.cert(lab, &spec);
        let build = |change: &dyn Fn(&mut Snp)| {
            let mut s = spec.clone();
            change(&mut s);
            snp_case(&amd.report(lab, &s), [&root, &ca, &vcek, &crl])
        };
        let good = build(&|_| ());
        batch.some(&format!("{name} v5"), good.clone());
        let mut dirty = [0; 152];
        dirty[1 + r.pick(150)] = r.byte(1);
        let (mut first, mut last) = ([0; 152], [0; 152]);
        first[0] = r.byte(1);
        last[151] = r.byte(1);
        for reserved in [dirty, first, last] {
            batch.none(
                &format!("{name} v5 reserved byte"),
                build(&|s| s.reserved = reserved),
            );
        }
        // Older layouts reserve these fields and report no mitigation vectors.
        let filled: [u8; 152] = std::array::from_fn(|_| r.byte(1));
        for version in [0, 1, 2, 3, 4, 6] {
            let mut c = build(&|s| {
                s.version = version;
                s.reserved = if matches!(version, 2 | 3) {
                    filled
                } else {
                    [0; 152]
                };
            });
            c.policy.clone_from(&good.policy);
            // Version 2 has no CPUID fields, which Turin requires.
            let ok = version == 3 || version == 2 && !spec.turin();
            batch.0.push((format!("{name} v{version}"), c, ok));
        }
        batch.none(
            &format!("{name} as the other generation"),
            good.with(|c| c.policy[120] ^= 1),
        );
        batch.none(
            &format!("{name} as generation 2"),
            good.with(|c| c.policy[120] = 2),
        );
        // A signed report from the other family, under the unchanged policy.
        let foreign = if spec.turin() { [25, 1] } else { [26, 2] };
        let c = build(&|s| s.cpu = foreign);
        batch.none(
            &format!("{name} with a foreign CPU family"),
            c.with(|c| c.policy.clone_from(&good.policy)),
        );
        for &(_, at) in spec.components() {
            batch.none(
                &format!("{name} TCB byte {at} below the floor"),
                good.with(|c| c.policy[112 + at] += 1),
            );
        }
        batch.none(
            &format!("{name} expected report data"),
            good.with(|c| r.flip(&mut c.policy[..64])),
        );
        batch.none(
            &format!("{name} expected measurement"),
            good.with(|c| r.flip(&mut c.policy[64..112])),
        );
        batch.none(
            &format!("{name} revoked ASK"),
            good.with(|c| c.crl.clone_from(&revoked)),
        );
    }
    batch
}

struct Intel<'a> {
    /// Root, platform CA, PCK, quote attestation key and TCB signer.
    keys: &'a [Signer; 5],
    pck: Bytes,
}
#[derive(Clone)]
struct Quote {
    data: [u8; 64],
    mrtd: [u8; 48],
    /// `tee_tcb_svn[1]`, the TDX module major version.
    version: u8,
    module: [u8; 48],
    seam: u8,
    td: u8,
    misc: u8,
    signer: [u8; 32],
    /// MRSEAM, then MRCONFIGID through RTMR3.
    mrseam: [u8; 48],
    rest: [u8; 336],
}
impl Intel<'_> {
    fn quote(&self, lab: &Lab, s: &Quote) -> Bytes {
        let [_, _, pck, key, _] = self.keys;
        let mut q = vec![0; 1229];
        q[..8].copy_from_slice(&[4, 0, 2, 0, 129, 0, 0, 0]);
        q[48..64].fill(3);
        q[49] = s.version;
        q[64..112].copy_from_slice(&s.mrseam);
        q[112..160].copy_from_slice(&s.module);
        q[160] = s.seam;
        q[168..170].copy_from_slice(&[s.td, 1]);
        q[176] = 3;
        q[184..232].copy_from_slice(&s.mrtd);
        q[232..568].copy_from_slice(&s.rest);
        q[568..632].copy_from_slice(&s.data);
        q[700..764].copy_from_slice(&key.spki[key.spki.len() - 64..]);
        q[764] = 6;
        // The QE report body starts at 770, with MISCSELECT at offset 16.
        q[786] = s.misc;
        q[898..930].copy_from_slice(&s.signer);
        q[1026] = 2;
        q[1028] = 6;
        q[1218] = 3;
        q[1220..1224].copy_from_slice(&[17, 18, 19, 5]);
        let digest = lab.digest("-sha256", &[&q[700..764], &q[1220..1223]].concat());
        q[1090..1122].copy_from_slice(&digest);
        let sig = lab.scalars(key, &q[..632]);
        q[636..700].copy_from_slice(&sig);
        let sig = lab.scalars(pck, &q[770..1154]);
        q[1154..1218].copy_from_slice(&sig);
        q.extend(&self.pck);
        let n = u32::try_from(q.len()).unwrap();
        for (at, base) in [(632, 636), (766, 770), (1225, 1229)] {
            q[at..at + 4].copy_from_slice(&(n - base).to_le_bytes());
        }
        q
    }
    fn envelope(&self, lab: &Lab, member: &str, body: &str) -> String {
        let sig = to_hex(&lab.scalars(&self.keys[4], body.as_bytes()));
        format!(r#"{{"{member}":{body},"signature":"{sig}"}}"#)
    }
}
/// An SVN level followed by a permissive `UpToDate` level.
fn levels(svn: u8, status: &str) -> String {
    format!(
        r#"[{{"tcb":{{"isvsvn":{svn}}},"tcbStatus":"{status}"}},{{"tcb":{{"isvsvn":0}},"tcbStatus":"UpToDate"}}]"#
    )
}
/// Two SVN levels in exactly this document order.
fn ordered(levels: [(u8, &str); 2]) -> String {
    let [a, b] = levels
        .map(|(svn, status)| format!(r#"{{"tcb":{{"isvsvn":{svn}}},"tcbStatus":"{status}"}}"#));
    format!("[{a},{b}]")
}
/// A platform level that matches the quote only from TDX component `start`.
fn platform(start: usize, pcesvn: u8) -> String {
    let list = |svn: &dyn Fn(usize) -> u8| {
        let items: Vec<_> = (0..16)
            .map(|i| format!(r#"{{"svn":{}}}"#, svn(i)))
            .collect();
        items.join(",")
    };
    format!(
        r#"{{"tcb":{{"sgxtcbcomponents":[{}],"pcesvn":{pcesvn},"tdxtcbcomponents":[{}]}},"tcbStatus":"UpToDate"}}"#,
        list(&|_| 5),
        list(&|i| match i {
            _ if i < start => 255,
            1 => 0,
            _ => 3,
        })
    )
}
fn pcs_case(
    raw: Bytes,
    [root, crl, crl2, signer]: [&Bytes; 4],
    [info, qe]: [&str; 2],
    floor: u32,
) -> Case {
    Case {
        policy: [&raw[568..632], &raw[184..232], &floor.to_le_bytes()].concat(),
        raw,
        root: root.clone(),
        crl: crl.clone(),
        crl2: crl2.clone(),
        signer: signer.clone(),
        info: info.into(),
        qe: qe.into(),
        ..Case::new(Kind::Pcs)
    }
}
/// The only subject commonName that may sign PCS collateral.
const NAME: &str = "Intel SGX TCB Signing";
const DATES: [&str; 2] = ["2025-01-01T00:00:00Z", "2030-01-01T00:00:00Z"];
/// The `tcbEvaluationDataNumber` of the QE identity, below that of `TcbInfo`.
const FLOOR: u32 = 11;
fn pcs_policies(lab: &Lab, r: &mut SplitMix) -> Batch {
    let mut batch = Batch::default();
    let names = [
        "tdx-root",
        "tdx-platform",
        "tdx-pck",
        "tdx-quote",
        "tcb-signer",
    ];
    let keys = names.map(|n| lab.ec(r, n, Alg::P256));
    let [root, ca, pck, _, signer] = &keys;
    let [ca_serial, signer_serial] = [serial(r), serial(r)];
    let (fmspc, pceid) = (r.array::<6>(), r.array::<2>());
    let id = [42, 134, 72, 134, 248, 77, 1, 13, 1];
    let pair = |suffix: &[u8], value| seq(&[oid(&[&id[..], suffix].concat()), value]);
    let mut tcb: Vec<_> = (1..=16).map(|i| pair(&[2, i], int(5))).collect();
    tcb.push(pair(&[2, 17], int(7)));
    let sgx = seq(&[
        pair(&[1], der(4, &r.array::<16>())),
        pair(&[2], seq(&tcb)),
        pair(&[3], der(4, &pceid)),
        pair(&[4], der(4, &fmspc)),
    ]);
    let leaf_ext = [usage([7, 128]), ext(&id, false, &sgx)];
    let root_der = lab.cert(root, root.subject(), &serial(r), CURRENT, &ca_ext(1));
    let chain = [
        lab.cert(ca, pck.subject(), &serial(r), CURRENT, &leaf_ext),
        lab.cert(root, ca.subject(), &ca_serial, CURRENT, &ca_ext(0)),
    ];
    let pck_crl = lab.crl(ca, &serial(r), None);
    let root_crl = lab.crl(root, &serial(r), None);
    let signing = |subject: Bytes| {
        let extensions = [ext(&[85, 29, 19], true, &seq(&[])), usage([7, 128])];
        let subject = (subject, &signer.spki[..]);
        let cert = lab.cert(root, subject, &signer_serial, CURRENT, &extensions);
        pems(&[cert, root_der.clone()])
    };
    let signing_chain = signing(dn(NAME));
    let trust = [&root_der, &pck_crl, &root_crl, &signing_chain];

    // Version 0 selects the base module and version 1 the TDX_01 identity.
    let modules: [[u8; 48]; 2] = [r.array(), r.array()];
    let spec = Quote {
        data: r.array(),
        mrtd: r.array(),
        version: 0,
        module: modules[0],
        seam: 0,
        td: 0,
        misc: 0,
        signer: r.array(),
        mrseam: r.array(),
        rest: r.array(),
    };
    let module = |m: &[u8]| {
        format!(
            r#""mrsigner":"{}","attributes":"{}","attributesMask":"{}""#,
            to_hex(m),
            "00".repeat(8),
            "ff".repeat(8)
        )
    };
    let [issue, next] = DATES;
    let dates = format!(r#""issueDate":"{issue}","nextUpdate":"{next}""#);
    let identity = format!(
        r#"{{"id":"TDX_01",{},"tcbLevels":{}}}"#,
        module(&modules[1]),
        levels(3, "UpToDate")
    );
    let bodies = [0, 2].map(|start| {
        format!(
            r#"{{"id":"TDX","version":3,{dates},"tcbEvaluationDataNumber":12,"tcbType":0,"fmspc":"{}","pceId":"{}","tdxModule":{{{}}},"tcbLevels":[{},{}],"tdxModuleIdentities":[{identity}]}}"#,
            to_hex(&fmspc),
            to_hex(&pceid),
            module(&modules[0]),
            platform(start, 7),
            platform(start, 1)
        )
    });
    let qe_body = format!(
        r#"{{"id":"TD_QE","version":2,{dates},"tcbEvaluationDataNumber":{FLOOR},"mrsigner":"{}","isvprodid":2,"attributes":"{}","attributesMask":"{}","miscselect":"00000000","miscselectMask":"FFFFFFFF","tcbLevels":{}}}"#,
        to_hex(&spec.signer),
        "00".repeat(16),
        "ff".repeat(16),
        levels(6, "UpToDate")
    );
    let intel = Intel {
        pck: pems(&chain),
        keys: &keys,
    };
    let sign_info = |body: &str| Bytes::from(intel.envelope(lab, "tcbInfo", body));
    let sign_qe = |body: &str| Bytes::from(intel.envelope(lab, "enclaveIdentity", body));
    let info = bodies.each_ref().map(|b| intel.envelope(lab, "tcbInfo", b));
    let qe = intel.envelope(lab, "enclaveIdentity", &qe_body);
    let good: [Case; 2] = std::array::from_fn(|v| {
        let mut s = spec.clone();
        s.version = u8::try_from(v).unwrap();
        s.module = modules[v];
        pcs_case(intel.quote(lab, &s), trust, [&info[v], &qe], FLOOR)
    });
    for (c, name) in good.iter().zip(["base module", "TDX_01"]) {
        batch.some(name, c.clone());
        batch.none(
            &format!("{name}, expected_report_data"),
            c.with(|c| r.flip(&mut c.policy[..64])),
        );
        batch.none(
            &format!("{name}, expected_mrtd"),
            c.with(|c| r.flip(&mut c.policy[64..112])),
        );
        batch.none(
            &format!("{name}, evaluation number floor"),
            c.with(|c| c.policy[112..116].copy_from_slice(&(FLOOR + 1).to_le_bytes())),
        );
    }

    // Edits of the signed TcbInfo body for one module version.
    let mut tcb_info = |label: &str, v: usize, ok, from: &str, to: &str| {
        let info = sign_info(&edit(&bodies[v], from, to));
        batch
            .0
            .push((label.into(), good[v].with(|c| c.info = info), ok));
    };
    let other = |b: &[u8]| {
        let mut b = b.to_vec();
        b[0] ^= 1;
        to_hex(&b)
    };
    let hex_of = |v: usize| to_hex(&modules[v]);
    let required = [r#""attributes":"00"#, r#""attributes":"01"#];
    let (old, up) = (levels(3, "OutOfDate"), levels(3, "UpToDate"));
    let bad_module = |from: &str, to: &str| edit(&identity, from, to);
    for (label, v, ok, from, to) in [
        (
            "base module mrsigner",
            0,
            false,
            hex_of(0),
            other(&modules[0]),
        ),
        (
            "base module attributes",
            0,
            false,
            required[0].into(),
            required[1].into(),
        ),
        (
            "base mrsigner is unused by TDX_01",
            1,
            true,
            hex_of(0),
            other(&modules[0]),
        ),
        (
            "TDX_01 mrsigner is unused by the base",
            0,
            true,
            hex_of(1),
            other(&modules[1]),
        ),
        ("missing TDX_01", 1, false, "TDX_01".into(), "TDX_02".into()),
        (
            "duplicate TDX_01",
            1,
            false,
            identity.clone(),
            format!("{identity},{identity}"),
        ),
        ("TDX_01 mrsigner", 1, false, hex_of(1), other(&modules[1])),
        (
            "TDX_01 attributes",
            1,
            false,
            identity.clone(),
            bad_module(required[0], required[1]),
        ),
        (
            "TDX_01 OutOfDate",
            1,
            false,
            identity.clone(),
            bad_module(&up, &old),
        ),
        (
            "TDX_01 skips a higher OutOfDate level",
            1,
            true,
            identity.clone(),
            bad_module(&up, &levels(4, "OutOfDate")),
        ),
    ] {
        tcb_info(label, v, ok, &from, &to);
    }
    // Module version 1 compares platform components from index 2.
    let level = platform(2, 7);
    let stale = edit(&level, "UpToDate", "OutOfDate");
    let (head, tdx) = stale.split_once("tdxtcbcomponents").unwrap();
    let above = format!(
        "{head}tdxtcbcomponents{}",
        edit(tdx, r#""svn":3"#, r#""svn":4"#)
    );
    for (label, ok, to) in [
        ("platform OutOfDate from index 2", false, &stale),
        ("platform skips a higher index 2", true, &above),
    ] {
        tcb_info(label, 1, ok, &level, to);
    }
    // The quote meets both levels in each list. A verifier that sorts levels in
    // descending order, or seeks any UpToDate match, accepts the rejected ones.
    let (stale, current) = ((2, "OutOfDate"), (3, "UpToDate"));
    for (label, ok, list) in [
        ("TDX_01 lower OutOfDate first", false, [stale, current]),
        ("TDX_01 lower OutOfDate last", true, [current, stale]),
    ] {
        let to = bad_module(&up, &ordered(list));
        tcb_info(label, 1, ok, &identity, &to);
    }
    let lower = platform(2, 1)
        .replace(r#""svn":3"#, r#""svn":2"#)
        .replace(r#""svn":5"#, r#""svn":4"#)
        .replace("UpToDate", "OutOfDate");
    let both = format!("{level},{}", platform(2, 1));
    for (label, ok, to) in [
        (
            "platform lower OutOfDate first",
            false,
            format!("{lower},{level}"),
        ),
        (
            "platform lower OutOfDate last",
            true,
            format!("{level},{lower}"),
        ),
    ] {
        tcb_info(label, 1, ok, &both, &to);
    }
    tcb_info("base platform OutOfDate", 0, false, "UpToDate", "OutOfDate");
    for v in [0, 1] {
        tcb_info("fmspc", v, false, &to_hex(&fmspc), &other(&fmspc));
        let [from, to] = [to_hex(&pceid), other(&pceid)].map(|s| format!(r#""pceId":"{s}""#));
        tcb_info("pceId", v, false, &from, &to);
    }

    // Quote bits that no Intel mask may waive.
    let zero = |body: &str, bytes| body.replace(&"ff".repeat(bytes), &"00".repeat(bytes));
    let (open_info, open_qe) = (
        sign_info(&zero(&bodies[0], 8)),
        sign_qe(&zero(&qe_body, 16)),
    );
    for (label, seam, td, ok) in [
        ("zero masks", 0, 0, true),
        ("SEAM attributes under zero masks", 1 << r.pick(8), 0, false),
        ("TD DEBUG under zero masks", 0, 1, false),
        ("TD TUD bit under zero masks", 0, 2 << r.pick(7), false),
    ] {
        let mut s = spec.clone();
        (s.seam, s.td) = (seam, td);
        let c = good[0].with(|c| {
            c.raw = intel.quote(lab, &s);
            c.info.clone_from(&open_info);
            c.qe.clone_from(&open_qe);
        });
        batch.0.push((label.into(), c, ok));
    }

    let mut s = spec.clone();
    s.misc = 1;
    let misc = good[0].with(|c| c.raw = intel.quote(lab, &s));
    batch.none("MISCSELECT bit 0", misc.clone());
    let mask = r#""miscselectMask":"FFFFFFFF""#;
    let value = r#""miscselect":"00000000""#;
    let first = levels(6, "UpToDate");
    for (label, base, ok, from, to) in [
        (
            "raw little-endian mask",
            &misc,
            true,
            mask,
            r#""miscselectMask":"FEFFFFFF""#,
        ),
        (
            "raw little-endian value",
            &misc,
            true,
            value,
            r#""miscselect":"01000000""#,
        ),
        (
            "byte-reversed mask",
            &misc,
            false,
            mask,
            r#""miscselectMask":"FFFFFFFE""#,
        ),
        (
            "byte-reversed value",
            &misc,
            false,
            value,
            r#""miscselect":"00000001""#,
        ),
        (
            "QE first match OutOfDate",
            &good[0],
            false,
            &first,
            &levels(6, "OutOfDate"),
        ),
        (
            "QE first match Revoked",
            &good[1],
            false,
            &first,
            &levels(6, "Revoked"),
        ),
        (
            "QE skips a higher Revoked level",
            &good[0],
            true,
            &first,
            &levels(7, "Revoked"),
        ),
        // The quote's QE has SVN 6 and meets both levels.
        (
            "QE lower OutOfDate first",
            &good[0],
            false,
            &first,
            &ordered([(5, "OutOfDate"), (6, "UpToDate")]),
        ),
        (
            "QE lower OutOfDate last",
            &good[0],
            true,
            &first,
            &ordered([(6, "UpToDate"), (5, "OutOfDate")]),
        ),
    ] {
        let qe = sign_qe(&edit(&qe_body, from, to));
        batch.0.push((label.into(), base.with(|c| c.qe = qe), ok));
    }

    // The same envelope faults for each of the two documents.
    for (name, member, body, doc) in [
        ("TcbInfo", "tcbInfo", &bodies[0], &info[0]),
        ("QE identity", "enclaveIdentity", &qe_body, &qe),
    ] {
        let mut add = |label: &str, ok, text: String| {
            let c = good[0].with(|c| {
                *(if member == "tcbInfo" {
                    &mut c.info
                } else {
                    &mut c.qe
                }) = text.into();
            });
            batch.0.push((format!("{name} {label}"), c, ok));
        };
        let envelope = |body: &str| intel.envelope(lab, member, body);
        add("signed again", true, envelope(body));
        add(
            "expired",
            false,
            envelope(&edit(body, next, "2027-01-15T07:59:59Z")),
        );
        add(
            "not yet valid",
            false,
            envelope(&edit(body, issue, "2027-01-15T08:00:01Z")),
        );
        let number = r#""tcbEvaluationDataNumber":1"#;
        let below = edit(body, number, r#""tcbEvaluationDataNumber":"#);
        add("evaluation number below the floor", false, envelope(&below));
        let at = doc.rfind(":\"").unwrap() + 2 + r.pick(128);
        let digit = if &doc[at..=at] == "0" { "1" } else { "0" };
        add(
            "tampered signature",
            false,
            format!("{}{digit}{}", &doc[..at], &doc[at + 1..]),
        );
        add(
            "tampered body",
            false,
            edit(doc, r#""version":"#, r#""version": "#),
        );
        add("escaped member", false, escape(doc));
        add(
            "escaped signed key",
            false,
            envelope(&edit(body, "{", r#"{"x":{"\u0041":1},"#)),
        );
        add(
            "unknown signed key",
            true,
            envelope(&edit(body, "{", r#"{"x":{"A":1},"#)),
        );
        add("duplicate member", false, duplicate(doc, false));
        add("duplicate signature", false, duplicate(doc, true));
        let id = &body[1..body.find(',').unwrap()];
        add(
            "duplicate signed key",
            false,
            envelope(&edit(body, "{", &format!("{{{id},"))),
        );
        add("BOM", false, format!("\u{feff}{doc}"));
        add("trailing garbage", false, format!("{doc}{{}}"));
    }

    let (cn, ou) = (attribute(3, NAME), attribute(11, "x"));
    let processor = dn("Intel SGX PCK Processor CA");
    // DER SET OF sorts the shorter OU before the CN.
    let combined = seq(&[der(49, &[ou.clone(), cn.clone()].concat())]);
    let separate = seq(&[der(49, &ou), der(49, &cn)]);
    for (label, subject, ok) in [
        ("TCB signer CN of the PCK Processor CA", processor, false),
        ("TCB signer CN in a multi-attribute RDN", combined, false),
        ("TCB signer CN beside a separate OU", separate, true),
    ] {
        let signer = signing(subject);
        batch
            .0
            .push((label.into(), good[0].with(|c| c.signer = signer), ok));
    }
    let revoked = lab.crl(root, &signer_serial, None);
    batch.none("revoked TCB signer", good[0].with(|c| c.crl2 = revoked));
    let revoked = lab.crl(root, &ca_serial, None);
    batch.none("revoked platform CA", good[0].with(|c| c.crl2 = revoked));
    batch
}
fn lane2(lab: &Lab, seed: u64, rsa: [Signer; 2]) {
    let start = Instant::now();
    let rng = |salt| SplitMix(seed ^ 0x6c61_6e65_3200_0000 ^ salt);
    let batches = thread::scope(|s| {
        [
            s.spawn(|| gpu_policies(lab, &mut rng(1))),
            s.spawn(|| snp_policies(lab, &mut rng(2), rsa)),
            s.spawn(|| pcs_policies(lab, &mut rng(3))),
        ]
        .map(|t| t.join().unwrap())
    });
    eprintln!("lane 2 evidence signed in {:?}", start.elapsed());
    // Pin each family, so that one cannot shrink or vanish behind the others.
    for (batch, (kind, accepts, rejects)) in
        batches
            .iter()
            .zip([(Kind::Gpu, 5, 42), (Kind::Snp, 8, 53), (Kind::Pcs, 18, 58)])
    {
        assert!(batch.0.iter().all(|c| c.1.kind == kind), "{kind:?} family");
        let accepted = batch.0.iter().filter(|c| c.2).count();
        let counts = (accepted, batch.0.len() - accepted);
        eprintln!(
            "lane 2 {kind:?}: {} accepts, {} rejects",
            counts.0, counts.1
        );
        assert_eq!(
            counts,
            (accepts, rejects),
            "SILEX_SIM_SEED={seed} lane=2-signed-policy: {kind:?} accepts and rejects"
        );
    }
    let batch = Batch(batches.into_iter().flat_map(|b| b.0).collect());
    batch.check(lab, seed, "2-signed-policy");
}

/// A probe with correct results must still fail on a bad exit or surplus output.
#[test]
fn probe_faults() {
    let lab = Lab::new("probe-faults");
    for (i, (body, expected)) in [
        ("puts(\"a\");puts(\"b\");return 0;", &[][..]),
        ("puts(\"a\");puts(\"b\");return 3;", &["after 2 lines"]),
        (
            "puts(\"a\");puts(\"b\");puts(\"c\");return 0;",
            &["3 lines for 2 frames"],
        ),
        (
            "puts(\"a\");puts(\"b\");puts(\"c\");return 3;",
            &["after 3 lines", "3 lines for 2 frames"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mode = format!("-fake-{i}");
        let source = format!("#include <stdio.h>\nint main(void){{{body}}}\n");
        fs::write(lab.0.join("fake.c"), source).unwrap();
        lab.run("cc", &["fake.c", "-o", &format!("probe{mode}")], &[]);
        let (lines, faults) = lab.replay(&mode, "faults", &[vec![], vec![]]);
        assert_eq!(lines[..2], ["a", "b"]);
        assert_eq!(faults.len(), expected.len(), "{body}: {faults:?}");
        for (fault, want) in faults.iter().zip(expected) {
            assert!(fault.contains(want), "{body}: {fault}");
        }
    }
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
    thread::scope(|s| {
        s.spawn(|| lane1(&lab, seed));
        lane2(&lab, seed, signers);
    });
    eprintln!("lanes 1 and 2 in {:?}", start.elapsed());
}

// ---- Lane 3 ----

const PAGE: u64 = 4096;
const BASE: u64 = 0x0010_0000;
const LIMIT: u64 = 0x0100_0000;
const NX: u64 = 1 << 63;
/// The page that holds the TDX reset vector.
const RESET: u64 = 0xffff_f000;
const X86: &str = "x86_64-unknown-none-elf";
const I386: &str = "i386-unknown-none-elf";
#[derive(Clone, Copy, PartialEq, Debug)]
enum Tee {
    Snp,
    Tdx,
}
impl Tee {
    fn flag(self) -> &'static str {
        match self {
            Self::Snp => "--boot-tee=sev-snp",
            Self::Tdx => "--boot-tee=tdx",
        }
    }
    fn format(self) -> boot_image::Format {
        match self {
            Self::Snp => boot_image::Format::IgvmSevSnp,
            Self::Tdx => boot_image::Format::IgvmTdx,
        }
    }
    /// The private-memory bit that page tables must set.
    fn c_bit(self) -> u64 {
        match self {
            Self::Snp => 1 << 51,
            // The TDX shared bit is 47, and private entries leave it clear.
            Self::Tdx => 0,
        }
    }
}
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
fn read_igvm(b: &[u8], tee: Tee) -> (Pages<'_>, Option<&[u8]>) {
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
    // Compatibility mask 1, highest VTL 0, platform type and version 1.
    let (platform, boundary, policy) = match tee {
        Tee::Snp => (2, 0, 0x0003_0000),
        Tee::Tdx => (3, 1 << 47, 2),
    };
    assert_eq!([24, 28].map(|o| u32_at(b, o)), [0x0001, 16]);
    assert_eq!(b[32..40], [1, 0, 0, 0, 0, platform, 1, 0], "platform");
    assert_eq!(u64_at(b, 40), boundary, "shared GPA boundary");
    assert_eq!([48, 52].map(|o| u32_at(b, o)), [0x0101, 16]);
    assert_eq!([56, 64].map(|o| u64_at(b, o)), [policy, 1], "policy");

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
                let reset = tee == Tee::Tdx && gpa == RESET;
                assert!(
                    gpa.is_multiple_of(PAGE) && (reset || (BASE..LIMIT).contains(&gpa)),
                    "{gpa:#x}"
                );
                // No flag may mark a page as shared or unmeasured.
                assert_eq!((u32_at(body, 16), u16_at(body, 22)), (0, 0));
                let data_type = u16_at(body, 20);
                assert!(data_type == 0 || (data_type <= 2 && data.is_none()));
                let old = pages.insert(gpa, (data_type, data));
                assert!(old.is_none(), "duplicate page {gpa:#x}");
            }
            0x0304 if tee == Tee::Snp => {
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
    assert_eq!(context.is_some(), tee == Tee::Snp, "one VP_CONTEXT for SNP");
    (pages, context)
}
/// Compare the whole VMSA, so every byte without a listed value must be zero.
fn check_vmsa(vmsa: &[u8], root: u64, top: u64) {
    let idt = root + 11 * PAGE;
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
        (0x150, root | Tee::Snp.c_bit()),
        (0x158, 0x8001_0033),           // CR0: PE, MP, ET, NE, WP and PG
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
/// Walk all four levels. Record each table once and each leaf with its flags.
fn walk(
    (pages, c_bit): (&Pages, u64),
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
        let private = 1 << 51 | 1 << 47;
        assert_eq!(raw & (private | 1), c_bit | 1, "privacy at shift {shift}");
        let va = prefix | (i as u64) << shift;
        let addr = raw & 0x0007_ffff_ffff_f000;
        if shift == 12 {
            assert_eq!(addr, va, "identity map");
            leaves.insert(va, raw & !addr & !c_bit);
        } else {
            assert_eq!(raw, addr | c_bit | 3, "table entry");
            walk((pages, c_bit), addr, shift - 9, va, tables, leaves);
        }
    }
}
/// Find an LLVM disassembler, including the one beside a Homebrew or Xcode clang.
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
        .map(|o| PathBuf::from(String::from_utf8(o.stdout).unwrap().trim()));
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
impl Lab {
    /// Disassemble raw code. Branch targets are relative to its first byte.
    fn disassemble(&self, tool: &str, code: &[u8], triple: &str) -> Vec<String> {
        fs::write(self.0.join("code.bin"), code).unwrap();
        fs::write(self.0.join("code.s"), ".text\n.incbin \"code.bin\"\n").unwrap();
        self.run(
            "clang",
            &["-target", triple, "-c", "code.s", "-o", "code.o"],
            &[],
        );
        let flags = [
            "-d",
            "-z",
            "--no-show-raw-insn",
            "--x86-asm-syntax=intel",
            "--print-imm-hex",
            "code.o",
        ];
        let text = String::from_utf8(self.run(tool, &flags, &[])).unwrap();
        text.lines()
            .filter_map(|line| {
                let (addr, op) = line.trim().split_once(':')?;
                usize::from_str_radix(addr, 16).ok()?;
                let op = op.split(" <").next().unwrap();
                let words: Vec<_> = op.split_whitespace().collect();
                Some(words.join(" ").replace("lgdtd ", "lgdt "))
            })
            .collect()
    }
}
/// Where the program must be in every image, derived only from its ELF object.
struct Program {
    /// The guest-physical address of `silex_main`.
    main: u64,
    /// The bytes of `silex_main`, with None where a relocation applies.
    body: Vec<Option<u8>>,
}
impl Program {
    /// The entry stub occupies 1024 bytes. The memset, memcpy, memmove and memcmp
    /// helpers follow, and then the executable sections in object order.
    const TEXT: u64 = BASE + 1024 + 14 + 9 + 26 + 20;
    fn new(elf: &[u8]) -> Self {
        let size = |b: &[u8], o: usize| usize::try_from(u64_at(b, o)).unwrap();
        assert_eq!(elf[..6], *b"\x7fELF\x02\x01", "little-endian ELF64");
        let sections: Vec<_> = elf[size(elf, 40)..]
            .chunks_exact(64)
            .take(usize::from(u16_at(elf, 60)))
            .collect();
        let data = |s: &[u8]| &elf[size(s, 24)..size(s, 24) + size(s, 32)];
        let symtab = sections.iter().find(|s| u32_at(s, 4) == 2).unwrap();
        let strings = data(sections[u32_at(symtab, 40) as usize]);
        let found: Vec<_> = data(symtab)
            .chunks_exact(24)
            .filter(|s| strings[u32_at(s, 0) as usize..].starts_with(b"silex_main\0"))
            .collect();
        let [symbol] = found[..] else {
            panic!("{} silex_main symbols", found.len())
        };
        assert_eq!(symbol[4], 0x12, "silex_main is a global function");
        let home = usize::from(u16_at(symbol, 6));
        let mut addr = Self::TEXT;
        for (i, s) in sections.iter().enumerate() {
            // SHT_PROGBITS with SHF_EXECINSTR.
            if u32_at(s, 4) != 1 || u64_at(s, 8) & 4 == 0 {
                continue;
            }
            addr = addr.next_multiple_of(u64_at(s, 48).max(1));
            if i == home {
                break;
            }
            addr += u64_at(s, 32);
        }
        let mut text: Vec<_> = data(sections[home]).iter().copied().map(Some).collect();
        for rela in &sections {
            if u32_at(rela, 4) == 4 && u32_at(rela, 44) as usize == home {
                for r in data(rela).chunks_exact(24) {
                    // Only R_X86_64_64 is eight bytes wide.
                    let width = if u32_at(r, 8) == 1 { 8 } else { 4 };
                    text[size(r, 0)..][..width].fill(None);
                }
            }
        }
        let (start, len) = (size(symbol, 8), size(symbol, 16));
        assert!(len > 0, "silex_main is empty");
        Self {
            main: addr + start as u64,
            body: text[start..start + len].to_vec(),
        }
    }
}
/// Check the reset vector and entry path of a TDX image, which must call `main`.
/// Return the address of its fatal handler.
fn check_tdx_entry(lab: &Lab, tool: &str, pages: &Pages, code: &[u8], root: u64, main: u64) -> u64 {
    let (idt, top) = (root + 11 * PAGE, root_stack(code));
    let reset = pages[&RESET].1.unwrap();
    assert!(
        reset[..0xff0]
            .iter()
            .chain(&reset[0xff5..])
            .all(|&v| v == 0xcc)
    );
    assert_eq!(reset[0xff0], 0xe9, "jmp rel32 at the reset vector");
    let target = 0xffff_fff5_u32.wrapping_add(u32_at(reset, 0xff1));
    assert_eq!(u64::from(target), BASE);

    // Flat 32-bit code enables paging and jumps to the 64-bit entry.
    let start = 44;
    let long = BASE + start as u64;
    assert_eq!(
        lab.disassemble(tool, &code[..start], I386),
        [
            format!("lgdt [{:#x}]", idt + 536),
            "mov eax, cr4".into(),
            "or eax, 0x620".into(),
            "mov cr4, eax".into(),
            format!("mov eax, {root:#x}"),
            "mov cr3, eax".into(),
            "mov eax, cr0".into(),
            "or eax, 0x80010000".into(),
            "mov cr0, eax".into(),
            format!("ljmp 0x8, {long:#x}"),
        ]
    );
    let (fatal, park, size) = (0x59, 0x70, 0x73);
    let body = &code[start..start + size];
    assert!(code[start + size..1024].iter().all(|&v| v == 0), "padding");
    // CALL rel32 ends where the fatal handler starts.
    let target = long + fatal + u64::from(u32_at(body, 0x55));
    assert_eq!(body[0x54], 0xe8, "call rel32");
    assert_eq!(target, main, "TDX call target is silex_main");
    let ops = lab.disassemble(tool, body, X86);
    let at = |op: &str| {
        let mut found = ops.iter().enumerate().filter(|(_, o)| o.starts_with(op));
        let (first, _) = found.next().unwrap_or_else(|| panic!("no {op}: {ops:?}"));
        first
    };
    // TDG.VP.INFO returns the VCPU index in R9[31:0]. The next instruction
    // tests it, and every nonzero index branches to the parking loop. Only
    // index 0 falls through to the stack load and the call to main.
    let info = at("tdcall");
    assert_eq!(ops[info - 7], "mov eax, 0x1", "TDG.VP.INFO leaf");
    assert_eq!(ops[info + 1], "test r9d, r9d");
    assert_eq!(ops[info + 2], format!("jne {park:#x}"));
    let (stack, call) = (at("mov rsp"), at("call"));
    assert!(info + 2 < stack && stack + 1 == call, "{ops:?}");
    let uses_stack = |op: &String| {
        ["push", "pop", "call", "ret", "enter", "leave", "int"]
            .iter()
            .any(|p| op.starts_with(p))
            || ["rsp", "esp", "rbp", "ebp"].iter().any(|r| op.contains(r))
    };
    assert!(!ops[..stack].iter().any(uses_stack), "{ops:?}");
    // The parking loop is `cli; jmp` to itself, without a stack access.
    assert_eq!(body[park..], [0xfa, 0xeb, 0xfe]);
    assert_eq!(ops[ops.len() - 2..], ["cli", "jmp 0x71"]);
    assert_eq!(
        ops,
        [
            "mov ax, 0x10",
            "mov ds, eax",
            "mov es, eax",
            "mov ss, eax",
            &format!("lidt [{:#x}]", idt + 544),
            "mov eax, 0x1",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "tdcall",
            "test r9d, r9d",
            "jne 0x70",
            "test rax, rax",
            "jne 0x59",
            "and ecx, 0x3f",
            "cmp ecx, 0x30",
            "jne 0x59",
            "test edx, 0x1",
            "jne 0x59",
            "test edx, 0x10000000",
            "je 0x59",
            &format!("mov rsp, {top:#x}"),
            &format!("call {:#x}", main - long),
            "xor eax, eax",
            "mov ecx, 0x1c00",
            "xor r10d, r10d",
            "mov r11d, 0x10003",
            "xor r12d, r12d",
            "tdcall",
            "cli",
            "jmp 0x71",
        ]
    );
    long + fatal
}
/// The stack top that the TDX entry loads into RSP.
fn root_stack(code: &[u8]) -> u64 {
    assert_eq!(code[44 + 0x4d..44 + 0x50], [0x48, 0xc7, 0xc4], "mov rsp");
    u64::from(u32_at(code, 44 + 0x50))
}
/// Check the entry path of an SNP image in the same way.
fn check_snp_entry(lab: &Lab, tool: &str, code: &[u8], main: u64) -> u64 {
    let target = BASE + 5 + u64::from(u32_at(code, 1));
    assert_eq!(code[0], 0xe8, "call rel32");
    assert_eq!(target, main, "SNP call target is silex_main");
    assert!(code[25..1024].iter().all(|&v| v == 0), "padding");
    assert_eq!(code[19..23], [0xf3, 0x0f, 1, 0xd9], "VMGEXIT");
    let mut ops = lab.disassemble(tool, &code[..25], X86);
    // LLVM versions print the F3 prefix of VMGEXIT differently.
    ops.retain(|op| op != "rep");
    ops[5] = ops[5]
        .replace("rep vmmcall", "vmgexit")
        .replace("vmmcall", "vmgexit");
    assert_eq!(
        ops,
        [
            &format!("call {:#x}", main - BASE),
            "mov ecx, 0xc0010130",
            "mov eax, 0x100",
            "xor edx, edx",
            "wrmsr",
            "vmgexit",
            "jmp 0x17",
        ]
    );
    BASE + 5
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
fn inspect(
    lab: &Lab,
    tool: &str,
    image: &[u8],
    shape: &Shape,
    tee: Tee,
    writable: bool,
    elf: &Program,
) -> [u64; 2] {
    let (pages, vmsa) = read_igvm(image, tee);
    let entry = pages[&BASE].1.unwrap();
    let (root, top) = match vmsa {
        Some(v) => (u64_at(v, 0x150) & !tee.c_bit(), u64_at(v, 0x1d8)),
        None => (u64::from(u32_at(entry, 19)), root_stack(entry)),
    };
    let idt = root + 11 * PAGE;
    assert_eq!((root % PAGE, top % PAGE), (0, 0));
    if let Some(v) = vmsa {
        check_vmsa(v, root, top);
    }

    let mut tables = BTreeSet::new();
    let mut leaves = BTreeMap::new();
    let view = (&pages, tee.c_bit());
    walk(view, root, 39, 0, &mut tables, &mut leaves);
    assert!(
        pages.keys().filter(|&&a| a != RESET).eq(leaves.keys()),
        "launch pages equal mappings"
    );
    assert!(tables.into_iter().eq((root..idt).step_by(4096)));
    let stack_pages = shape.stack.div_ceil(PAGE) + 1;
    let stack = top - stack_pages * PAGE;
    let guard = stack - PAGE;
    assert!(!pages.contains_key(&guard), "guard page is mapped");
    let end = idt + if tee == Tee::Snp { 3 } else { 1 } * PAGE;
    assert!(end <= LIMIT);
    let reset = (tee == Tee::Tdx).then_some(RESET);
    let expected = (BASE..end).step_by(4096).filter(|&a| a != guard);
    assert!(
        pages.keys().copied().eq(expected.chain(reset)),
        "only the guard is absent"
    );

    // Permission bits are present 1, writable 2 and the no-execute bit.
    let exec = leaves.values().take_while(|&&f| f == 1).count() as u64;
    let ro = BASE + exec * PAGE;
    assert!(exec > 0 && ro < guard);
    for (&addr, &flags) in &leaves {
        assert!(flags & 2 == 0 || flags & NX != 0, "W^X at {addr:#x}");
        let want = match addr {
            _ if addr < ro => 1,
            _ if (stack..root).contains(&addr) => NX | 3,
            _ => NX | 1,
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
    let code = bytes(BASE..ro);
    let fatal = if tee == Tee::Tdx {
        // The pseudo-descriptors that LGDT and LIDT load.
        assert_eq!(u16_at(descriptors, 536), 23);
        assert_eq!(u64::from(u32_at(descriptors, 538)), idt + 512);
        assert_eq!(
            (u16_at(descriptors, 544), u64_at(descriptors, 546)),
            (511, idt)
        );
        check_tdx_entry(lab, tool, &pages, &code, root, elf.main)
    } else {
        check_snp_entry(lab, tool, &code, elf.main)
    };
    for (i, gate) in descriptors[..512].chunks_exact(16).enumerate() {
        assert_eq!(gate[2..6], [8, 0, 0, 0x8e], "gate {i} selector and type");
        assert_eq!(u32_at(gate, 12), 0);
        let target = u64::from(u16_at(gate, 0))
            | u64::from(u16_at(gate, 6)) << 16
            | u64::from(u32_at(gate, 8)) << 32;
        assert_eq!(target, fatal, "gate {i} target");
    }
    // The entry lists above contain no HLT. Neither may the compiled program.
    // Start at silex_main, as the zero padding between the linker's memory
    // helpers and the program would desynchronize a linear disassembly.
    let (helpers, program) = code.split_at(usize::try_from(elf.main - BASE).unwrap());
    assert!(program.len() >= elf.body.len());
    for (i, (actual, want)) in program.iter().zip(&elf.body).enumerate() {
        assert!(want.is_none_or(|v| v == *actual), "silex_main byte {i:#x}");
    }
    assert!(!helpers[1024..].contains(&0xf4), "HLT byte in the helpers");
    let ops = lab.disassemble(tool, program, X86);
    assert!(ops.len() > shape.unrolled);
    assert!(
        !ops.iter().any(|op| op.contains("hlt")),
        "HLT in the program"
    );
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
            // `source` needs a nonzero index.
            table: (0..table.max(2)).map(|_| r.next()).collect(),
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
        // The boot build drops unreachable exports, so main must use the table.
        // LLVM folds this atomic load, and folds the whole program to a constant
        // when the index is zero. Any other index keeps the table and the code.
        let mut start = r.pick(1000);
        if start.is_multiple_of(n) {
            start += 1;
        }
        format!(
            "module m\nconst TABLE:[u64;{n}]=[{}];\nfn mix(copy seed:u64)->u64 {{\n var x=seed;\n{steps} x\n}}\nfn main(sink root:RootCap)->i32 {{\n let cell=atomic_u32_new({}u32);\n let i=atomic_load(cell,Relaxed) as u64;\n (mix(TABLE[(i%{n}u64) as usize])&255u64) as i32\n}}\n",
            table.join(","),
            start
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
const BOOT: [&str; 7] = [
    "build",
    "--out=out",
    "--no-cache",
    "--release",
    "--freestanding",
    "--target=x86_64-unknown-none-elf",
    "--diag=json",
];
/// Build and check both TEE images of one seeded program.
fn check_shape(tool: &str, i: usize, shape: &Shape, source: &str, context: &str) -> [u64; 2] {
    let lab = Lab::new(&format!("igvm-{i}"));
    let limit = format!("--max-stack-bytes={}", shape.stack);
    let build = |opts: &[&str]| lab.silexc(&[&BOOT[..], &["m.sx", &limit], opts].concat());
    let object = |path: &str| (path.to_string(), fs::read(lab.0.join(path)).unwrap());
    let images = [Tee::Tdx, Tee::Snp].map(|tee| {
        fs::write(lab.0.join("m.sx"), source).unwrap();
        let image = || {
            build(&["--emit=exe", "--boot-format=igvm", tee.flag()]);
            object("out/m").1
        };
        let first = image();
        if i < 2 {
            let hashes = [first.clone(), image()].map(sha256::digest);
            assert_eq!(
                hashes[0], hashes[1],
                "{context} {tee:?}: repeat build SHA-256"
            );
        }
        (tee, first)
    });
    // Silex source has only immutable globals. Link the same program with
    // seeded .data and .bss through the production boot linker. An object
    // build needs the boot entry symbol that an executable build supplies.
    let entry = "export \"C\" fn silex_main()";
    let source = source.replace("fn main(sink root:RootCap)", entry);
    fs::write(lab.0.join("m.sx"), source).unwrap();
    build(&["--emit=obj"]);
    fs::write(lab.0.join("data.s"), shape.assembly()).unwrap();
    lab.run(
        "clang",
        &["-target", X86, "-c", "data.s", "-o", "data.o"],
        &[],
    );
    let objects = [object("out/m.o"), object("data.o")];
    let elf = Program::new(&objects[0].1);
    let counts = images.map(|(tee, first)| {
        let link = |objects: &[(String, Bytes)]| {
            boot_image::build(objects, tee.format(), shape.stack)
                .unwrap_or_else(|e| panic!("{context} {tee:?}: {e}"))
        };
        assert!(
            link(&objects[..1]) == first,
            "{context} {tee:?}: the CLI and linker images differ"
        );
        let counts = inspect(&lab, tool, &first, shape, tee, false, &elf);
        assert_eq!(
            counts,
            inspect(&lab, tool, &link(&objects), shape, tee, true, &elf)
        );
        counts
    });
    assert_eq!(counts[0], counts[1], "{context}: sections differ by TEE");
    counts[0]
}

#[test]
fn igvm() {
    let start = Instant::now();
    let seed = seed();
    let tool = objdump().to_str().unwrap().to_string();
    let mut r = SplitMix(seed ^ 0x6c61_6e65_3300_0000);
    let cases: [_; 8] = std::array::from_fn(|i| {
        let shape = Shape::new(&mut r, i);
        let source = shape.source(&mut r);
        let context = format!(
            "SILEX_SIM_SEED={seed} lane=3-igvm case={i} unrolled={} table={} stack={} data={} bss={}",
            shape.unrolled,
            shape.table.len(),
            shape.stack,
            shape.data.len(),
            shape.bss
        );
        // Assertions report expected and actual values after these lines.
        eprintln!("{context}");
        (i, shape, source, context)
    });
    let mut counts = BTreeSet::new();
    for group in cases.chunks(4) {
        counts.extend(thread::scope(|s| {
            let tasks: Vec<_> = group
                .iter()
                .map(|(i, shape, source, context)| {
                    let tool = &tool;
                    s.spawn(move || check_shape(tool, *i, shape, source, context))
                })
                .collect();
            let join = |t: thread::ScopedJoinHandle<'_, _>| t.join().unwrap();
            tasks.into_iter().map(join).collect::<Vec<_>>()
        }));
    }
    assert!(
        counts.len() > 2,
        "SILEX_SIM_SEED={seed} lane=3-igvm: section sizes did not vary: {counts:?}"
    );
    eprintln!(
        "lane 3 images in {:?}, code and rodata pages {counts:?}",
        start.elapsed()
    );
}

/// The release build must fail as `reject_args` describes.
fn reject(lab: &Lab, input: &str, opts: &[&str], code: &str, needle: &str) {
    let args = [
        &BOOT[..],
        &[input, "--emit=exe", "--boot-format=igvm"],
        opts,
    ]
    .concat();
    reject_args(lab, &args, code, needle);
}
/// The build must fail with only `code`, mention `needle` and write no image.
fn reject_args(lab: &Lab, opts: &[&str], code: &str, needle: &str) {
    let out = lab.output(env!("CARGO_BIN_EXE_silexc"), opts, &[]);
    let text = [out.stdout, out.stderr].map(|b| String::from_utf8_lossy(&b).into_owned());
    let text = text.concat();
    let codes: Vec<_> = text.split("\"code\":\"").skip(1).collect();
    assert!(
        !out.status.success() && !codes.is_empty() && text.contains(needle),
        "{opts:?}: expected {code} with {needle:?}, got {text}"
    );
    // Include the closing quote, so that a longer code cannot match.
    let exact = format!("{code}\"");
    assert!(
        codes.iter().all(|c| c.starts_with(&exact)),
        "{opts:?}: {text}"
    );
    assert!(
        !lab.0.join("out/m").exists(),
        "{opts:?}: an image was written"
    );
}
#[test]
fn igvm_boundaries() {
    const UNSUPPORTED: &str = "E0604_UNSUPPORTED_TARGET";
    let mut r = SplitMix(seed() ^ 0x6c61_6e65_3300_0001);
    let lab = Lab::new("igvm-boundaries");
    let mmio = format!("--boot-mmio={:#x}:4096", 0xfe00_0000 + 4096 * r.pick(256));
    let dma = format!("--boot-dma-shared={}", 4096 * (1 + r.pick(16)));
    let port = r.pick(65536);
    let write = |name: &str, text: &str| fs::write(lab.0.join(name), text).unwrap();
    let valid = "module m fn main(sink root:RootCap){}";
    for tee in [Tee::Tdx, Tee::Snp].map(Tee::flag) {
        write("m.sx", valid);
        // The unmodified program builds, so each rejection has one cause.
        lab.silexc(
            &[
                &BOOT[..],
                &["m.sx", "--emit=exe", "--boot-format=igvm", tee],
            ]
            .concat(),
        );
        fs::remove_dir_all(lab.0.join("out")).unwrap();
        // Freestanding IGVM is release-only. The first command differs from the
        // accepted one only in its mode, and the second also omits the target.
        let dev = BOOT.map(|v| if v == "--release" { "--dev" } else { v });
        let short: Vec<_> = dev
            .into_iter()
            .filter(|v| !v.starts_with("--target="))
            .collect();
        for mode in [&dev[..], &short] {
            let args = [mode, &["m.sx", "--emit=exe", "--boot-format=igvm", tee]].concat();
            assert!(args.contains(&"--dev") && !args.contains(&"--release"));
            let needle = "igvm requires build --freestanding --release --emit=exe";
            reject_args(&lab, &args, UNSUPPORTED, needle);
        }
        for window in [&mmio, &dma] {
            if window == &dma {
                write(
                    "m.sx",
                    "module m fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}",
                );
            }
            lab.silexc(
                &[
                    &BOOT[..],
                    &["m.sx", "--emit=exe", "--boot-format=igvm", tee, window],
                ]
                .concat(),
            );
            assert_eq!(&fs::read(lab.0.join("out/m")).unwrap()[..4], b"IGVM");
            fs::remove_dir_all(lab.0.join("out")).unwrap();
        }
        for main in ["fn main(){}", "fn main(let root:RootCap){}"] {
            write("m.sx", &format!("module m {main}"));
            reject(&lab, "m.sx", &[tee], "E0607_BINARY_VERIFY_FAILED", "main");
        }
        write(
            "silex.toml",
            "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[policy]\ncapabilities = [\"Unsafe\"]\n",
        );
        write(
            "m.sx",
            &format!(
                r#"module m import helper {{io}}; export "C" fn wrapper(let u:cap Unsafe){{io({port}u16,u);}} fn main(sink root:RootCap){{}}"#
            ),
        );
        for operation in ["let v=pio_in_u8(p);", "pio_out_u8(p,0u8);"] {
            write(
                "helper.sx",
                &format!("module helper pub fn io(copy p:u16,let u:cap Unsafe){{{operation}}}"),
            );
            reject(&lab, ".", &[tee], UNSUPPORTED, "port I/O");
        }
        for name in ["silex.toml", "helper.sx"] {
            fs::remove_file(lab.0.join(name)).unwrap();
        }
    }
}
/// The images that earlier releases pinned must stay byte-identical.
#[test]
fn baselines() {
    let lab = Lab::new("baselines");
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/freestanding_vm/main.sx"
    );
    for (opts, size, hash) in [
        (
            &["--boot-format=pvh"][..],
            12288,
            "304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c",
        ),
        (
            &["--boot-format=igvm", Tee::Snp.flag()],
            65536,
            "b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4",
        ),
    ] {
        lab.silexc(&[&BOOT[..], &[example, "--emit=exe"], opts].concat());
        let image = fs::read(lab.0.join("out/main")).unwrap();
        assert_eq!(image.len(), size, "{opts:?}");
        assert_eq!(sha256::digest(image), hash, "{opts:?}");
    }
}

/// Rebuild the unmutated Lane 1 inputs from the signed bytes at the end.
fn frozen(lab: &Lab) -> (Case, Vec<Bytes>, [Case; 2], [Case; 2]) {
    let certs = split(&hex(GPU_CERTS));
    let crls = split(&hex(GPU_CRLS));
    let gpu = gpu_case(
        lab,
        &hex(GPU_REPORT),
        &certs,
        &[3, 0, 0, 0],
        [&crls[0], &crls[1]],
    );
    let amd = split(&hex(SNP_TRUST));
    let snp = [(SNP_MILAN, 3), (SNP_TURIN, 4)].map(|(report, vcek)| {
        let mut report = hex(report);
        report.resize(1184, 0);
        snp_case(&report, [&amd[0], &amd[1], &amd[vcek], &amd[2]])
    });
    let intel = split(&hex(PCS_TRUST));
    let signer = pems(&[intel[3].clone(), intel[0].clone()]);
    let pcs = [(PCS_QUOTE_0, PCS_INFO_0), (PCS_QUOTE_1, PCS_INFO_1)].map(|(quote, info)| {
        let raw = [hex(quote), pems(&intel[4..])].concat();
        let trust = [&intel[0], &intel[1], &intel[2], &signer];
        pcs_case(raw, trust, [info, PCS_QE], FLOOR)
    });
    (gpu, certs, snp, pcs)
}

// Public test vectors produced by the lane 2 builders. Keep the signed bytes
// fixed for replay. No private keys are stored. Each TRUST, CERTS and CRLS
// constant is a sequence of DER values.
const GPU_REPORT: &str = "\
11e001ff78176f6ad37dd6597705129d472d101085b02d11c287e1f4063c226c9e736ad703116000034040020001010500190200083f02010500fb02004bee03010500e80200e05e040105007e0200f31d05010500730200edfd060105003c02002c9607
010500aa0200d324080105002a0200288f090105005f020090080a010500d1020004f40b010500840200b22f0c010500990200db4a0d01050053020007320e010500a702003cd50f0105006802009f9c10010500220200501311010500e0020080b81201
05004802009346130105004202009d8014010500370200aa55150105007302006c61160105008f02006d5a170105002e02005d9818010500090200d6fb190105003402009c161a010500590200a6bf1b0105006c0200f1841c01050003020024e21d0105
00ec02000a1b1e01050082020087511f010500970200a40c2001050092020013712101050076020052a022010500c60200beff23010500cb020053ea24010500050200429e25010500f002008b6f260105008f0200027e270105003e020099fc28010500
4c0200e7d929010500d90200e68a2a010500c70200549d2b0105003f0200c9b12c010500d2020032472d010500b30200cf9c2e01050091020028732f0105000c0200084530010500050200d48d31010500bf0200ca0c320105003c02001b9d3301050075
0200d6ba34010500ae0200d9fd350105009e02003ef3360105005a0200fa89370105005f02005d7a380105005302009bb539010500f9020071c73a010500b102009aec3b0105007c0200baf83c01050098020093803d0105008502009cd43e010500ff02
0052973f0105008e0200b6b540010500240200628e09cf228a855e1fadaff806fb1a8253f9581adc6c58ca94779fb5613fd9d6ac75340014003000fd495944afc2bdc655c851b37c48b2ab10101b32ecb63090791867fad9db4048e5c9cfbc3c5a5041f4
cd9d3f1fbf40dd6021789fffef8b305221a3493c2ab739845fcc8e845a445326bf7d9a8a156586a577e10dc95a46904f842dfb8b0251bad5aea7046b266c6576a1c15b6293c13083dbfc3b8124e179fc07301872a6fc32451f8c9f8a4634d10dde4ac953
62dfc4";
const GPU_CERTS: &str = "\
30820238308201bea003020102021500b09f3b29404635eb510a422cc75c32813f903d64300a06082a8648ce3d04030330133111300f06035504030c086770752d62726f6d301e170d3234303130313030303030305a170d333430313031303030303030
5a30133111300f06035504030c086770752d6c6561663076301006072a8648ce3d020106052b8104002203620004d0ea095f941d304cbcd66d7e30c86c7ff2c0e139a7aee81ced6017cafd12b18897c450b5627e1a5d4be389692b43c16a73cef1802eff
ee902ae0239c9289918d07941d5cd2c4e3d97ac01155006399d27d4464d4177167e666f7bf814df102d3a381d13081ce300c0603551d130101ff04023000300e0603551d0f0101ff0404030207803081ad0607678105050401010101ff04819e30819b80
064e5649444941810547423130308203475350830101a67e303d06096086480165030402020430fd495944afc2bdc655c851b37c48b2ab10101b32ecb63090791867fad9db4048e5c9cfbc3c5a5041f4cd9d3f1fbf40dd303d0609608648016503040202
043000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000087020080300a06082a8648ce3d0403030368003065023100b7497c410357704202a9fc0d1c05ade2b6da296c6eac9e1f44b7
63b44fbe1002b3706a6fc3422e44de3613e99ec17e7f023018f6d09de2a5847c32571e813bc19d54d063d35c9ef17b634f93d736a0b8c830dbb6d68dfb4b3077a905bdd2e80831b23082019130820116a003020102021500c0ef0394e73697283221e08a
32c517c581cf0637300a06082a8648ce3d04030330173115301306035504030c0c6770752d6964656e74697479301e170d3234303130313030303030305a170d3334303130313030303030305a30133111300f06035504030c086770752d62726f6d3076
301006072a8648ce3d020106052b8104002203620004b20ac65a252bca3b55afdf3090777b9b63bcb84f52a56cb97d4fd3a6879f4c506affa7540526240d48e4dae6c36503f7eedc95f6a28856da59c24fedc32d69c4b08fb41411e348dca5f9720f84c3
7751df7a59a3f198ad9b93aa600ecca885a9a326302430120603551d130101ff040830060101ff020100300e0603551d0f0101ff040403020204300a06082a8648ce3d0403030369003066023100dcd321cc29be0191544b94cba80001f99a5ecb66c3c5
a9395cca208735d45ac604159208bdc080371a1536b5d899d3a70231009ffb1e1459d8e8fef63660899bec43531a2bda737a1109cacf58fa83dd2ff20973b1f04e569b7bb848853d276a6dbc82308201993082011ea003020102021500ad137c1dae33d9
26b2eaeec3a15d1b18734db318300a06082a8648ce3d040303301b3119301706035504030c106770752d696e7465726d656469617465301e170d3234303130313030303030305a170d3334303130313030303030305a30173115301306035504030c0c67
70752d6964656e746974793076301006072a8648ce3d020106052b8104002203620004f7d20271334706592b586405a12ffd07ada5b444652b97af3f43b211a84e73febe7b4880308fa5a83daf06aa09c5c2b409a55273df74975cf300495e8c0fde7c51
d591357c171228915f842c3eb2edfd94747d9de4e9ec717c8910e50f621a67a326302430120603551d130101ff040830060101ff020101300e0603551d0f0101ff040403020204300a06082a8648ce3d04030303690030660231008ce8e5e895c53cb7e3
c970726145290d3fe89b8fb6699849f183a5eac5c5579905584a6f4f3a36ef0f3571d16a00a144023100f6e1c18724d6036e7a6b53043d21efd525a5041f3b39e578fb2d26ee915fbc1c480f929bdaea99cffd315ae61dba03cf308201953082011aa003
020102021500aad866afeeb1548aea3261b5a48ba133ba71e6bb300a06082a8648ce3d04030330133111300f06035504030c086770752d726f6f74301e170d3234303130313030303030305a170d3334303130313030303030305a301b31193017060355
04030c106770752d696e7465726d6564696174653076301006072a8648ce3d020106052b8104002203620004a5f6368f11c80d044ac0e73fc6c41b6560ac11ea74b2f74e6403fa2052705709aeee15db990a398f53c063731682c4da4e4813306ee03be0
d167f9a463da144001e5a5a2dd0ccb3e6c09cd429b56e00b9a295bd7d91b8cee7cf0f43505f15f0ca326302430120603551d130101ff040830060101ff020102300e0603551d0f0101ff040403020106300a06082a8648ce3d0403030369003066023100
c240d991901e546d269d30bf58cfe717527ad474d6b59786ebf0e3d75b6f1e071450add50e5517cfb3e45489d1383394023100b1716ca3280598388e1b6cae4117ec4b6b4063fd8f8cb29962b70dee73efb4521e4c5bfdb71594dff7209c52fd7a83f030
82018d30820112a003020102021500a1381d79d78bd84d61b3e8b5f2b93e1960127bfa300a06082a8648ce3d04030330133111300f06035504030c086770752d726f6f74301e170d3234303130313030303030305a170d3334303130313030303030305a
30133111300f06035504030c086770752d726f6f743076301006072a8648ce3d020106052b8104002203620004f34b5e64ef14dd9143a7e5e48dcb91088f4e2f7d9f4a42822454b00a314e46fc4d1b63cfb70fdf63ba0c1a552b355e635bbcecc9e05d74
2b6549f6b0de16da3b127434d9ba10db03543107ef935c8ce65cfb9fca90679d958decbd45e8dd3987a326302430120603551d130101ff040830060101ff020103300e0603551d0f0101ff040403020106300a06082a8648ce3d04030303690030660231
00a6e12667d466c41892bc7ea77e0a7ec79273bab1e196b4bc37918c4d3f0d07de99e6a38bc0e4ac73566e147739bcf78c023100bce6fa30caf513c4452652fc8373c07cfceca78a8470603d6181248110b137632fa0e787abbeb9b9a806cd6490ccb52c";
const GPU_CRLS: &str = "\
3081f4307c020101300a06082a8648ce3d04030330133111300f06035504030c086770752d726f6f74170d3235303130313030303030305a170d3332303130313030303030305a3028302602150085c14cc571dbae2c5cf60fe2efc5956eba45c903170d
3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d0403030368003065023100d800cea41e74dd70b9829bd5e3c2a505c2c45e61ab0604550f4083540f97e91a9651693041cb3ab7f229a0cfee468f3a023047
a24e3c7b55479689b097539aa9b2542a3e63cee6f693241921385a58ba3e3362f77b6ec3f824c61f5cc478c2d033f63081fd308184020101300a06082a8648ce3d040303301b3119301706035504030c106770752d696e7465726d656469617465170d32
35303130313030303030305a170d3332303130313030303030305a30283026021500aec8f0181a939e6549b60edecd93701b095b9e48170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d040303036800
3065023100c31fbfd897d76344d9ab58d424c5232008e8c2c58f71fa7071ba9c252ba60ef3a8c9eeda6dbc186c40330be3ad734ec902305a4b45814adae99552427559ce2269e7d2a38a453aafde12d31b0de03aa125782ad6e24cee1dd91f89b151261c
a4f252";
const SNP_TRUST: &str = "\
30820543308202f2a003020102021500969133fd87e690039f38a8980384308b53bcbfb5304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203
020130a303020101300e310c300a06035504030c0361726b301e170d3234303130313030303030305a170d3334303130313030303030305a300e310c300a06035504030c0361726b30820222300d06092a864886f70d01010105000382020f003082020a
0282020100bd9aef6513674a7b5164a6566d0049150a192d3ff846482f58d1596cc4da9b8b8e8254ca9373be7f348c15d10c670e9d03e27e959e80d12dad951a0f3d51234928da11c760c12b9e238d17b097a3103bb42950cf9d73240dcccb631227559c
6327c4211ef37fb80631733acea6fa9b43f6c51f6b0482f22ab943d27bac89f3323af25c727324b4ba95516184fab068687a43d5cc11724419bac689a201a6fc02ebb1ded713028305ffe665052cf167bc0ce0c3e6237e95e5393990e972c0c33c103901
549b2ab6060dc8fa7e67cff7f9a07f4a78157b996007aca8dc5537c05cb20f978afe8ee124d2c5c470cf3cc8a5a8b3716fbdba7e5858cb246cffea52988982e297287f7474b661ba3337d68130092173c606c00a4b62d5f06778cc3d95892e1968f580e9
e484c13b72c81b577a4f150e13501fd1a4fb383ac738605030f8637a8a8b812b4711647bc80b17e5cbab47a1fc8acdac6d0f1c413583c1ebec65202112d18b14d6364d2f7eae4b19537727077a688dd9f92c20a3fd12b16b0544fdbfafa7623e8d5a98f6
4051c38938c6c5de8db186dad69e4c56bdd9b3e6838f568d5dcf59a4176170d75edd953ec435f1b0993c278afddd8ef9e42ba57e4bab74c371afc605e1256ddf13bf63fdad47c9496967dab630e161e2b4b4d52ff93ca95f88e42795feb6b53dbcc7265e
f03b569447263f25ab82ded925b59020330203010001a326302430120603551d130101ff040830060101ff020101300e0603551d0f0101ff040403020106304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a0609
2a864886f70d010108300d06096086480165030402020500a203020130a303020101038202010004cd3ee0d6fd07db860869fec7e0fe48b20def1276786141a052d756716af5e72453deaf8003f8e754f4dcc83ceb830c5bd8e80722898875f90cedbd0b
623b47dcd1b2b056150e1692f00ad3b3163c4c4ae66a1cb5bbdd4db987018e0aed21079a12e0840a0f9071203c6c48e6e0211262db94bf37c27b8033c2d7098db632685dbfd7f2e50c01fccce2e52b1749211b6d1905262b925fbcf412ce378b46d926a2
520a120546549bd20e6a06766b4d1b1f6e4bc04ada82b06e1e10e5a166b7db335172296fdfbf30bf8eb258b01c3d2999c635855b0f9349c0f032a98f725774291b5642af36c7967060b4d43188871b8bcdc8a4fab69b36663133de9cc01d56959cd97d1a
0731792612f1a621fcb7d1082eec72d0c95a65b02a2a119e140d4e29d4ac9c220ec6c9d7a48ae5253c5630a2ef3e6bef6057953f959f2811bf3d25ea8311c2edf4c551832186660d1e79a5120dec1854f5dbd3b793935360ddab5cd1ad85744375c7a9bb
711e0c77775c9793186a95fb50e5d293f95f4858882f0e525c92711479d5d61ad27a00d86d9b17407773d5fe2fe6b98bf16a4b29c06c473c199765d46c7d2813aff38050587a49e281d10a4f7419757a23fa56c2cc757993de1a48e1fd0a1d031f0e3aca
d100fbdfdd14f641a513332c37a89ae972844a29b305de6c4433da58a1479839e4359514660c9bed9015f3d55b13676e988ff430820543308202f2a0030201020215009334e22a982d12203dc6c15de6f42cf811608537304606092a864886f70d01010a
3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a06035504030c0361726b301e170d3234303130313030303030305a170d333430313031
3030303030305a300e310c300a06035504030c0361736b30820222300d06092a864886f70d01010105000382020f003082020a0282020100c938ad1c3ab4b4d6ad007dd604604cde9f335c1784fd8880c76ce9d7ad7b5fc33b8c7ac634b1579bd664ab3e
f365f0b44de8ff6106bb0d51489fb0aded459e80b4ae3e2f689bab486ab6ff4d6ee584cd4a862ff353897bbace33600cb41ff292585978cef92efea077c83eb356bc9043f7823af1235af732b917de1c7f2438c58be6c46c0ad0e26106cde0361cb922d4
7de6cf59af7601086799b955f1ce17648651b30e198fb4fc5c812ba8b0b8284ecc741594f6455889b688e759b428ad87b5023e7f7d755325bc92a620f486374c39fdff59f5e80e65ae13db8321bf422e92b75e295aeb3d6c35c8b0d89ff9ebfbe49cb02a
01ff085a8cc0e2a5de781ee24a5dc9e0a6fb2efaab3ac2adc444073e6b3dcd7506c29742fd24c7d41d48b1c2d4eddfaaa7502a2fca527a172dac22d79b8e5f504c07e74c7493f3e1553e325f66472adb902a5d159f9cbf9d75a8c0cc76e4367489c3009b
932092c601ce05226e066eaea2127d89491c3ac11edb986a09f7e38c58dbc08c55686e28ee1640b75a9dafe3a69610d3147cc2fed86d9c7ee7987626f21b09583e57cf6a1cbb35408843a7bbde9f1bb18ac78c06031235070777b9185c695680ef135e28
cbec0c1322245ea0bad8df515a20cd399a0b2b070ea8a989679d6763a9e47cd6861ef1167454f5408029125975a44cc2206144b2293963034993ab7f76a910325d5407510203010001a326302430120603551d130101ff040830060101ff020100300e06
03551d0f0101ff040403020106304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a30302010103820201001728504c96410737572f
1d6824e1f36a9ca25b45a615af2badf188e7dbc86f5f593bffd6f5cbc8d384815c0ae7f85a33e8082a9d29e597680e1d94650f2701d08df2c2c6375a9a42e758448685a88877a87e31f6665476bee31f3c2a30861c2d5a26ac008ff8198b66cbdf90728b
0f63f2359e996ce953c08e3665439969063ac4ae45df9ed7108e32edacd92511d6b5b503cc70b75018b67c002b9d8a65225fe13fc83e715efec392d9f617b82892100c78e8584f0f2131e76dc06b95dd61cc97f0cc4a6c1cfba9639b176ecc9d90972511
7194b9af6c2e8bb15b43f68609b0bca2bb201f7fb8346290fcbf481b8f845a629d83b42f400025c50c4a321a0846c3c7b1714fc3f9a3d7e0785a29d51d15f0a6ba9ba204bcf991f75bc277c46805a71a9c558d5d3681dd153e9703b8b80136d132d89c8b
096f6d3c8573f82c14819387a7783fea2301db73b5599eeac0e1a403cc2f1b25b034f68d8a5f0ac00705812e2e9d846738f861f50d8e117f1aae57b7c19ee166f197007e4ae899a9efb52574f39338ffd0302ce11fbc31c571413c7cb7abc1a981b76fc7
ea5af51887b1253f4c0b3f0c940bdf67d0193bd46ce0906b7bac3757ea07a3d7cb303144110195a5f0eb278750089b3247ca812b0e70db1ef03f6c0c0ed66c45e848d4941a28a5c8451c09fa563ed2e09e7e4d777804b4c259a518e4bc40f6df9ffc821a
a5b1308203033081b3020101304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a06035504030c0361726b
170d3235303130313030303030305a170d3332303130313030303030305a3028302602150095ddf88d9dbc54c83e7cffd2d2fe5a91ba5ad598170d3235303130313030303030305aa00e300c300a0603551d140403020105304606092a864886f70d0101
0a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101038202010055f8d68faafe328a63ef773049dec1549693ebbfbafa84c940f42df518fa1a6c05a356
7aa7e5d43ebd28fae5100cd64901108c8d8ee3ca6b2bc5cf02f0ec296a91c70e2f17df95da1d051a02f23e4324efe5a172943daa7396d3716e6720e5f5433b5b3bdee41dfe335a00958952f87343201da010c20c94257bce5e7d603f129e313470ae9402
14081c1dd1f626ce5f057cddb230a8afbd80691f7e5f4e97b427909cc7097a979d5ce17ef62233bfb8b7991a29d2ef8bde722b2bd394d5d13e398fd113fe80bf29c3520ebd02086254d908135bd51d48aa9e49306eddf8248d11bcc48558969811f83afa
56bd67011394569ea8b8afc777b558b31f29e6fddd216b85db1f0a196ada895fd62c8a6fcbd752e9ac1b00ab3d5c205b98921e17b8a630f200271faa3fb1fc26909a995f1b21bc5c8ad3874d291bb791bb070df4fc52cb1de15d547b4114594941589291
ee2e8b57ea8c07e29311f973a53cd236e8e762924cfd3ce22469c86de3fd0e97d54699cc54f6704e1ea0656f0f9635fc8cc3386076f176baa337f4dd9f3be68b5a4297c6229ea3ad8eed6c92879ebfef04d85f0ebe5ad815337800a9157ccc8d57c5fe2f
c12b75ebaf4d79694488c4e408796252d882293d9cc701cfaf26f598f3d7f47a2fd5540b4c77521bd48f2141c1dcc59c8aec4204fd52d142d67822074701f94c20813b4e40b6c79b557636522930820410308201bfa003020102020100304606092a8648
86f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a06035504030c0361736b301e170d3234303130313030303030305a170d
3334303130313030303030305a300f310d300b06035504030c047663656b3076301006072a8648ce3d020106052b81040022036200048b29322c599fe79243c7ff5ced4a6f5b3f418746a72e9e47f7f8571451d95f75299b5083793350195f84bdaa6b87
2fd54705a275cf9b73206692733e9c12aa0bba2daa54c77b5e9d77486f02ace772ef599d4ab52d020507b254cafa66a6df20a381b33081b0301006092b060104019c7801010403020100304d06092b060104019c78010404403a8161f37a3484c64944a2
a5ee8765bf51279308bcfa95da90251ab469786aaf7cdb0261a416ed36aad5a4143b3f00b4b0d5f33747b2349fdf854bf1ec661f693012060a2b060104019c780103010404020200c73011060a2b060104019c78010302040302016b3012060a2b060104
019c780103030404020200c43012060a2b060104019c780103080404020200a3304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a3
0302010103820201002e4835d8e65764cbb151f02ad0a45932437e9010232459803c582d28c860ab81ff691f5f5d927f5f45ea0760fccc22c6a3f2b9d56007f8701f172b7e138904a3edfae607963d1bf2af34da67f391b0841e2bfdbcac8d7c644e0f08
5837f38f92f3b54c12b718a797fbe75ce8c72ff7ba27ca618bca262f89162ce7a2c0321bf32121f636d4b54a45d323ce73c6222a9aebea65d83ee9954b3dfc23c208f61973be1319de34547e113c2afa4cc585c65ca5ee6b0fac6bea3e0b33cf1b4c720f
bffe892e9bbb335ccc317138d226485cfadc4d39b3fc5eed5989d123423c77b22cd58cfd0716b50f7a2e8094c10d02f708ba2c3fbb1413f8fca65c33cdaac04777796adaefe786ab0b9c04b18b246d8ef06e234a24246e7b18853944a6829d169c4cd063
b033f55779e2199299c9aa568801855c160566720808464fdb99c77c307c7d83c7501fb4d7876b90fb3b4509375d323f09e70cc109433f1cd19022d0f009b6f45c8c670c866d0c28988a67a41db7df9c3053224cb1d2af6cf09fd36a4f547d3307a4f842
a17805619c24936a39347a3233b9a3352aa1199c8231ee1bfb098d1354e31b8b35b816469c978d89f364806b81dd14b4ee171d784bdd6a5517ed82c41cf107f86c2da93481f56e09e7c14f92ddb651a47941e12a32530c60bc4f5b72950f73f3a72882eb
17ca5cd83bdbe4307f2f0d40bb5e028f7572058398308203e930820198a003020102020100304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a2
03020130a303020101300e310c300a06035504030c0361736b301e170d3234303130313030303030305a170d3334303130313030303030305a300f310d300b06035504030c047663656b3076301006072a8648ce3d020106052b81040022036200048b29
322c599fe79243c7ff5ced4a6f5b3f418746a72e9e47f7f8571451d95f75299b5083793350195f84bdaa6b872fd54705a275cf9b73206692733e9c12aa0bba2daa54c77b5e9d77486f02ace772ef599d4ab52d020507b254cafa66a6df20a3818c308189
301006092b060104019c7801010403020101301506092b060104019c780104040868aa1c8d86220e7c3011060a2b060104019c78010309040302017f3011060a2b060104019c7801030104030201353011060a2b060104019c7801030204030201633011
060a2b060104019c78010303040302016f3012060a2b060104019c780103080404020200bc304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a2
03020130a3030201010382020100491e438b17edf810d042c1a1708b457319b1bed6a04b235abbde73583f6c78d1e183198488c5355a20142aee35a3536117b7b37bb97966de3c46d62c360ba9f0328f42cfef0708b9f04ddfb862c4ccb6d618f6ee6749
2e9aa32422870df2d17ae617add94a5f6e9de5d65b0d087fa27c0a892fa60138c536efdbf6b07f88e0345c780550f78e4501c177423c5b006b5621b6e5f2d72772fc6a9fad87882d22ebff8152feca31b0a98a3b73e1334c7fd6ab9ea212df338a5e0564
fad36d1265c3254d59aabdba9a301147d4af91b418d8495eeb8383e2392a5641d4728527beb6d200c7c0339ac24be6e2b425e5ddf3f433ad06215cc52e5428057fd1eaca49170db73ed2d73674d16c9e2c36e64b18d90d1e71f016c143a0c2d9ea629b74
825fbc57fb30cf30fe3a069c229f5eccff0b08c05513b4d2e553858baae92be12a834cda9e9132ec4d4a904430708e66815d3b9bde9a3e343207e8af4303f7b8fd8a1b03df48a2bf8fe6a2e46126559698cafc7acd8e21921a5fc500c0abba758ec942dd
92e12fffb3c628bca25759b617e3dd63bf23f9dc2141698976dc18fc8635be481ff5868a8578827e2d8552889ee31dccbfc8679c0cbe7a460665e538dfdd49e5e8cd692c90aa69ed85861a51e3118983890255d1a15adcf0b5cc34d7f42a9e264e4828a3
9f7f810e40d8dad3537976b0591b7d813a3e7e77449b15449955";
const SNP_MILAN: &str = "\
05000000050000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000009232fe6311bdbb918d247156c74abad68a9ffff9
f4543ec45033dda8574643e3415baf396660925014a64ee15732942f37f7fccf805ba85241b51516c903ba924d994468226ccc1210bc1ffb82ae718f09940f5a50c8d7af9c4608c1c959d783771b7dc0080520f7561caa67a4a830230000000000000000
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000b903d215ab2e8ed203d7efb7bdf646e1d3da9387606eb2e2ca49c3fa44c5fa09c76b00000000c4a31901000000000000
000000000000000000000000000000003a8161f37a3484c64944a2a5ee8765bf51279308bcfa95da90251ab469786aaf7cdb0261a416ed36aad5a4143b3f00b4b0d5f33747b2349fdf854bf1ec661f690000000000000000000000000000000000000000
0000000049442e344af3d4270bee02e8a036b9c40000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008280b218e8ee183adeb10e3291e41041bf7eaaba10f7816bb25f3ef2
cf36e88c6854cb96e33283aad1c676a5cde8a5d000000000000000000000000000000000000000000000000015ef8fe159ae082dccaed9a0207d4cb774fa8334aabf4dd4ce5832ecbb36d8ceec50a89d2d05d31ac54b6c941c57d888";
const SNP_TURIN: &str = "\
0500000005000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000ceaea103c1f5343b0ebaa14f865f767e57c0b4b2
d0fa7b0dda326b7715e210cd05f3b7fa33165bb616ab0ddc15a92631a74f7da07f11ba91b7c74d6144a6bbdf6b292ab4699cedb03306bee71562693c052286504f1a10ee880354b9daaee1bf540a826fa22e29dd0e1509a3955008820000000000000000
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000b7ee5fc6049e5e733e6d106df626ebebbe75eeafa4187e069763d60996cb63797f35636f000000bc1a02000000000000
0000000000000000000000000000000068aa1c8d86220e7c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000b3437a8a28e28e524d69419223eaeb030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003f104c15bf469832edaebe5352cde5595d9327080a35a13046fe95f1
6446e218b848fda0c1921e4bcb8f4834fec8a70a000000000000000000000000000000000000000000000000446becd2b9213c62c76ecf04a448f438d38cf5f9a55f94e0cdc7b87849291a13d12452328e8187e1fbdb533b874b7099";
const PCS_TRUST: &str = "\
3082014e3081f5a0030201020215008d920bbe904649781bb14162cd354f2be63b72e2300a06082a8648ce3d04030230133111300f06035504030c087464782d726f6f74301e170d3234303130313030303030305a170d3334303130313030303030305a
30133111300f06035504030c087464782d726f6f743059301306072a8648ce3d020106082a8648ce3d03010703420004fef825250ca758e53d7e2530470c1645b7beae73c739dfc7aed366a049a3859941c842177c1938659d05408495fd0c0953fb6250
b353756573dfcfa3cf2274eaa326302430120603551d130101ff040830060101ff020101300e0603551d0f0101ff040403020106300a06082a8648ce3d040302034800304502204790c8a75f70373d6df4cf6809ade6e792db427811b8fa753aab8e957e
bce84d022100b9fcd6cac6e762e65e919f13633a5c6b8beb175562877d04193a1e77f17c7bd83081d8308180020101300a06082a8648ce3d04030230173115301306035504030c0c7464782d706c6174666f726d170d3235303130313030303030305a17
0d3332303130313030303030305a30283026021500f3f87efe1f8a9fda96dee0c96fd6e337f81ea1b5170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d04030203470030440220399203e71116b03555
6c242e42b466de0a617e7b71786fd0966004ebdd5851a102203d5db9d88a2c96be06b33b05b8067b65c702c1659f9be8d5633dd9c5702637903081d3307c020101300a06082a8648ce3d04030230133111300f06035504030c087464782d726f6f74170d
3235303130313030303030305a170d3332303130313030303030305a302830260215009283411fa02e07181ca2cd7f3fd578b198488f26170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d0403020347
00304402200f3cee3e83ae8b3b9239bacf334247c419b1b63f500eee43e5283ee81cd26bda022048d519aaa891d6890492d5186b99c5c6015ffda9dfa9046f7e65d62768b27d70308201543081fca003020102021500f2955c6334d1c1bf6cd2a2a4b121
c40e08b40a17300a06082a8648ce3d04030230133111300f06035504030c087464782d726f6f74301e170d3234303130313030303030305a170d3334303130313030303030305a3020311e301c06035504030c15496e74656c2053475820544342205369
676e696e673059301306072a8648ce3d020106082a8648ce3d03010703420004b3e92563d6c0b0bd6a689d34fd903b0772c44dce11ecf77a02e945952de7158b464a994732b1a839b6b03472925c5684ffa5cf358e12a641b713722490688ec2a320301e
300c0603551d130101ff04023000300e0603551d0f0101ff040403020780300a06082a8648ce3d040302034700304402207be3832cbe57ab94bcee87ee35173c62ffbd0f58e62d6c5606b1cffd97ddb9fd022050cbbc40fee01d8d036fd4ec61fc8d943e
ee66e714a7ab7c14404dc723e61927308202e73082028da0030201020215008875aa7ba98477135da4419b44e58bdd26d7ce77300a06082a8648ce3d04030230173115301306035504030c0c7464782d706c6174666f726d301e170d3234303130313030
303030305a170d3334303130313030303030305a30123110300e06035504030c077464782d70636b3059301306072a8648ce3d020106082a8648ce3d030107034200045e6ce6d227d74bf403a63966fc1b64e6ded4a7a04a468eefda0cd36751a1c483ff
c03eec7a8ec1c137bd869a518bbcda5ad1186f89abc5bfcbeb1ca1d491dcc6a38201b9308201b5300e0603551d0f0101ff040403020780308201a106092a864886f84d010d01048201923082018e301e060a2a864886f84d010d01010410a4b2ca3b46ff
62e4f67ab9b12b9b94ef30820142060a2a864886f84d010d0102308201323010060b2a864886f84d010d0102010201053010060b2a864886f84d010d0102020201053010060b2a864886f84d010d0102030201053010060b2a864886f84d010d01020402
01053010060b2a864886f84d010d0102050201053010060b2a864886f84d010d0102060201053010060b2a864886f84d010d0102070201053010060b2a864886f84d010d0102080201053010060b2a864886f84d010d0102090201053010060b2a864886
f84d010d01020a0201053010060b2a864886f84d010d01020b0201053010060b2a864886f84d010d01020c0201053010060b2a864886f84d010d01020d0201053010060b2a864886f84d010d01020e0201053010060b2a864886f84d010d01020f020105
3010060b2a864886f84d010d0102100201053010060b2a864886f84d010d0102110201073010060a2a864886f84d010d01030402b8f73014060a2a864886f84d010d010404067d0565bb62ee300a06082a8648ce3d0403020348003045022100ca94d0b8
57a5e043ec4f44b54d7030655b1a41dea689d1537f70785a7f69808902203a99231b248bd9237ffcdb5d76e02c66532885dd0ca9f5aae1c9d1881b487d7c308201523081f9a003020102021500876aafec104fd264ac3750b2cdefddf5c3e3bf0a300a06
082a8648ce3d04030230133111300f06035504030c087464782d726f6f74301e170d3234303130313030303030305a170d3334303130313030303030305a30173115301306035504030c0c7464782d706c6174666f726d3059301306072a8648ce3d0201
06082a8648ce3d03010703420004e67c8b7c02fff22847167aea0c801bdaf40044aa498e235548094cdc815ff38bf80e1c1a28ce31ebbe8dac4591ade0ee5ead1a9aa70c853ac58cfad584ad1443a326302430120603551d130101ff040830060101ff02
0100300e0603551d0f0101ff040403020106300a06082a8648ce3d040302034800304502203f030f0459f49e64aa093082a31eaf88e70c73a6aaa4d197f7fd01b07927e2ad02210090c35ce6a1815cb5fabd76d62d3dcfb191090907235934b7a58de443
e43101f3";
const PCS_QUOTE_0: &str = "\
0400020081000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300030303030303030303030303030367754cec0cd84a113dce6c4b029a5d4464e9fc8ec36684a87746ca88b2b50539c93cb813
9dfcc08150fce0e71c580958bdc99f4d280bfde757fcba4def2fbc1314734696d4bf257a96e738ef0f7e32ff6cc510424b31539f8dbb5e36517421010000000000000000000100000000000003000000000000009ea95a1a2c1504b295be7550c77313c2
4c2d9b5feaac025637d88889c4b0194db43bbdef0725afcedb280ef84b7fa4894cb94f37b730625763e26f6c879cc168ea56e35195e605014949a99d2a30614f608da8c4bb3c1ef0ac346d50a5edf6a11fc965fa414f3574ff4510a07a8ff69036fca6f9
4dc0fa8adf539b6dd2a5d6a69eb780be02e403652649e077f395e70ed4bd8692a24ddb67085575eb1f3d733043459708860259726a7bccb526b5c94450e134eb1b0af6ce96b6369aec844983bfacce228ad0218f802ba0b72eaba38f7e3b5a423a0cf76f
d7b96f1f7de393e5b8bf51e159d30e40099f607890f175a46f3e55e80a24dc375da051a650cdf665ac510c2a8aa3832cdf52695f852bda4a115d333d3323615b037895c5a3b6599837221821cd2d5d5a772ede4976e32415c226363af108786310a86fd8
b88acb477cb928b4b922a2511a8534bbc0631ba5ba2617f4ec0c57184f7249d5c9c01ad4fb8148654465c459d6da9f6917ec11463810bae5463d90b64021241e4b134208e6a26bda0cc874812d77e782ec95b21a4ec0852e1e662c9baf3839c5b2469e33
57ca8b53a20514d8e38c094a864dbebd0fd6ac5dbee421fc4e32c065af6c3d2f81080000aa617b476b4b65c7486daa2fa20ec670963b64a0d222611979bc3299ce9e8395081f7c4ec4cfe3c6f48b0e079567a8cf24f2037072bbe971d281e18332d1daa0
3ea82fc989aec998751afe899d954e5e0478dcdd3cb3cb1bc3a747269d48b043929c83f6e8156824776b51fc1a1ac1da716ce082ff2cbc71283e6bee2554e11f0600fb070000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000eb5
adf43682ea3fa9022cc521968200864fe4a2afcfae5fcb706f8a7dc2662600000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000000200060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000087b7a7c4bc3bdc88558e
b6d196009b387bf520613695bcb9c127091b0263ab7e000000000000000000000000000000000000000000000000000000000000000078cf4522f21514d4146de91f79af89bbd921cd3a0d6386c9f3e916df56db5cf5fa318e618c6fe084a8dcdf96826b
d88b965185aeabb8ea5e8305f811789b11520300111213050030060000";
const PCS_QUOTE_1: &str = "\
0400020081000000000000000000000000000000000000000000000000000000000000000000000000000000000000000301030303030303030303030303030367754cec0cd84a113dce6c4b029a5d4464e9fc8ec36684a87746ca88b2b50539c93cb813
9dfcc08150fce0e71c580958c0dbda197c7e1a2ad9ebe107760242492a034db1e6cf0e277986db437b9a05a953e446be12517c99c525464b5abc38fb0000000000000000000100000000000003000000000000009ea95a1a2c1504b295be7550c77313c2
4c2d9b5feaac025637d88889c4b0194db43bbdef0725afcedb280ef84b7fa4894cb94f37b730625763e26f6c879cc168ea56e35195e605014949a99d2a30614f608da8c4bb3c1ef0ac346d50a5edf6a11fc965fa414f3574ff4510a07a8ff69036fca6f9
4dc0fa8adf539b6dd2a5d6a69eb780be02e403652649e077f395e70ed4bd8692a24ddb67085575eb1f3d733043459708860259726a7bccb526b5c94450e134eb1b0af6ce96b6369aec844983bfacce228ad0218f802ba0b72eaba38f7e3b5a423a0cf76f
d7b96f1f7de393e5b8bf51e159d30e40099f607890f175a46f3e55e80a24dc375da051a650cdf665ac510c2a8aa3832cdf52695f852bda4a115d333d3323615b037895c5a3b6599837221821cd2d5d5a772ede4976e32415c226363af108786310a86fd8
b88acb477cb928b4b922a2511a8534bbc0631ba5ba2617f4ec0c57184f7249d5c9c01ad4fb8148654465c459d6da9f6917ec11463810bae5463d90b64021241e4b134208e6a26bda0cc874812d77e782ec95b21a4ec0852e1e662c9baf3839c5b2469e33
57ca8b53a20514d8e38c094a864dbebd0fd6ac5dbee421fc4e32c065af6c3d2f81080000bde3a8ab26aaa98368592e69b27dd16254a741422148411e374de7d0814e8032cab52a42c603d319cfef5a1a061aeb0f56bff457e8960e9a983493429964b843
3ea82fc989aec998751afe899d954e5e0478dcdd3cb3cb1bc3a747269d48b043929c83f6e8156824776b51fc1a1ac1da716ce082ff2cbc71283e6bee2554e11f0600fb070000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000eb5
adf43682ea3fa9022cc521968200864fe4a2afcfae5fcb706f8a7dc2662600000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000000200060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000087b7a7c4bc3bdc88558e
b6d196009b387bf520613695bcb9c127091b0263ab7e00000000000000000000000000000000000000000000000000000000000000005483a716598c39f24e7f1ebf3f1a3e01b5b7827544a284e668a492930650b738e9987d6c5c790eb8bf24b811a9cd
f48cbfeee7ee358e9b31fa83072566ab2be70300111213050030060000";
const PCS_INFO_0: &str = r#"{"tcbInfo":{"id":"TDX","version":3,"issueDate":"2025-01-01T00:00:00Z","nextUpdate":"2030-01-01T00:00:00Z","tcbEvaluationDataNumber":12,"tcbType":0,"fmspc":"7d0565bb62ee","pceId":"b8f7","tdxModule":{"mrsigner":"bdc99f4d280bfde757fcba4def2fbc1314734696d4bf257a96e738ef0f7e32ff6cc510424b31539f8dbb5e3651742101","attributes":"0000000000000000","attributesMask":"ffffffffffffffff"},"tcbLevels":[{"tcb":{"sgxtcbcomponents":[{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5}],"pcesvn":7,"tdxtcbcomponents":[{"svn":3},{"svn":0},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3}]},"tcbStatus":"UpToDate"},{"tcb":{"sgxtcbcomponents":[{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5}],"pcesvn":1,"tdxtcbcomponents":[{"svn":3},{"svn":0},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3}]},"tcbStatus":"UpToDate"}],"tdxModuleIdentities":[{"id":"TDX_01","mrsigner":"c0dbda197c7e1a2ad9ebe107760242492a034db1e6cf0e277986db437b9a05a953e446be12517c99c525464b5abc38fb","attributes":"0000000000000000","attributesMask":"ffffffffffffffff","tcbLevels":[{"tcb":{"isvsvn":3},"tcbStatus":"UpToDate"},{"tcb":{"isvsvn":0},"tcbStatus":"UpToDate"}]}]},"signature":"416e6fe891533b70cb0713182dde751ed585a0d004ac00255306e41c3fc0d97f6aa06ab2897b8fac3f63b8cc98571d369f2efe9adb7ec7dec03c082f14ff15d8"}"#;
const PCS_INFO_1: &str = r#"{"tcbInfo":{"id":"TDX","version":3,"issueDate":"2025-01-01T00:00:00Z","nextUpdate":"2030-01-01T00:00:00Z","tcbEvaluationDataNumber":12,"tcbType":0,"fmspc":"7d0565bb62ee","pceId":"b8f7","tdxModule":{"mrsigner":"bdc99f4d280bfde757fcba4def2fbc1314734696d4bf257a96e738ef0f7e32ff6cc510424b31539f8dbb5e3651742101","attributes":"0000000000000000","attributesMask":"ffffffffffffffff"},"tcbLevels":[{"tcb":{"sgxtcbcomponents":[{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5}],"pcesvn":7,"tdxtcbcomponents":[{"svn":255},{"svn":255},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3}]},"tcbStatus":"UpToDate"},{"tcb":{"sgxtcbcomponents":[{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5},{"svn":5}],"pcesvn":1,"tdxtcbcomponents":[{"svn":255},{"svn":255},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3},{"svn":3}]},"tcbStatus":"UpToDate"}],"tdxModuleIdentities":[{"id":"TDX_01","mrsigner":"c0dbda197c7e1a2ad9ebe107760242492a034db1e6cf0e277986db437b9a05a953e446be12517c99c525464b5abc38fb","attributes":"0000000000000000","attributesMask":"ffffffffffffffff","tcbLevels":[{"tcb":{"isvsvn":3},"tcbStatus":"UpToDate"},{"tcb":{"isvsvn":0},"tcbStatus":"UpToDate"}]}]},"signature":"dbf317bea58d00c7aacb6ee70aca5d837d82a1fa12882b5bbbe0c7d64deb9eb57584936076ef1317857cca4ea98002906eb2cc2e0441c3c4265c484abd8254f9"}"#;
const PCS_QE: &str = r#"{"enclaveIdentity":{"id":"TD_QE","version":2,"issueDate":"2025-01-01T00:00:00Z","nextUpdate":"2030-01-01T00:00:00Z","tcbEvaluationDataNumber":11,"mrsigner":"0eb5adf43682ea3fa9022cc521968200864fe4a2afcfae5fcb706f8a7dc26626","isvprodid":2,"attributes":"00000000000000000000000000000000","attributesMask":"ffffffffffffffffffffffffffffffff","miscselect":"00000000","miscselectMask":"FFFFFFFF","tcbLevels":[{"tcb":{"isvsvn":6},"tcbStatus":"UpToDate"},{"tcb":{"isvsvn":0},"tcbStatus":"UpToDate"}]},"signature":"93c534579578fa8c4c725b1d8e6c66193c3347405d8984c38d7036d6deb59c956f82d990a2c18bfbc9ab61a3384fd7daba4ce244dcc873db9c5562273e9db759"}"#;
