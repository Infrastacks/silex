#![forbid(unsafe_code)]
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(cmd: &mut Command) -> Vec<u8> {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?} {} {} {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}
fn build(dir: &Path, src: &str, args: &[&str]) {
    fs::write(dir.join("m.sx"), src).unwrap();
    run(Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(dir)
        .env("SILEX_CACHE_DIR", "")
        .args(["build", "m.sx", "--emit=obj", "--no-cache"])
        .args(args));
}
const FREE: &str = r#"module m
import core.tee {parse_gpu_evidence_v1}
export "C" fn parse(let raw:Slice[u8])->u32 {
 match parse_gpu_evidence_v1(raw){Option::Some(p)=>p.version,Option::None=>0u32}
}"#;

// Bits 0, 1 and 2 indicate parse, pinned VCEK and chain success.
// A GPU field mismatch has its own bit so it cannot count as rejection.
const PROBE: &str = r#"module m
import core.tee {UnverifiedTdxQuote,
 UnverifiedSevSnpReport,
 UnverifiedTdxTdReport,
 UnverifiedGpuEvidence,
 parse_gpu_evidence_v1,parse_sev_snp_report,parse_tdx_tdreport,parse_tdx_quote_v4}
import std.tee {VerifiedTdxIdentity,
 verified_tdx_tee_tcb_svn,
 verified_tdx_mrseam,
 verified_tdx_mrsignerseam,
 verified_tdx_seam_attributes,
 verified_tdx_td_attributes,
 verified_tdx_xfam,
 verified_tdx_mrtd,
 verified_tdx_mrconfigid,
 verified_tdx_mrowner,
 verified_tdx_mrownerconfig,
 verified_tdx_rtmr0,
 verified_tdx_rtmr1,
 verified_tdx_rtmr2,
 verified_tdx_rtmr3,
 verified_tdx_report_data,
 verified_tdx_qe_mrsigner,
 verified_tdx_qe_isvsvn,
 VerifiedSevSnpIdentity,
 verified_snp_version,
 verified_snp_guest_svn,
 verified_snp_policy,
 verified_snp_reported_tcb,
 verified_snp_chip_id,
 verified_snp_measurement,
 verified_snp_report_data,
 verify_sev_snp_report_with_vcek,verify_sev_snp_report_with_chain,verify_tdx_quote_v4}

// FNV-1a in declaration order. Encode scalar values as little-endian u64.
fn bytes(inout h:u64,let b:Slice[u8]){
 for i in 0..b.len {h=wrapping_mul_u64(h ^ (b[i] as u64),1099511628211u64);}
}
fn scalar(inout h:u64,copy n:u64){
 let b=to_le_bytes_u64(n);
 bytes(inout h,b[..]);
}
fn hash_gpu(inout h:u64,let v:UnverifiedGpuEvidence){
 scalar(inout h,v.version as u64);
 scalar(inout h,v.unverified_device_ordinal as u64);
 bytes(inout h,v.nonce[..]);
 scalar(inout h,v.report_offset as u64);
 scalar(inout h,v.report_len as u64);
 scalar(inout h,v.cert_chain_offset as u64);
 scalar(inout h,v.cert_chain_len as u64);
}
fn hash_tdreport(inout h:u64,let v:UnverifiedTdxTdReport){
 scalar(inout h,v.report_type as u64);
 scalar(inout h,v.report_subtype as u64);
 scalar(inout h,v.report_version as u64);
 bytes(inout h,v.cpu_svn[..]);
 bytes(inout h,v.tee_tcb_info_hash[..]);
 bytes(inout h,v.tee_info_hash[..]);
 bytes(inout h,v.report_data[..]);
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
}
fn hash_snp(inout h:u64,let v:UnverifiedSevSnpReport){
 scalar(inout h,v.version as u64);
 scalar(inout h,v.guest_svn as u64);
 scalar(inout h,v.policy);
 scalar(inout h,v.reported_tcb);
 bytes(inout h,v.family_id[..]);
 bytes(inout h,v.image_id[..]);
 bytes(inout h,v.measurement[..]);
 bytes(inout h,v.report_data[..]);
 bytes(inout h,v.chip_id[..]);
 bytes(inout h,v.sig_r[..]);
 bytes(inout h,v.sig_s[..]);
}
fn hash_identity(inout h:u64,let v:VerifiedSevSnpIdentity){
 scalar(inout h,verified_snp_version(v) as u64);
 scalar(inout h,verified_snp_guest_svn(v) as u64);
 scalar(inout h,verified_snp_policy(v));
 scalar(inout h,verified_snp_reported_tcb(v));
 let chip_id=verified_snp_chip_id(v);
 bytes(inout h,chip_id[..]);
 let measurement=verified_snp_measurement(v);
 bytes(inout h,measurement[..]);
 let report_data=verified_snp_report_data(v);
 bytes(inout h,report_data[..]);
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
fn hash_trusted_quote(inout h:u64,let v:VerifiedTdxIdentity){
 let tee_tcb_svn=verified_tdx_tee_tcb_svn(v);
 bytes(inout h,tee_tcb_svn[..]);
 let mrseam=verified_tdx_mrseam(v);
 bytes(inout h,mrseam[..]);
 let mrsignerseam=verified_tdx_mrsignerseam(v);
 bytes(inout h,mrsignerseam[..]);
 scalar(inout h,verified_tdx_seam_attributes(v));
 scalar(inout h,verified_tdx_td_attributes(v));
 scalar(inout h,verified_tdx_xfam(v));
 let mrtd=verified_tdx_mrtd(v);
 bytes(inout h,mrtd[..]);
 let mrconfigid=verified_tdx_mrconfigid(v);
 bytes(inout h,mrconfigid[..]);
 let mrowner=verified_tdx_mrowner(v);
 bytes(inout h,mrowner[..]);
 let mrownerconfig=verified_tdx_mrownerconfig(v);
 bytes(inout h,mrownerconfig[..]);
 let rtmr0=verified_tdx_rtmr0(v);
 bytes(inout h,rtmr0[..]);
 let rtmr1=verified_tdx_rtmr1(v);
 bytes(inout h,rtmr1[..]);
 let rtmr2=verified_tdx_rtmr2(v);
 bytes(inout h,rtmr2[..]);
 let rtmr3=verified_tdx_rtmr3(v);
 bytes(inout h,rtmr3[..]);
 let report_data=verified_tdx_report_data(v);
 bytes(inout h,report_data[..]);
 let qe_mrsigner=verified_tdx_qe_mrsigner(v);
 bytes(inout h,qe_mrsigner[..]);
 scalar(inout h,verified_tdx_qe_isvsvn(v) as u64);
}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let leaf:Slice[u8],let ca:Slice[u8],let key:Slice[u8],inout h:u64)->u32 {
 h=14695981039346656037u64;
 if op==0u32 {
  return match parse_gpu_evidence_v1(raw){
   Option::None=>0u32,
   Option::Some(p)=>{
    hash_gpu(inout h,p);
    if p.version!=1u32 || p.unverified_device_ordinal!=3u32 || p.report_offset!=52usize || p.report_len!=leaf.len || p.cert_chain_offset!=52usize+leaf.len || p.cert_chain_len!=ca.len {return 9u32;}
    for i in 0..32 {if p.nonce[i]!=(i as u8)+1u8 {return 9u32;}}
    let report=raw[p.report_offset..p.report_offset+p.report_len];
    let chain=raw[p.cert_chain_offset..p.cert_chain_offset+p.cert_chain_len];
    if ct_eq_bytes(report,leaf)==1u8 && ct_eq_bytes(chain,ca)==1u8 {1u32}else{9u32}
   }
  };
 }
 if op==1u32 {return match parse_tdx_tdreport(raw){Option::None=>0u32,Option::Some(t)=>{hash_tdreport(inout h,t);1u32}};}
 let data=[8u8;64];
 let measurement=[9u8;48];
 let now=1800000000u64;
 if op==2u32 || op==3u32 {
  var floor=0x8103000000000201u64;
  if op==3u32 {floor=0x8103000000000202u64;}
  let parsed=match parse_sev_snp_report(raw){Option::None=>0u32,Option::Some(s)=>{hash_snp(inout h,s);1u32}};
  let pinned=match verify_sev_snp_report_with_vcek(raw,key,data[..],measurement[..]){Option::None=>0u32,Option::Some(v)=>{hash_identity(inout h,v);2u32}};
  let trusted=match verify_sev_snp_report_with_chain(raw,leaf,ca,root,crl,now,data[..],measurement[..],floor){Option::None=>0u32,Option::Some(c)=>{hash_identity(inout h,c);4u32}};
  return parsed+pinned+trusted;
 }
 let signer=[7u8;32];
 var tcb=[3u8;16];
 if op==5u32 {tcb[15]=4u8;}
 if op==6u32 {tcb[1]=4u8;}
 let parsed=match parse_tdx_quote_v4(raw){Option::None=>0u32,Option::Some(q)=>{hash_quote(inout h,q);1u32}};
 let trusted=match verify_tdx_quote_v4(raw,root,crl,now,data[..],measurement[..],signer[..],6u16,tcb[..]){Option::None=>0u32,Option::Some(c)=>{hash_trusted_quote(inout h,c);4u32}};
 parsed+trusted
}"#;

// Native-endian frames are local to this process and its child.
const DRIVER: &str = r#"
#include <stdint.h>
#include <stdio.h>
#define SLICE const uint8_t*,size_t
extern uint32_t probe(uint32_t,SLICE,SLICE,SLICE,SLICE,SLICE,SLICE,uint64_t*);
#define PART(i) data[i],n[i]
int main(void){
 static uint8_t data[6][65536];
 uint32_t op,n[6];
 while(fread(&op,sizeof op,1,stdin)==1){
  if(fread(n,sizeof n,1,stdin)!=1)return 2;
  for(int i=0;i<6;i++)
   if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
  uint64_t digest=0;
  uint32_t bits=probe(op,PART(0),PART(1),PART(2),PART(3),PART(4),PART(5),&digest);
  if(bits>255 || printf("%u:%016llx\n",bits,(unsigned long long)digest)<0 || fflush(stdout)==EOF)return 4;
 }
 return ferror(stdin)!=0;
}"#;

fn bridge(dir: &Path) -> Vec<u8> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let shared = if cfg!(target_os = "macos") {
        "-dynamiclib"
    } else {
        "-shared"
    };
    for (name, src) in [("cuda", CUDA), ("nvml", NVML)] {
        fs::write(dir.join(format!("{name}.c")), src).unwrap();
        run(Command::new("cc").current_dir(dir).args([
            shared,
            "-fPIC",
            &format!("{name}.c"),
            "-o",
            &format!("{name}.so"),
        ]));
    }
    fs::write(dir.join("capture.c"),r#"
#include "silex_gpu_rt.h"
#include <stdio.h>
int main(void){
 silex_gpu_session_t s={0};
 unsigned char nonce[32],out[SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES];
 for(int i=0;i<32;i++)nonce[i]=i+1;
 uint64_t n=0;
 if(silex_gpu_rt_init(2) || silex_gpu_session_open(SILEX_GPU_MODE_REAL,SILEX_GPU_PROT_CONFIDENTIAL,3,&s)
    || silex_gpu_attest(s,nonce,32,out,sizeof out,&n) || n!=87 || silex_gpu_session_close(s))return 1;
 silex_gpu_rt_shutdown();
 return fwrite(out,1,n,stdout)!=n;
}"#).unwrap();
    run(Command::new("cc")
        .current_dir(dir)
        .args(["-std=c11", "-pthread", "-I"])
        .arg(repo.join("include"))
        .arg(format!(
            r#"-DSILEX_CUDA_DRIVER_PATH="{}/cuda.so""#,
            dir.display()
        ))
        .arg(format!(r#"-DSILEX_NVML_PATH="{}/nvml.so""#, dir.display()))
        .arg(repo.join("runtime/silex_gpu_rt_cuda.c"))
        .args(["capture.c", "-ldl", "-o", "capture"]));
    run(Command::new(dir.join("capture")).current_dir(dir))
}
const CUDA: &str = r#"
#include <assert.h>
#include <string.h>
int calls, contexts, bad_pci, fail_pop;
int cuInit(unsigned flags) { ++calls; return flags != 0; }
int cuDeviceGetCount(int *count) { ++calls; *count=4; return 0; }
int cuDeviceGet(int *dev,int ordinal) { ++calls; *dev=ordinal+42; return 0; }
#ifndef NO_PCI
int cuDeviceGetPCIBusId(char *s,int n,int dev) {
    ++calls;
    assert(n>=13 && (dev==42 || dev==45));
    if(bad_pci==1) { s[0]=0; return 0; }
    if(bad_pci==2) { memset(s,'X',n); return 0; }
    strcpy(s,dev==42 ? "0000:65:00.0" : "0000:66:00.0");
    return 0;
}
#endif
static int ctx;
int cuCtxCreate_v2(void **out,unsigned flags,int dev) {
    ++calls; ++contexts; *out=&ctx; return flags || dev!=42;
}
int cuCtxPopCurrent_v2(void **out) { ++calls; *out=&ctx; return fail_pop; }
int cuCtxPushCurrent_v2(void *p) { ++calls; return p==NULL; }
int cuCtxDestroy_v2(void *p) { ++calls; return p!=&ctx; }
#define UNUSED_API(fn) int fn(void) { ++calls; return 1; }
UNUSED_API(cuCtxSynchronize)
UNUSED_API(cuStreamCreate)
UNUSED_API(cuStreamDestroy_v2)
UNUSED_API(cuStreamSynchronize)
UNUSED_API(cuMemAlloc_v2)
UNUSED_API(cuMemFree_v2)
UNUSED_API(cuMemsetD8Async)
UNUSED_API(cuMemcpyHtoD_v2)
UNUSED_API(cuMemcpyDtoH_v2)
UNUSED_API(cuModuleLoadDataEx)
UNUSED_API(cuModuleUnload)
UNUSED_API(cuModuleGetFunction)
UNUSED_API(cuLaunchKernel)
"#;

const NVML: &str = r#"
#include <string.h>
static int device;
int nvmlInit_v2(void){return 0;}
int nvmlShutdown(void){return 0;}
int nvmlSystemGetConfComputeState(unsigned *s){s[0]=2;s[1]=1;s[2]=0;return 0;}
int nvmlDeviceGetHandleByPciBusId_v2(const char *pci,void **out){
 *out=&device;return strcmp(pci,"0000:66:00.0");
}
int nvmlDeviceGetMigMode(void *d,unsigned *cur,unsigned *pending){
 *cur=*pending=0;return d!=&device;
}
int nvmlDeviceGetConfComputeGpuAttestationReport(void *d,unsigned char *r){
 unsigned n=32;memcpy(r+4,&n,4);memcpy(r+44,r+12,n);return d!=&device;
}
int nvmlDeviceGetConfComputeGpuCertificate(void *d,unsigned char *c){
 unsigned n=3;memcpy(c+4,&n,4);memcpy(c+4104,"abc",n);return d!=&device;
}
"#;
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
}

#[derive(Clone, Default)]
struct Case {
    op: u32,
    raw: Vec<u8>,
    root: Vec<u8>,
    crl: Vec<u8>,
    leaf: Vec<u8>,
    ca: Vec<u8>,
    key: Vec<u8>,
}
#[derive(Default)]
struct Batch {
    input: Vec<u8>,
    labels: Vec<(&'static str, u32, u8)>,
}
impl Batch {
    fn add(&mut self, label: &'static str, c: &Case, bits: u8) {
        self.labels.push((label, c.op, bits));
        self.input.extend(c.op.to_ne_bytes());
        let fields = [&c.raw, &c.root, &c.crl, &c.leaf, &c.ca, &c.key];
        for b in fields {
            self.input
                .extend(u32::try_from(b.len()).unwrap().to_ne_bytes());
        }
        for b in fields {
            self.input.extend(b);
        }
    }
    fn framing(
        &mut self,
        r: &mut SplitMix,
        c: &Case,
        header: usize,
        max: usize,
        offsets: &[usize],
    ) {
        for n in [0, 1, header - 1, header, max + 1, c.raw.len() - 1] {
            let mut bad = c.clone();
            bad.raw.resize(n, 0);
            self.add("size", &bad, 0);
        }
        for n in [1, 4, 64] {
            let mut bad = c.clone();
            bad.raw.extend((0..n).map(|_| r.next().to_le_bytes()[0]));
            self.add("trailing", &bad, 0);
        }
        // Cycle through the selected framing offsets. Disjoint mask ranges per pass
        // guarantee 48 distinct corruptions for each format and seed.
        let first = r.pick(offsets.len());
        for i in 0..48 {
            let mut bad = c.clone();
            let off = offsets[(first + i) % offsets.len()];
            let mask = 1 + 32 * (i / offsets.len()) + r.pick(32);
            bad.raw[off] ^= u8::try_from(mask).unwrap();
            self.add("seeded framing", &bad, 0);
        }
    }
    fn signatures(&mut self, r: &mut SplitMix, c: &Case, starts: [usize; 2], width: usize) {
        // Each measurement byte is signed but unconstrained by the parser.
        let measurement = if c.op == 2 { 144 } else { 184 };
        for i in 0..8 {
            let mut bad = c.clone();
            bad.raw[measurement + 6 * i + r.pick(6)] ^= 1 << r.pick(8);
            self.add("signed measurement", &bad, 1);
        }
        for start in starts {
            for _ in 0..3 {
                let mut bad = c.clone();
                bad.raw[start + r.pick(width)] ^= 1 << r.pick(8);
                self.add("signature", &bad, 1);
            }
        }
    }
}
fn hex(s: &str) -> Vec<u8> {
    s.lines()
        .flat_map(|line| line.as_bytes().chunks(2))
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn put(b: &mut [u8], i: usize, n: u32) {
    b[i..i + 4].copy_from_slice(&n.to_le_bytes());
}
fn gpu(batch: &mut Batch, r: &mut SplitMix, mock: Vec<u8>) {
    let good = Case {
        raw: mock,
        leaf: (1..=32).collect(),
        ca: b"abc".to_vec(),
        ..Case::default()
    };
    batch.add("NVML", &good, 1);
    batch.framing(
        r,
        &good,
        52,
        13364,
        &[0, 1, 2, 3, 4, 5, 6, 7, 44, 45, 46, 47, 48, 49, 50, 51],
    );
    for (a, b, ok) in [
        (1, 1, 1),
        (8192, 5120, 1),
        (0, 2, 0),
        (2, 0, 0),
        (8193, 1, 0),
        (1, 5121, 0),
    ] {
        let mut c = good.clone();
        c.raw.truncate(52);
        put(&mut c.raw, 44, a);
        put(&mut c.raw, 48, b);
        c.leaf = vec![17; a as usize];
        c.ca = vec![33; b as usize];
        c.raw.extend(&c.leaf);
        c.raw.extend(&c.ca);
        batch.add("GPU limits", &c, ok);
    }
    for off in [4, 44, 48] {
        let mut c = good.clone();
        put(&mut c.raw, off, u32::MAX);
        batch.add("GPU overflow", &c, 0);
    }
}
fn amd(batch: &mut Batch, r: &mut SplitMix) {
    // M105 Milan/Genoa layout. Signature limbs are little-endian with 24 padding bytes.
    let mut raw = vec![0; 1184];
    raw[0] = 3;
    raw[52] = 1;
    raw[80..144].fill(8);
    raw[144..192].fill(9);
    raw[384..392].copy_from_slice(&0x8103_0000_0000_0201u64.to_le_bytes());
    raw[416..480].fill(6);
    raw[672..792].copy_from_slice(&hex(SNP_SIG));
    let c = Case {
        op: 2,
        raw,
        root: hex(ARK),
        leaf: hex(LEAF),
        ca: hex(ASK),
        key: hex(VCEK),
        ..Case::default()
    };
    batch.add("SNP", &c, 7);
    batch.add(
        "ARK CRL",
        &Case {
            crl: hex(ARK_GOOD),
            ..c.clone()
        },
        7,
    );
    // Chain policy does not apply to the independently pinned key.
    batch.add(
        "revoked ASK",
        &Case {
            crl: hex(ARK_REVOKED),
            ..c.clone()
        },
        3,
    );
    batch.add(
        "duplicate VCEK OID",
        &Case {
            leaf: hex(DUP_LEAF),
            ..c.clone()
        },
        3,
    );
    batch.add("SNP rollback", &Case { op: 3, ..c.clone() }, 3);
    batch.framing(
        r,
        &c,
        672,
        1184,
        &[1, 2, 3, 48, 49, 50, 51, 52, 53, 54, 55, 720, 743, 792, 815],
    );
    for mask in [4, 8] {
        let mut bad = c.clone();
        bad.raw[10] |= mask;
        batch.add("SNP policy bits", &bad, 0);
    }
    for off in (720..744).chain(792..816) {
        let mut bad = c.clone();
        bad.raw[off] = 1;
        batch.add("SNP signature padding", &bad, 0);
    }
    // The pinned key verifies the new signature. Only the chain enforces SIGNING_KEY.
    let mut policy = c.clone();
    policy.raw[72] = 4;
    policy.raw[672..792].copy_from_slice(&hex(SNP_POLICY_SIG));
    batch.add("signed SNP SIGNING_KEY", &policy, 3);
    let mut tampered = c.clone();
    tampered.raw[4] ^= 1;
    batch.add("unsigned change to guest_svn", &tampered, 1);
    batch.signatures(r, &c, [672, 744], 48);
}
fn quote(pem: &[u8]) -> Case {
    let mut raw = vec![0; 636];
    raw[..8].copy_from_slice(&[4, 0, 2, 0, 129, 0, 0, 0]);
    raw[48..64].fill(3);
    for (v, i) in (4..).zip([64, 232, 280, 328, 376, 424, 472, 520]) {
        raw[i] = v;
    }
    raw[169] = 1;
    raw[176] = 3;
    raw[184..232].fill(9);
    raw[568..632].fill(8);
    raw.extend(hex(QUOTE_BODY));
    raw.extend(pem);
    let n = u32::try_from(raw.len()).unwrap();
    for (i, base) in [(632, 636), (766, 770), (1225, 1229)] {
        put(&mut raw, i, n - base);
    }
    Case {
        op: 4,
        raw,
        root: hex(ROOT),
        ..Case::default()
    }
}
fn intel(batch: &mut Batch, r: &mut SplitMix) {
    let mut td = Case {
        op: 1,
        raw: (0..=255).cycle().take(1024).collect(),
        ..Case::default()
    };
    td.raw[0] = 129;
    td.raw[495..512].fill(0);
    batch.add("TDREPORT", &td, 1);
    batch.framing(
        r,
        &td,
        256,
        1024,
        &[
            0, 495, 496, 497, 498, 499, 500, 501, 502, 503, 504, 505, 506, 507, 508, 509, 510, 511,
        ],
    );
    td.raw[512] |= 1;
    batch.add("TDREPORT debug", &td, 0);
    let pem = [PCK, PLATFORM].concat();
    let c = quote(&pem);
    batch.add("PCK", &c, 5);
    batch.add("matching root", &quote(&[&pem[..], ROOT_PEM].concat()), 5);
    batch.add("NUL", &quote(&[&pem[..], &[0]].concat()), 5);
    batch.add(
        "21-octet CRL",
        &Case {
            crl: hex(PCK_GOOD),
            ..c.clone()
        },
        5,
    );
    batch.add(
        "revoked PCK",
        &Case {
            crl: hex(PCK_REVOKED),
            ..c.clone()
        },
        1,
    );
    batch.add("TDX rollback", &Case { op: 5, ..c.clone() }, 1);
    batch.add(
        "duplicate PCK OID",
        &quote(&[DUP_PCK, PLATFORM].concat()),
        1,
    );
    batch.framing(
        r,
        &c,
        636,
        c.raw.len(),
        &[
            0, 1, 2, 3, 4, 5, 6, 7, 632, 633, 634, 635, 764, 765, 766, 767, 768, 769, 1225, 1226,
            1227, 1228,
        ],
    );
    let mut debug = c.clone();
    debug.raw[168] |= 1;
    batch.add("TDX debug", &debug, 0);
    for kind in [0u16, 6] {
        let mut bad = c.clone();
        bad.raw[1223..1225].copy_from_slice(&kind.to_le_bytes());
        batch.add("TDX certificate type", &bad, 0);
    }
    // The module version must match exactly, even when it exceeds the floor.
    let mut module = c.clone();
    module.raw[49] = 4;
    module.raw[636..700].copy_from_slice(&hex(MODULE_SIG));
    batch.add("signed TDX module mismatch", &module, 1);
    module.op = 6;
    batch.add("signed TDX module match", &module, 5);
    for off in [376, 424, 472, 520] {
        let mut bad = c.clone();
        bad.raw[off] ^= 1;
        batch.add("unsigned change to RTMR", &bad, 1);
    }
    batch.signatures(r, &c, [636, 1154], 64);
    for (off, width) in [(632, 4), (766, 4), (1218, 2), (1225, 4)] {
        let mut bad = c.clone();
        bad.raw[off..off + width].fill(255);
        batch.add("TDX length max", &bad, 0);
    }
    // Reframe each PEM change so only verification can reject it.
    let mut wrap = pem.clone();
    wrap.insert(28 + 60, 10);
    let mut blank = pem.clone();
    blank.insert(PCK.len(), 10);
    let mut pad = pem.clone();
    let i = pad.iter().position(|&b| b == b'=').unwrap();
    // Change only unused bits of the final sextet (same decoded DER).
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let index = alphabet.iter().position(|&b| b == pad[i - 1]).unwrap();
    pad[i - 1] = alphabet[index + 1];
    let mut misplaced = pem.clone();
    misplaced[30] = b'=';
    let crlf = std::str::from_utf8(&pem)
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    for p in [wrap, blank, pad, misplaced, crlf] {
        batch.add("bad PEM", &quote(&p), 1);
    }
}
#[test]
fn evidence() {
    const RECORD: usize = 19; // One status digit, colon, 16 hex digits and newline.
    let seed = env::var("SILEX_SIM_SEED").map_or(0x511e_0290_0000_0001u64, |v| {
        let s = v.replace('_', "");
        s.strip_prefix("0x")
            .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
            .unwrap()
    });
    eprintln!("SILEX_SIM_SEED={seed}");
    let path = Path::new(env!("CARGO_BIN_EXE_silexc"))
        .parent()
        .unwrap()
        .join(format!("m108-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let dir = &scratch.0;
    build(
        dir,
        FREE,
        &[
            "--freestanding",
            "--target=x86_64-unknown-none-elf",
            "--release",
        ],
    );
    let mut r = SplitMix(seed);
    let mut batch = Batch::default();
    gpu(&mut batch, &mut r, bridge(dir));
    amd(&mut batch, &mut r);
    intel(&mut batch, &mut r);
    assert!(
        batch
            .labels
            .iter()
            .filter(|x| x.0 == "seeded framing")
            .count()
            >= 150
    );
    let mut counts = std::collections::BTreeMap::new();
    for &(label, _, _) in &batch.labels {
        *counts.entry(label).or_insert(0usize) += 1;
    }
    eprintln!("{counts:?}");
    fs::write(dir.join("driver.c"), DRIVER).unwrap();
    fs::write(dir.join("cases"), &batch.input).unwrap();
    let mut dev_output = Vec::new();
    for mode in ["--dev", "--release"] {
        build(dir, PROBE, &[mode, "--max-stack-bytes=98304"]);
        run(Command::new("cc")
            .current_dir(dir)
            .args(["driver.c", "m.o", "-o", "probe"]));
        let start = Instant::now();
        let child = Command::new(dir.join("probe"))
            .current_dir(dir)
            .stdin(fs::File::open(dir.join("cases")).unwrap())
            .output()
            .unwrap_or_else(|e| panic!("SILEX_SIM_SEED={seed} {mode} completed=0: {e}"));
        let output = child.stdout;
        let completed = output.chunks_exact(RECORD).len();
        let context = format!("SILEX_SIM_SEED={seed} {mode} completed={completed}");
        assert!(
            child.status.success(),
            "{context} {} {}",
            child.status,
            String::from_utf8_lossy(&child.stderr)
        );
        eprintln!("{context} in {:?}", start.elapsed());
        assert_eq!(completed, batch.labels.len(), "{context}");
        assert_eq!(output.len(), RECORD * completed, "{context}");
        for (i, (&(label, op, expected), line)) in batch
            .labels
            .iter()
            .zip(output.chunks_exact(RECORD))
            .enumerate()
        {
            let msg = format!("{context} case {i} op {op} {label}");
            if mode == "--release" {
                let dev = &dev_output[i * RECORD..(i + 1) * RECORD];
                assert_eq!(dev, line, "{msg} backend mismatch");
            }
            assert_eq!(&line[..2], &[b'0' + expected, b':'], "{msg}");
            assert_eq!(line[18], b'\n', "{msg}");
            assert!(line[2..18].iter().all(u8::is_ascii_hexdigit), "{msg}");
            // Only an all-None case should retain the FNV offset basis.
            assert_eq!(&line[2..18] == b"cbf29ce484222325", expected == 0, "{msg}");
        }
        if mode == "--dev" {
            dev_output = output;
        }
    }
}

// Fixed public test vectors generated with M105's OpenSSL fixture builders.
// Keep the signed bytes fixed for replay. No private keys or host clock required.
const ARK: &str = "
3082052f308202dea003020102020101304606092a864886f70d01010a3039a00f300d06096086480165030402020500
a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a0603
5504030c0361726b301e170d3234303130313030303030305a170d3334303130313030303030305a300e310c300a0603
5504030c0361726b30820222300d06092a864886f70d01010105000382020f003082020a0282020100adac63f2b773d8
c8c5546bf6e0113684d53a34012a2520878639cbd4259ad7efef75ea8225e6dddbf7e445c25cb4955ff2b879df261952
be802a80182cccf52153a02cabe94326ee5239add59fe285ded8276527fe1dab729a0028ca2cd8b340d7e31b42643b4f
e75d38e57ce83de4cbfa810cdb69ea2e8d72341f36c71b1a22a8c90dbe6c57ae5ac0990413c4a5f5e3f88b17b155fea9
dc131844b2d6a1adeac1893dcbea5a90f535724b30061aabc66862dac358a8223cbb929303945e8dda164d9ee5f09439
58021a027f63f92423b56733eb4a19aa21b3a6da5943eb3ac6263a88d0cf7174ffe3a558ba64b75909819fcef943dedd
9362662733deaaf301e16d255ea32bffb8c3e22c7dcc71f296ac418f66c8c0462849d11a4de49bc5aa45adcff8769290
2bd9f50747d5dbdb26a655406272074aa687587c8624b73c03774406ad52522057dfc65a0fda875a015051396e1d082e
8b56ef01ec711c0772e34fd41a8b5f06a4edc5d568870dd762eb59e668ed0de4975ea4680af73f087fd8860482cecf3b
e4ebb1d66d1c2a92317ad1bfef42754d500429db034284d95cf90b27f7fec55c57bc2b215833d135d574727d73686d94
1fe8a07b1f5f55962f840e813cb5d57253a20c692be70429dbaab34642bda9826d0db0cd08047385f30e839ef66a7089
9e7b8fb2d585c5be78e56f98f483d7b804d41a4595684751930203010001a326302430120603551d130101ff04083006
0101ff020101300e0603551d0f0101ff040403020106304606092a864886f70d01010a3039a00f300d06096086480165
030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a3030201010382
0201002895439a02adb48d2323d24be1991e8db56db32f38907e5b5c6e5c729f24be65968702bb7c5325ef0d447bfa89
6453735746f8562e7cf4e4c4f2f9c6f9fa6679cf92615e9877d17479af1ac070c09251537aff705e162b4be583cc5bb6
ee0a09c92b925a6792e700bb39a636fb5a1a0c1f1ad8a29077e39e63928d082bb3e655d115f43d3efdd402979ca7fdeb
2c37120d8bda9715d28ebd248d135c3cdc52659ed213597e8919e85d22048164ca35ed825ba9827a28ccabfbb32a9af8
0c80c78d249d85aa5588594a7298cc72bc609ec37a997f5d49a70cc035663022a38a5d1a79a44c861eb00419bf56dbe3
f1a6b05a8f310dfab4744f4284e70085c3bd2d41e53e174f3ce8f337e0473fa65ab7b01760ea052b190b78d0eb11a168
5ae74f3d06e4c870ec6aa80dee0b73af1bc5c92c46fd6d96dcdbe98c6ff172aa635aff98272927222bc8f87dca90c4d1
97c6f8183078c6e863710a6534ece61d293ac385cf53bc9eb4a8e78e2c567ae1054f87bcdf16df55d02e033adcf6f89f
6eba4999e8ce891fd2e644d92cba85502c1b40efbd10cf940dbc0520a353cfce9ed0e6f27b4513e3e33027956b7288ac
17da202374f09d1671f7fe3f625241601e0132530ff622917c007e6b0d6b47ada9e6df734da35e2400f8d0b9997c39f6
6a89f1f876542b0d1d1b53f022a901b0504b9c64ca61a5c033faab8ab17f5c201db4bf
";
const ASK: &str = "
3082055830820307a003020102020102304606092a864886f70d01010a3039a00f300d06096086480165030402020500
a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a0603
5504030c0361726b301e170d3234303130313030303030305a170d3334303130313030303030305a300e310c300a0603
5504030c0361736b30820222300d06092a864886f70d01010105000382020f003082020a028202010097e42acbb9625e
996c71277c136d4a6b93c091fa8ff550a74c3f8b8acac67945ceeacd96d6ba7209de53567855507371f11da4ea6180c6
57950209b3a5806e140fc663b9a39e870b9d5535ad2c03a9945dda06d921ea6abdabfc3496e351e388fbd456ba225b4b
c4026df861eaf2964862f8bdc3f1967f8d837370e8484af90f6cfcb529e1e7c68adcf104f145eedc443707cd1257630c
2a823fa8e0c94f4450fa2e4365ad4d28e147bc0440a614be5a3de87f370023742c8a2aea3fef0b33278b0456bed7741a
3e9490b6b75b5770f265e05c6bfdfcfe6539eac6e92ae7a860ab3361ae180540532586af3f00d214508694becb7979c4
e729ad40f077c76e4f81ccb39c6191034268ef879258046dc5ee03fd43c26c0a098820c7e304ac3b80e5cade9b774930
bf684c6c9181555252b5ed596c8fb6c3e7c3ab4e2b780a22f5a1c302bfd484612754991c1e8310b1fed4f89e834631cc
2e15ae5e1160d21728432fa8aa8853fffe1c1546e971e196298138a5e713dcf39007971dea9ecc0cfb00c51ab41c2ce3
942954d2fc0b8c2903781946bf5d7258841d459720f1a62b6f8a1a04b3f4f9543af5c86401d3e704b7c8719865d04483
0ce01864e7c746829cac46d67f5d37503fd3a3ec1e22bfe5b1ddb736042bd248891cb8014261beb9bae951d81549a89b
760e5359752b24ec689ad152b550b8d2fcb8d6bcd7320152f50203010001a34f304d30120603551d130101ff04083006
0101ff020100300e0603551d0f0101ff04040302010630270603551d1f0420301e301ca01aa0188616687474703a2f2f
6973737565722e746573742f63726c304606092a864886f70d01010a3039a00f300d06096086480165030402020500a1
1c301a06092a864886f70d010108300d06096086480165030402020500a203020130a30302010103820201009cd66c6a
2811f163ccbbc84f346981e5dfcd7d434ca37f27890ba60bb5391d9395ed2ca616f6480cdc8fad2c59fbf2b1690c3051
aa9f5264810b97b2d30e08800fe3ef153a6c9d18bd252c3b6fb0e6f38dea431a615748e16b59ab6c0e92a401889f30ea
08c362639c685d9c8d6666c0a548a516feb6ecf5fdec8d1a3c630f8c226e77bfb84e4838205e63c1bd20b0eb22cd7333
48ab87f77729ae980d69345ad5795966fa048f69bcf45423ffebd7c4b9637e6c2185f8015866a7660dfb04255a479b2a
2e8d160632ec42a4f28abb20306fd934ce0b33218d01206d97366a12341a8e2b44b3fa07ae06a956a5fd742bf8cd34f0
438e8a69c014b867f17be1009b5ebeb849f11746825ae8662cb6490132e7debb52346090c46af1649d44b55213dda5fe
ea037dac95de93415e760fde0b5fb67789faf545e4477611046952631d8279101c88f9e8e8c73a1ee06fdfad4412dc64
ebcf79adc5273c2916726967441cf265e72e6515d5cfb962aa0f23700cf298ef2da50be255ba411b64395b65f4242f5b
d132f15e3458ddb2ddd0ca615cabe8421c21a325541fd5008b09300eb8742a28a22a4c96ffb9cf1b1322eb3aa5239f02
cf71d61fc397ec60c8992f53df1364c71fc967368e886c4ac2441efdf2d1cbd48866ede9d07b19aecd0a9a1554415098
ac9989c337bb6ae6e4768965e05ac659b1b6205e39c6e2868f72b683
";
const LEAF: &str = "
3082040e308201bda003020102020100304606092a864886f70d01010a3039a00f300d06096086480165030402020500
a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a0603
5504030c0361736b301e170d3234303130313030303030305a170d3334303130313030303030305a300f310d300b0603
5504030c047663656b3076301006072a8648ce3d020106052b810400220362000441b5ae4a37a8ccc76df88954f63c68
68cc2d879b1abdb7fd45b93d964c3a17707ce3518a036548ba953ed789fa1d284b1dff29892b6e994b5110660bb90a81
b6683b1590d27e6118de8bd35738e61f2731e3c1b482af7197e0d444177f63199aa381b13081ae301006092b06010401
9c7801010403020100304d06092b060104019c7801040440060606060606060606060606060606060606060606060606
060606060606060606060606060606060606060606060606060606060606060606060606060606063011060a2b060104
019c7801030104030201013011060a2b060104019c7801030204030201023011060a2b060104019c7801030304030201
033012060a2b060104019c78010308040402020081304606092a864886f70d01010a3039a00f300d0609608648016503
0402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101038202
0100770709074aa94bc641d83c5447fccfb2016599647f0e99f5e858947990059e5d0e1e575bb6bc94bfa38429907fa5
0a023e5fe46aaaf018172945798363fa03476e66702c83759049966ece7a81fcb1af0f3c1faacbc67d2a617d9d00e0ea
9e2176b406e72ee025e21a8653525cd09f884fabfb1f64d3bdbbebdef098cef1842b6ee712b862a4b70843809d634ffd
17366b4551e0a3345fa095d5bf3c47531391fb8c84889f85768d2b24e88463d4c0b17a6325f525e4c50631144bee2df6
765dd7dd929d97a0002895be4aabac335921fbe4fcff73a5bb9ef31a193baab6f5906c6276f60e0df497d19217cbdb9d
f7ccd4198092b77bcd4b2cdb8b9f10a571256ac65d8b204541a8cb0ba73611b5c3262c0c3c8862c8444b979ab167a779
b80eae64654448affe4ad3b5a8569f0e95dcfb5697eb1105e610f21fede20743a3031a619e6f263b6e122139d81908fe
ea50a7cdfb29f11b796352001ba3d4d4b35d5a4ec088384306ffd36177a68ce0af9bae919d49e21a6944310c3e4fba7a
ab7c9186b30130e8950027cd48cad17f8883b893372a1efa61d44c46f1fcb23bccd45ef1ae7b424e595e3af165ee3015
3079f2bb5855e90f4c34ea037e0ce37dfb083d16dd9781fc1e6b067f0e42640ce115bc5e744c5e16ecd201acaa67bafb
bfdd490e1f68217c4d7c282a036e444b7c2118ec89a9db7141282ee6872d4e7adc3c
";
const VCEK: &str = "
0441b5ae4a37a8ccc76df88954f63c6868cc2d879b1abdb7fd45b93d964c3a17707ce3518a036548ba953ed789fa1d28
4b1dff29892b6e994b5110660bb90a81b6683b1590d27e6118de8bd35738e61f2731e3c1b482af7197e0d444177f6319
9a
";
const SNP_SIG: &str = "
d15c092528b65328335b7190505deeea21181af010c13f1098db099808af7bb98b9b20691c2c338fd34adc01b523d57b
0000000000000000000000000000000000000000000000003a33140949fbdbc1005071a774a5adc3ac3aaa1b5d9dc943
71d9838c65e23621caa16eacfde02d76004c7be74c3ed07d
";
const SNP_POLICY_SIG: &str = "
f5b72fe16075485cfca69d658a1ceffdaf47e703eb3c57f7e03763c9f8cc9917c191ecefbe36c5fc207b9f40963ebbe6
00000000000000000000000000000000000000000000000008a15d6bc14b3200dd8b1ae0e218948ad6e65b2da0d65871
c2ae861462fc56556aa7af0f603f4a6272b86c4cc3cf2f13
";
const DUP_LEAF: &str = "
30820420308201cfa003020102020100304606092a864886f70d01010a3039a00f300d06096086480165030402020500
a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a0603
5504030c0361736b301e170d3234303130313030303030305a170d3334303130313030303030305a300f310d300b0603
5504030c047663656b3076301006072a8648ce3d020106052b810400220362000441b5ae4a37a8ccc76df88954f63c68
68cc2d879b1abdb7fd45b93d964c3a17707ce3518a036548ba953ed789fa1d284b1dff29892b6e994b5110660bb90a81
b6683b1590d27e6118de8bd35738e61f2731e3c1b482af7197e0d444177f63199aa381c33081c0301006092b06010401
9c7801010403020100304d06092b060104019c7801040440060606060606060606060606060606060606060606060606
060606060606060606060606060606060606060606060606060606060606060606060606060606063011060a2b060104
019c7801030104030201013011060a2b060104019c7801030204030201023011060a2b060104019c7801030304030201
033012060a2b060104019c78010308040402020081301006092b060104019c7801010403020100304606092a864886f7
0d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648016503
0402020500a203020130a30302010103820201003159eb8b2d7666203151dbbbd3659a9c442a667d3ed685f94c739084
6da3e4c956e3ff2d13be358c0723b3bb5932684ac7d5d9c24cbb09e7289e9de40fda1a194b31c3b57e4f0740494cfceb
2a877e639e560a2e8d72ea7e2958c9e706e5e33cd8ce633a7bd3904613b0273319597e139d33e3e58e7a6f816c01d28b
7ee428634b4d85fb7ccea5ddad64c9b2a360f850a4e0881943b1bbb3edf79c98124a2bcdfe9bdae2f92b1a5bfc084165
8cb3c879ccaf94760b0af92ccfb18f221f6bfa9bf6fe9f27172346a70f79885ab8864fbf9d8b7188d80875b880cd39cc
4087c4d697edc56862bec573f3230b3c9edcbbf0fd4ecc28168615ada0851d401279792ce13d5ef362c74a9301481716
9dd4a727594c83b6a14742c64194c7fb3ffc5ba73d044887baf29962cbba1a198c0178d7cd9332f0544bf471e195fe19
dc82da0a5dc3e15cc617839e6c38053a8c62b364f1081644118483ce77a5c53c5a287379c7a51781022c56933a5812f9
1df59ef404b8ff010b878f8fb85a0cf583e75fc015554fc72b2b3b4eb5b66941d2b13a67c05c0166775eb27e15b5e1cc
7e96e24c65bf1d669f253784736f9d4d7b8393775f1a97fcad2b94f3cf3f498c441160d1ae754c2ac39061fecd1711fb
582b50830bee7faf47a9291f0d9059d841491a6a59b902c367003e2216e902be4a0c6e261c5c801926e851dcdf62057d
c8a333b1
";
const ARK_GOOD: &str = "
308202ef30819f020101304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a0609
2a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a06035504030c0361
726b170d3235303130313030303030305a170d3332303130313030303030305a30143012020103170d32353031303130
30303030305aa00e300c300a0603551d140403020105304606092a864886f70d01010a3039a00f300d06096086480165
030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a3030201010382
0201009df3a0b8b1363e62be2950e0150786e9a09949a44b6d73dcd76b33cc53a732aa4d8f4654a9a0c3058743f99b16
9c998ccb4f8c515c1d1766184d277e841edf45dc1ae19ba5d15259ebd44612ce6a957dda031bd707f11259823892978b
b530a1cee3af696886aedaa6d1e0a1d75288e6796dce0e87431c3230111698fe7a27de94bfcd2fef37692f5b3de6616f
7d0499432a8a9558470025e62fd804c0bbd6465214ae06e8eed22a2cf39c21d09eb0904da7fff2d639236931609b3f53
f065d7d731cf4c22efa2db8100ceccaa9ef6ff1b67cec3f19d6a7444ea1bd980470845388227a24a27e0cff511b3ebdf
2c3aefef390f2edaba7b3d5c5676fde28a8c9ef293df3e5db867f0957f132a71e1e97c0388ad60311334d502691426b5
816a4809ee50a752bb7e6680ea0b9093530ad48d0b9fb3b9a77a7762a891d522edc47e1e2bb6f0b84d18fb6e35e957c9
5e6fbc0f8c176e922be1ce04989ba5eacf4332bf7f7623374915511ad0f277a53478a4ef6fd04a1e8ff2b2cb48a639fe
0b2772293b8f01fbe49938f66fb4414854fcf05ccaa3e72116f2edf5ae076604c1b9a539ab263f1e0426a0b98d407227
684f036e29eafd2402656a9533209133de82f3f46d62a38703299efe2a06a4b02ef71b41f28950d087141a6aca48c962
9393a89df3ba662ed56963d7abfca5457f7c8082cfcfd912997a2dc5a2a18382818e39
";
const ARK_REVOKED: &str = "
308202ef30819f020101304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a0609
2a864886f70d010108300d06096086480165030402020500a203020130a303020101300e310c300a06035504030c0361
726b170d3235303130313030303030305a170d3332303130313030303030305a30143012020102170d32353031303130
30303030305aa00e300c300a0603551d140403020105304606092a864886f70d01010a3039a00f300d06096086480165
030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a3030201010382
0201005b76b5f969aed24165d541d89c6056953aaf50af753c2198a889d744330f7de981a89737b14913746ab9ef29cd
d56eba94de2009e12d3ce2b1c9827a3dec52f39c1198ca729c4c578ecf8956d1670c8146d945601f8535972b3dc5e0b0
f15e5fbcb87d4e6d2f18d9262dc4de89d78dfebbe8802bbf10b00454b7bb2c7a90f76c745434f8b53513ba9869f82385
9ab8ab9e2ea1b6071b5fd69624f09b42b3bc082fe4c16168afbd601509777e4ed12ce54f285baf96f93add749c224ef1
447a97a61c29c5ba091ea52c7c1ff87efde59db79c43694b58626dff904e3b259af9b87bc19494aa7966f2f8f297f851
792e9ded767416b460c36c78dbaaf2437585f5526b7e121ec9c7e0c93c9389df2b2d85309090168bb1a96d356976f9c8
c51aa61e7d6b307d71a6d2738c0eb1551b783a595c1581c694442c19eb5b3c32ffcc109fb3734e23a22fa62c53134dfd
58dc3fc558c12dd0956fdd0eeb05a695d67559a32934d29eb1d6924db132e7796c1e8ca7cb489ad6c66612fc1580026c
8662762bf3c4f4322af5e8f69dc7ec6552e3fb0ecf2aaccf5d715e0b19395a942267e863b0bb1f3436a078bacc8de3bf
46ad512681a681f0d8175c37707009a14a2ffb314d540a4586696df6e962587678b25e243e6e0ad66864d78144d9f095
14dbc35a158aee7665c2f329912e3056cd7f4c61f56d34af60de8121cfa4f3ce64e53d
";
const ROOT: &str = "
308201333081d9a003020102020101300a06082a8648ce3d040302300f310d300b06035504030c04726f6f74301e170d
3234303130313030303030305a170d3334303130313030303030305a300f310d300b06035504030c04726f6f74305930
1306072a8648ce3d020106082a8648ce3d030107034200040b7dcf8a71496eb1721c16c79e12b43dcb657c9ed5c6811a
0621df17e55a8c514f7193f18aa237e3c8109879ab0a47ab3d2b2e45c51f40e888c002c9bc9fc3bba326302430120603
551d130101ff040830060101ff020101300e0603551d0f0101ff040403020106300a06082a8648ce3d04030203490030
46022100d08d54f08632584deb5bb119fe6ef790904536680d21e2436863ae2288e8de95022100f93f2f6531b199e49f
c728c5fdc94a83e27a7c399ce8c33c37652322b165ae93
";
const QUOTE_BODY: &str = "
8908d2aa637c40409c65bf4b54356a42553dfe367e9086c971f6efa897aa2d5ff0c9749908f489a8cdc3cb8647cea6c7
f9e16757ed9c9e13947978972351e0d84494d4faa0079f85d311c13bfe9d5283faa6a7a6acc9b35484ed6975710e9846
73aa6214ec00ba878556b30850715cc5c4055ede88f57f4c31be6b69d487cfc906002306000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000707070707070707070707070707070707070707070707070707
070707070707000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
000000000000020006000000000000000000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000ae0af8503c41cbd60dd180a88a035143fa8baf0bbe2783634656
8a4968d5e2430000000000000000000000000000000000000000000000000000000000000000548cf4fbe0b01586b5c8
b380a16b12ffe0f7637f5672ec564e09cb559667492a37780936983befd49af210e42802fb45c49dde88d72de44e937f
da43c31f19410300111213050058040000
";
const MODULE_SIG: &str = "
4b146b7e73179d62e1d42bacceddadd2421cd464cc356bacc2f7b9aec2520db409b04fdaeed578b5d0a22aeacf773101
42497444e62ad122dbe2c4c9c4b210f0
";
const PCK_GOOD: &str = "
3081d4307c020101300a06082a8648ce3d04030230133111300f06035504030c08706c6174666f726d170d3235303130
313030303030305a170d3332303130313030303030305a30283026021500808080808080808080808080808080808080
8004170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d040302034800
30450220706cbe416d96810e876b5a448e061b596a14ce85312f38a31f1a68ce9906a7c9022100ede2cc46b22289bb1e
48f4876b2dbb0c60bc4273525bae26694a1200bf2ea264
";
const PCK_REVOKED: &str = "
3081d4307c020101300a06082a8648ce3d04030230133111300f06035504030c08706c6174666f726d170d3235303130
313030303030305a170d3332303130313030303030305a30283026021500808080808080808080808080808080808080
8003170d3235303130313030303030305aa00e300c300a0603551d140403020105300a06082a8648ce3d040302034800
304502210080dbbbef00d1bf8e5908f81a3c2891e98332df60bb9b710deb2ede7ae939414a02203327f1125289601aa7
3d7fe2bb821cf8e0428c7f4eec10c44b0fd3efe4d5a10a
";
const PCK: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBkDCCATagAwIBAgIVAICAgICAgICAgICAgICAgICAgIADMAoGCCqGSM49BAMC
MBMxETAPBgNVBAMMCHBsYXRmb3JtMB4XDTI0MDEwMTAwMDAwMFoXDTM0MDEwMTAw
MDAwMFowDjEMMAoGA1UEAwwDcGNrMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
sb29eP9GsaIPGLbSYy5Veo05QpBzAtNwcVnvX3w3BQ51SIRo3gw0nZccnDMfPrMb
go0zhV1avPeyjlN+rgb3C6NsMGowJwYDVR0fBCAwHjAcoBqgGIYWaHR0cDovL2lz
c3Vlci50ZXN0L2NybDAOBgNVHQ8BAf8EBAMCB4AwLwYJKoZIhvhNAQ0BBCIwIDAe
BgoqhkiG+E0BDQEBBBABAQEBAQEBAQEBAQEBAQEBMAoGCCqGSM49BAMCA0gAMEUC
IB/zHe1t0Ri+AT5PA/w5353Aeqzhnf1HRGLX/iDz7dP1AiEA59vAbOzlX9qJbGTV
GOcSFpQt3NrtXb9+FeA5zxF95sE=
-----END CERTIFICATE-----
";
const PLATFORM: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBSzCB8aADAgECAhUAgICAgICAgICAgICAgICAgICAgAIwCgYIKoZIzj0EAwIw
DzENMAsGA1UEAwwEcm9vdDAeFw0yNDAxMDEwMDAwMDBaFw0zNDAxMDEwMDAwMDBa
MBMxETAPBgNVBAMMCHBsYXRmb3JtMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
55RYuhNXpRBM/YqzWM5jW0K3CJ6hEIF8Kez/mquDcBrQQfcI1nyN2oQeFXlVnL3U
Zkh5iJjL0D7BzcQmWAQx/KMmMCQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8B
Af8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIhAPdSvwUd4b8uZv8XooZ8voMEdmZZ
2q6QEISEfRxnjN2yAiEAk0xBItnVJhaJzoSMtGUM0Fw9xcbjIc9DswuPm76FWVQ=
-----END CERTIFICATE-----
";
const ROOT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBMzCB2aADAgECAgEBMAoGCCqGSM49BAMCMA8xDTALBgNVBAMMBHJvb3QwHhcN
MjQwMTAxMDAwMDAwWhcNMzQwMTAxMDAwMDAwWjAPMQ0wCwYDVQQDDARyb290MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC33PinFJbrFyHBbHnhK0PctlfJ7VxoEa
BiHfF+VajFFPcZPxiqI348gQmHmrCkerPSsuRcUfQOiIwALJvJ/Du6MmMCQwEgYD
VR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSQAw
RgIhANCNVPCGMlhN61uxGf5u95CQRTZoDSHiQ2hjriKI6N6VAiEA+T8vZTGxmeSf
xyjF/clKg+J6fDmc6MM8N2UjIrFlrpM=
-----END CERTIFICATE-----
";
const DUP_PCK: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBsjCCAVigAwIBAgIVAICAgICAgICAgICAgICAgICAgIADMAoGCCqGSM49BAMC
MBMxETAPBgNVBAMMCHBsYXRmb3JtMB4XDTI0MDEwMTAwMDAwMFoXDTM0MDEwMTAw
MDAwMFowDjEMMAoGA1UEAwwDcGNrMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
sb29eP9GsaIPGLbSYy5Veo05QpBzAtNwcVnvX3w3BQ51SIRo3gw0nZccnDMfPrMb
go0zhV1avPeyjlN+rgb3C6OBjTCBijAnBgNVHR8EIDAeMBygGqAYhhZodHRwOi8v
aXNzdWVyLnRlc3QvY3JsMA4GA1UdDwEB/wQEAwIHgDBPBgkqhkiG+E0BDQEEQjBA
MB4GCiqGSIb4TQENAQEEEAEBAQEBAQEBAQEBAQEBAQEwHgYKKoZIhvhNAQ0BAQQQ
AQEBAQEBAQEBAQEBAQEBATAKBggqhkjOPQQDAgNIADBFAiBekCT1+U1pLusCRHbD
uIXFSNpgWREvvbgNcKeHwKl63gIhAMxqNovyS+t3itkzxsYoybZ+Nt9CZUqcO84g
26QsLvP4
-----END CERTIFICATE-----
";
