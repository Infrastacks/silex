#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", target_os = "macos"))]
//! Seeded gate for the v2.12 snapshot, GPU evidence, Vulkan and SIMD work.
//! Lane 1 mutates frozen GPU evidence and snapshot files, so a seed replays
//! identical inputs on Cranelift and LLVM. The 240 GPU mutations are pure
//! computation and enter through an exported C function, outside any sandbox.
//! The 60 snapshot cases and the GPU accept and reject controls of
//! `sandboxed_verifier` run inside Silex executables with the Sandbox grant.
//! Lane 2 signs fresh violations of one policy field each, next to controls
//! that the same builders sign and the verifier accepts.
//! Lane 3 injects seeded faults into the Vulkan runtime over a mock driver and
//! disassembles the x86-64-vnni-int8 profile. Neither step runs on a physical
//! GPU or an AVX-VNNI-INT8 CPU.
//! Both backends must return the same bytes, and those bytes must match the
//! expected record. For GPU evidence, each case states its policy verdict
//! explicitly. Rust derives the returned fields from the input and re-parses
//! the SPDM layout, but it does not verify X.509 or SPDM signatures again.
//! Snapshot results are derived from the file bytes and POSIX metadata.
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
use silex_codegen_mlir::{CPU_RUNTIME, CpuProfile, entry_startup, native_verify, startup_flags};
use std::{
    env,
    fmt::Write as _,
    fs,
    io::Write as _,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

type Bytes = Vec<u8>;
const MODES: [&str; 2] = ["--dev", "--release"];
/// The documented stack ceiling of `verify_gpu_evidence_v2`.
const STACK_LIMIT: usize = 73_728;
/// A probe that reports no further result for this long counts as hung.
const CASE_LIMIT: Duration = Duration::from_secs(30);

/// The bytes of one probe result. See `Case::expected` for the layout.
const RECORD_LEN: usize = 435;
/// Serializes every public field of both results, without a digest. Fields of
/// an absent result stay zero.
const RECORDER: &str = r"module m
import core.tee {UnverifiedSpdmMeasurementReport,parse_spdm_measurement_report_v1}
import std.tee {VerifiedGpuIdentityV2,verify_gpu_evidence_v2}

fn put(inout o:MutSlice[u8],copy at:usize,let b:Slice[u8]){
 for i in 0..b.len {o[at+i]=b[i];}
}
fn word(inout o:MutSlice[u8],copy at:usize,copy n:u64){
 let b=to_le_bytes_u64(n);
 put(inout o,at,b[..]);
}
fn put_spdm(inout o:MutSlice[u8],let v:UnverifiedSpdmMeasurementReport){
 put(inout o,1usize,v.request_nonce[..]);
 put(inout o,33usize,v.responder_nonce[..]);
 o[65]=v.slot_id as u8;
 o[66]=v.measurement_block_count as u8;
 word(inout o,67usize,v.measurement_record_offset as u64);
 word(inout o,75usize,v.measurement_record_len as u64);
 word(inout o,83usize,v.opaque_data_offset as u64);
 word(inout o,91usize,v.opaque_data_len as u64);
 word(inout o,99usize,v.signature_offset as u64);
 put(inout o,107usize,v.fwid[..]);
}
fn put_gpu(inout o:MutSlice[u8],let v:VerifiedGpuIdentityV2){
 let ordinal=to_le_bytes_u64(v.unverified_device_ordinal() as u64);
 put(inout o,155usize,ordinal[..4]);
 let nonce=v.nonce();
 put(inout o,159usize,nonce[..]);
 let responder=v.responder_nonce();
 put(inout o,191usize,responder[..]);
 let measurements=v.measurement_record_sha384();
 put(inout o,223usize,measurements[..]);
 let opaque=v.opaque_data_sha384();
 put(inout o,271usize,opaque[..]);
 let fwid=v.fwid();
 put(inout o,319usize,fwid[..]);
 let leaf=v.leaf_cert_sha256();
 put(inout o,367usize,leaf[..]);
 let envelope=v.envelope_sha256();
 put(inout o,399usize,envelope[..]);
 o[431]=v.measurement_block_count();
 o[432]=v.chain_len();
 o[433]=v.covered_edge_mask();
 o[434]=if v.all_edges_covered() {1u8} else {0u8};
}
// Bit 0: the SPDM parser returned Some for the bare transcript.
// Bit 1: the complete policy verifier returned Some.
fn record(let raw:Slice[u8],let root:Slice[u8],let crls:Slice[u8],let report:Slice[u8],let policy:Slice[u8],inout o:MutSlice[u8]){
 let now=from_le_bytes_u64([policy[1],policy[2],policy[3],policy[4],policy[5],policy[6],policy[7],policy[8]]);
 let parsed=match parse_spdm_measurement_report_v1(report){Option::None=>0u8,Option::Some(v)=>{put_spdm(inout o,v);1u8}};
 let trusted=match verify_gpu_evidence_v2(raw,root,crls,policy[0],now,policy[9..41],policy[41..89]){Option::None=>0u8,Option::Some(v)=>{put_gpu(inout o,v);2u8}};
 o[0]=parsed+trusted;
}
";
/// The exported entry of the pure-compute mutation harness.
const PROBE: &str = r#"
export "C" fn probe(let raw:Slice[u8],let root:Slice[u8],let crls:Slice[u8],let report:Slice[u8],let policy:Slice[u8],inout o:MutSlice[u8]){
 record(raw,root,crls,report,policy,inout o);
}"#;

// Native-endian frames are local to this machine. Each result is one line of
// hexadecimal digits that hold the complete record.
const DRIVER: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define SLICE const uint8_t*,size_t
extern void probe(SLICE,SLICE,SLICE,SLICE,SLICE,uint8_t*,size_t);
#define PART(i) data[i],n[i]
int main(void){
 static uint8_t data[5][262145];
 uint8_t out[RECORD_LEN];
 uint32_t n[5];
 while(fread(n,sizeof n,1,stdin)==1){
  for(int i=0;i<5;i++)
   if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
  memset(out,0,sizeof out);
  probe(PART(0),PART(1),PART(2),PART(3),PART(4),out,sizeof out);
  for(size_t i=0;i<sizeof out;i++)
   if(printf("%02x",out[i])<0)return 4;
  if(putchar('\n')==EOF || fflush(stdout)==EOF)return 4;
 }
 return ferror(stdin)!=0;
}"#;

/// Snapshots one frame file per case with `fs_mmap_ro_strict`, passes the
/// mapped slices to the verifier and writes each complete record.
const SANDBOXED: &str = r#"
fn part(let b:Slice[u8],copy i:usize)->usize {
 (from_le_bytes_u64([b[i*4],b[i*4+1],b[i*4+2],b[i*4+3],0u8,0u8,0u8,0u8])) as usize
}
fn evaluate(let fs:cap Fs[ReadOnly,Root("@ROOT@")],let path:Slice[u8],inout o:MutSlice[u8])->i32 {
 let opened=fs_open(fs,path,FS_OPEN_READ);
 let file=match sink opened{Ok(x)=>sink x,Err(e)=>return 80i32};
 let mapped=fs_mmap_ro_strict(sink file,1048576usize);
 let m=match sink mapped{Ok(x)=>sink x,Err(e)=>return 81i32};
 let b=mmap_as_slice(m);
 let p0=20usize;
 let p1=p0+part(b,0usize);
 let p2=p1+part(b,1usize);
 let p3=p2+part(b,2usize);
 let p4=p3+part(b,3usize);
 let p5=p4+part(b,4usize);
 let whole=p5==b.len;
 if whole {record(b[p0..p1],b[p1..p2],b[p2..p3],b[p3..p4],b[p4..p5],inout o);}
 match mmap_close(sink m){Ok(_)=>if whole {0i32}else{82i32},Err(_)=>83i32}
}
fn serve(let fs:cap Fs[ReadOnly,Root("@ROOT@")],inout output:Stdout)->i32 {
 for i in 0..@COUNT@usize {
  let path=[99u8,97u8+(i as u8)];
  var o=[0u8;435];
  let code=evaluate(fs,path[..],inout o[..]);
  if code!=0i32 {return code;}
  match stdout_write(inout output,o[..]){Ok(n)=>{if n!=435usize{return 92i32;}},Err(_)=>return 93i32}
 }
 0i32
}
fn main(sink root:RootCap)->i32 {
 let fs:cap Fs[ReadOnly,Root("@ROOT@")]=cap_fs(root);
 let c:Cap[Stdio]=cap_stdio(root);
 let taken=stdio_take(sink c);
 let pair=match sink taken{Ok(p)=>sink p,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink pair;
 var input:Stdin=sink stdin;
 var output:Stdout=sink stdout;
 let code=serve(fs,inout output);
 let _=stdin_close(sink input);
 let _=stdout_close(sink output);
 code
}
"#;

/// A standalone entry point, so that the compiler totals the verifier's stack.
const STACK: &str = r"module m
import std.tee {verify_gpu_evidence_v2}
fn main(sink root:RootCap)->i32{
 let b=[0u8;48];
 match verify_gpu_evidence_v2(b[..],b[..],b[..],1u8,1800000000u64,b[..32],b[..]){
 Option::None=>0i32,Option::Some(id)=>1i32}
}";

/// Reads 16-byte frames (limit, file name). Writes three little-endian u64
/// values for each: the status (0 mapped, 1 open failed, 2 mapping failed), the
/// portable error and the length. A mapped file adds its exact bytes and the
/// error of `mmap_close`.
const SNAPSHOT: &str = r#"module m
fn emit(inout output:Stdout,let b:Slice[u8])->bool {
 var at=0usize;
 while at<b.len {
  match stdout_write(inout output,b[at..]){Ok(n)=>{if n==0usize{return false;}at=at+n;},Err(_)=>return false}
 }
 true
}
fn number(inout output:Stdout,copy n:u64)->bool {
 let b=to_le_bytes_u64(n);
 emit(inout output,b[..])
}
fn header(inout output:Stdout,copy status:u64,copy code:u64,copy len:u64)->bool {
 number(inout output,status) && number(inout output,code) && number(inout output,len)
}
fn snap(let fs:cap Fs[ReadOnly,Root("@ROOT@")],let path:Slice[u8],copy limit:u64,inout output:Stdout)->bool {
 let opened=fs_open(fs,path,FS_OPEN_READ);
 let file=match sink opened{Ok(x)=>sink x,Err(e)=>return header(inout output,1u64,(e as u32) as u64,0u64)};
 let mapped=fs_mmap_ro_strict(sink file,limit as usize);
 let m=match sink mapped{Ok(x)=>sink x,Err(e)=>return header(inout output,2u64,(e as u32) as u64,0u64)};
 let b=mmap_as_slice(m);
 let written=header(inout output,0u64,0u64,b.len as u64) && emit(inout output,b);
 let closed=match mmap_close(sink m){Ok(_)=>0u64,Err(e)=>(e as u32) as u64};
 written && number(inout output,closed)
}
fn serve(let fs:cap Fs[ReadOnly,Root("@ROOT@")],inout input:Stdin,inout output:Stdout)->i32 {
 for i in 0..@COUNT@usize {
  var frame=[0u8;16];
  match stdin_read(inout input,inout frame[..]){Ok(n)=>{if n!=16usize{return 90i32;}},Err(_)=>return 91i32}
  let limit=from_le_bytes_u64([frame[0],frame[1],frame[2],frame[3],frame[4],frame[5],frame[6],frame[7]]);
  if !snap(fs,frame[8..12],limit,inout output) {return 92i32;}
 }
 0i32
}
fn main(sink root:RootCap)->i32 {
 let fs:cap Fs[ReadOnly,Root("@ROOT@")]=cap_fs(root);
 let c:Cap[Stdio]=cap_stdio(root);
 let taken=stdio_take(sink c);
 let pair=match sink taken{Ok(p)=>sink p,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink pair;
 var input:Stdin=sink stdin;
 var output:Stdout=sink stdout;
 let code=serve(fs,inout input,inout output);
 let _=stdin_close(sink input);
 let _=stdout_close(sink output);
 code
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
    let seed = env::var("SILEX_SIM_SEED").map_or(0x511e_0212_0000_0123, |v| {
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
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}
impl Lab {
    fn new(name: &str) -> Self {
        // Resolve symlinks, because the confined runtime rejects them in roots.
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .canonicalize()
            .unwrap()
            .join(format!("m123-{name}-{}", std::process::id()));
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
    fn probes(&self) {
        self.write(
            "driver.c",
            format!("#define RECORD_LEN {RECORD_LEN}\n{DRIVER}"),
        );
        self.write("m.sx", [RECORDER, PROBE].concat());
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
                    let (object, exe) = (format!("{out}/m.o"), format!("probe{mode}"));
                    self.run("cc", &["driver.c", &object, "-o", &exe], &[]);
                });
            }
        });
    }
    /// Return one line for each frame and every process fault. A crash or hang
    /// takes the place of the result it prevented, and a new process resumes at
    /// the next frame.
    fn replay(&self, mode: &str, lane: &str, frames: &[Bytes]) -> (Vec<String>, Vec<String>) {
        let file = |kind: &str| self.0.join(format!("{lane}{mode}.{kind}"));
        let mut lines: Vec<String> = Vec::new();
        let mut faults = Vec::new();
        while lines.len() < frames.len() && faults.len() < 3 {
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
            lines.extend(
                text(&fs::read(file("out")).unwrap())
                    .lines()
                    .map(String::from),
            );
            if !ok || lines.len() != frames.len() {
                faults.push(format!(
                    "{mode} probe: {} lines for {} frames, {ending}",
                    lines.len(),
                    frames.len()
                ));
            }
            if lines.len() < frames.len() {
                lines.push(format!("no result ({ending})"));
            }
        }
        lines.resize(frames.len().max(lines.len()), "not run".into());
        (lines, faults)
    }
}

/// FNV-1a, which only labels the input corpus in the log.
fn fnv(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &v| {
        (h ^ u64::from(v)).wrapping_mul(0x0100_0000_01b3)
    })
}
fn u16_at(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap()).into()
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
/// A reference parser, written against the published SPDM 1.1 layout.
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
        let size = u16_at(blocks, 2);
        if size != u16_at(blocks, 5) + 3 || 4 + size > blocks.len() {
            return false;
        }
        blocks = &blocks[4 + size..];
    }
    let mut opaque = &r[end + 34..sig];
    let len = u16_at(r, end + 32);
    if !blocks.is_empty() || len != opaque.len() || len > 1024 {
        return false;
    }
    let (mut entries, mut fwids) = (0, 0);
    while !opaque.is_empty() {
        if opaque.len() < 4 {
            return false;
        }
        let (kind, size) = (u16_at(opaque, 0), u16_at(opaque, 2));
        if 4 + size > opaque.len() || (kind == 20 && size != 48) {
            return false;
        }
        entries += 1;
        fwids += usize::from(kind == 20);
        opaque = &opaque[4 + size..];
    }
    fwids == 1 && entries <= 64
}

/// One verifier call. `report` is the bare SPDM transcript. `digests` holds
/// the opaque-data SHA-384 and the leaf certificate SHA-256.
#[derive(Clone)]
struct Case {
    raw: Bytes,
    root: Bytes,
    crls: Vec<Bytes>,
    report: Bytes,
    mask: u8,
    now: u64,
    nonce: [u8; 32],
    record: Bytes,
    digests: Bytes,
    chain_len: usize,
}
impl Case {
    fn frame(&self) -> Bytes {
        let policy = [
            &[self.mask][..],
            &self.now.to_le_bytes(),
            &self.nonce,
            &self.record,
        ]
        .concat();
        let parts = [
            &self.raw,
            &self.root,
            &self.crls.concat(),
            &self.report,
            &policy,
        ];
        let mut out = Vec::new();
        for p in parts {
            out.extend(u32::try_from(p.len()).unwrap().to_ne_bytes());
        }
        out.extend(parts.into_iter().flatten());
        out
    }
    /// The complete expected record: status bits, every SPDM field, then every
    /// `VerifiedGpuIdentityV2` field. The verdict comes from the caller.
    fn expected(&self, accept: bool) -> Bytes {
        let r = &self.report;
        let parses = spdm_parses(r);
        assert!(parses || !accept, "an accepted case must parse");
        let mut out = vec![u8::from(parses) | u8::from(accept) << 1];
        if parses {
            let len = (u32_at(r, 41) >> 8) as usize;
            let (end, sig) = (45 + len, r.len() - 96);
            let mut p = end + 34;
            while u16_at(r, p) != 20 {
                p += 4 + u16_at(r, p + 2);
            }
            let (nonce, responder) = (&r[4..36], &r[end..end + 32]);
            let fwid = &r[p + 4..p + 52];
            for field in [nonce, responder, &[r[36], r[41]]] {
                out.extend(field);
            }
            for n in [45, len, end + 34, sig - end - 34, sig] {
                out.extend((n as u64).to_le_bytes());
            }
            out.extend(fwid);
            if accept {
                let chain_len = u8::try_from(self.chain_len).unwrap();
                let envelope = hex(&sha256::digest(self.raw.clone()));
                for field in [
                    &self.raw[8..12],
                    nonce,
                    responder,
                    &self.record,
                    &self.digests[..48],
                    fwid,
                    &self.digests[48..],
                    &envelope,
                    &[r[41], chain_len, self.mask],
                    &[u8::from(self.mask == (1 << (chain_len - 1)) - 1)],
                ] {
                    out.extend(field);
                }
                assert_eq!(out.len(), RECORD_LEN);
            }
        }
        out.resize(RECORD_LEN, 0);
        out
    }
    fn with(&self, edit: impl FnOnce(&mut Self)) -> Self {
        let mut c = self.clone();
        edit(&mut c);
        c
    }
    /// Reframe a changed SPDM transcript without changing the certificates.
    fn with_report(&self, report: &[u8]) -> Self {
        let pem = &self.raw[52 + self.report.len()..];
        self.with(|c| {
            c.raw = sxga(report, pem, &self.raw[8..44]);
            c.report = report.to_vec();
        })
    }
    fn with_pem(&self, pem: &[u8]) -> Self {
        self.with(|c| c.raw = sxga(&self.report, pem, &self.raw[8..44]))
    }
}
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
    fn add(&mut self, label: impl Into<String>, c: Case, accept: bool) {
        self.0.push((label.into(), c, accept));
    }
    fn some(&mut self, label: impl Into<String>, c: Case) {
        self.add(label, c, true);
    }
    fn none(&mut self, label: impl Into<String>, c: Case) {
        self.add(label, c, false);
    }
    fn check(&self, lab: &Lab, seed: u64, lane: &str) {
        let start = Instant::now();
        let frames: Vec<_> = self.0.iter().map(|(_, c, _)| c.frame()).collect();
        let frames = &frames[..];
        let inputs = fnv(&frames.concat());
        let accepts = self.0.iter().filter(|c| c.2).count();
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
        for (i, (label, c, accept)) in self.0.iter().enumerate() {
            // Compare the exact records with each other, then with the oracle.
            let expected = to_hex(&c.expected(*accept));
            let same = dev[i] == release[i];
            if same && dev[i] == expected {
                continue;
            }
            let path = lab.0.join(format!("{lane}-case-{i}"));
            let saved = fs::write(&path, &frames[i]);
            writeln!(
                report,
                "SILEX_SIM_SEED={seed} lane={lane} case={i} ({label}) backends agree: {same}\n expected: {expected}\n actual: dev={} release={}\n replay: {dir}/probe--dev < {path} && {dir}/probe--release < {path} (saved: {saved:?})",
                dev[i],
                release[i],
                dir = lab.0.display(),
                path = path.display()
            )
            .unwrap();
        }
        assert!(report.is_empty(), "{report}");
        eprintln!(
            "{lane}: {} cases, {accepts} accepts, input FNV-1a {:016x}, {:?}",
            frames.len(),
            inputs,
            start.elapsed()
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
/// Split concatenated DER values with long-form lengths.
fn split(mut b: &[u8]) -> Vec<Bytes> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let end = match b[1] {
            129 => 3 + usize::from(b[2]),
            130 => 4 + usize::from(b[2]) * 256 + usize::from(b[3]),
            n => panic!("unexpected DER length {n}"),
        };
        let (first, rest) = b.split_at(end);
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
/// The CRLs that a valid mask consumes, from the root edge downward.
fn selected(crls: &[Bytes], mask: u8) -> Vec<Bytes> {
    let edges = crls.len();
    (0..edges)
        .filter(|i| mask >> (edges - 1 - i) & 1 == 1)
        .map(|i| crls[i].clone())
        .collect()
}
const H100: u8 = 0b1100;
const FULL: u8 = 0b1111;

/// The frozen certificates and CRLs, an H100-shaped chain whose on-die CA lacks
/// cRLSign, a chain whose CAs can all issue CRLs, and a valid case for each.
struct Frozen {
    crls: Vec<Bytes>,
    chains: [[Bytes; 5]; 2],
    bases: [Case; 2],
}
fn frozen() -> Frozen {
    let certs = split(&hex(CERTS));
    let crls = split(&hex(CRLS));
    let report = hex(REPORT);
    let digests = hex(DIGESTS);
    let chains = [
        [&certs[0], &certs[5], &certs[2], &certs[3], &certs[4]].map(Clone::clone),
        [&certs[0], &certs[1], &certs[2], &certs[3], &certs[4]].map(Clone::clone),
    ];
    let bases = [0, 1].map(|i| {
        let mask = [H100, FULL][i];
        Case {
            raw: sxga(
                &report,
                &pems(&chains[i]),
                &[&[3, 0, 0, 0][..], &[7; 32]].concat(),
            ),
            root: certs[4].clone(),
            crls: selected(&crls, mask),
            report: report.clone(),
            mask,
            now: NOW,
            nonce: [7; 32],
            record: digests[..48].to_vec(),
            digests: digests[48..].to_vec(),
            chain_len: 5,
        }
    });
    Frozen {
        crls,
        chains,
        bases,
    }
}

/// 240 mutations over both frozen chains.
fn gpu_mutations(batch: &mut Batch, r: &mut SplitMix) {
    let Frozen {
        crls,
        chains,
        bases,
    } = frozen();
    let report = bases[0].report.clone();
    batch.some("H100 base", bases[0].clone());
    batch.some("full base", bases[1].clone());
    for i in 0..36 {
        let mut b = report.clone();
        if i < 24 {
            r.flip(&mut b);
        } else {
            let at = r.pick(b.len());
            b[at] ^= r.byte(1);
        }
        batch.none("SPDM edit", bases[i % 2].with_report(&b));
    }
    for i in 0..8 {
        let mut b = report.clone();
        if i < 5 {
            b.truncate(1 + r.pick(report.len() - 1));
        } else {
            b.extend((0..=r.pick(64)).map(|_| r.byte(0)));
        }
        batch.none("SPDM length", bases[i % 2].with_report(&b));
    }
    for i in 0..6 {
        // The ordinal is local metadata outside the signed transcript.
        let c = bases[i % 2].with(|c| r.flip(&mut c.raw[8..12]));
        batch.some("SXGA ordinal", c);
    }
    for i in 0..12 {
        let range = [0..8, 44..52, 12..44][i % 3].clone();
        let c = bases[i % 2].with(|c| r.flip(&mut c.raw[range]));
        batch.none("SXGA header", c);
    }
    for i in 0..4 {
        let good = &bases[i % 2];
        let n = r.pick(good.raw.len());
        batch.none("SXGA truncated", good.with(|c| c.raw.truncate(n)));
        batch.none("SXGA trailing", good.with(|c| c.raw.push(r.byte(0))));
    }
    let reissued = |base: usize, i: usize, cert: Bytes| {
        let mut chain = chains[base].clone();
        chain[i] = cert;
        bases[base].with_pem(&pems(&chain))
    };
    for i in 0..36 {
        let mut cert = chains[i % 2][i % 5].clone();
        der_edit(r, &mut cert);
        batch.none("certificate DER", reissued(i % 2, i % 5, cert));
    }
    let fwid = find(&chains[0][0], FWID);
    for i in 0..10 {
        let mut leaf = chains[0][0].clone();
        let end = leaf.len();
        r.flip(&mut leaf[fwid..end - 110]);
        batch.none("FWID extension", reissued(i % 2, 0, leaf));
    }
    for i in 0..40 {
        let c = bases[i % 2].with(|c| {
            let at = r.pick(c.crls.len());
            der_edit(r, &mut c.crls[at]);
        });
        batch.none("CRL DER", c);
    }
    for i in 0..30 {
        // Up to five entries, repeated or missing. Only the exact order passes.
        let good = &bases[i % 2];
        let bundle: Vec<_> = (0..r.pick(6)).map(|_| crls[r.pick(4)].clone()).collect();
        let ok = bundle == good.crls;
        batch.add("CRL bundle", good.with(|c| c.crls = bundle), ok);
    }
    for i in 0..30 {
        // Supply what an implementation ignoring invalid bits would consume.
        let mask = if i < 16 { i } else { r.byte(0) };
        let base = r.pick(2);
        let ok = mask & 0b1000 != 0 && mask <= FULL && (base == 1 || mask & 1 == 0);
        let c = bases[base].with(|c| {
            c.mask = mask;
            c.crls = selected(&crls, mask);
        });
        batch.add(format!("mask {mask:#b}"), c, ok);
    }
    for i in 0..6 {
        let good = &bases[i % 2];
        let mut p = good.raw[52 + report.len()..].to_vec();
        let starts: Vec<_> = (0..5).map(|n| pems(&chains[i % 2][..n]).len()).collect();
        if i == 0 {
            for base in &bases {
                let chain = text(&base.raw[52 + report.len()..]).replace('\n', "\r\n");
                batch.some("PEM CRLF", base.with_pem(chain.as_bytes()));
            }
        }
        if i < 5 {
            let n = 1 + r.pick(starts[4]);
            batch.none("PEM truncated", good.with_pem(&p[..n]));
            let mut bad = p.clone();
            bad[starts[r.pick(5)] + BEGIN.len() + r.pick(64)] = b"=!-_*"[r.pick(5)];
            batch.none("PEM alphabet", good.with_pem(&bad));
        }
        // Whitespace is permitted before each BEGIN marker.
        let at = starts[r.pick(5)];
        p.splice(at..at, (0..=r.pick(8)).map(|_| b" \t\r\n"[r.pick(4)]));
        batch.some("PEM whitespace", good.with_pem(&p));
        let c = good.with(|c| {
            if i < 3 {
                r.flip(&mut c.nonce);
            } else {
                r.flip(&mut c.record);
            }
        });
        batch.none("expected policy bit", c);
    }
}

/// Build a program with the Sandbox, Stdio and one read-only root grant, verify
/// the executable against its manifest and run it, on both backends.
fn sandboxed(lab: &Lab, name: &str, source: &str, root: &Path, input: &[u8]) -> [Output; 2] {
    let root = root.to_str().unwrap();
    let grant = format!(r#"Fs[ReadOnly, Root("{root}")]"#);
    let source = source.replace("@ROOT@", root);
    thread::scope(|s| {
        MODES
            .map(|mode| {
                let (source, grant) = (&source, &grant);
                s.spawn(move || {
                    let dir = format!("{name}{mode}");
                    fs::create_dir(lab.0.join(&dir)).unwrap();
                    let manifest = format!("{dir}/silex.toml");
                    lab.write(&format!("{dir}/m.sx"), source);
                    lab.write(
                        &manifest,
                        format!(
                            "[package]\nname=\"m\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[\"Sandbox\",\"Stdio\",{grant:?}]\n"
                        ),
                    );
                    let file = format!("{dir}/m.sx");
                    let exe = format!("{dir}/m");
                    lab.silexc(&["build", &file, mode, "--emit=exe", "--no-cache", "--out", &dir]);
                    lab.silexc(&["verify", &exe, "--manifest", &manifest]);
                    lab.output(lab.0.join(&exe).to_str().unwrap(), &[], input)
                })
            })
            .map(|t| t.join().unwrap())
    })
}

/// 60 files with independently derived results on both sandboxed backends.
fn snapshot_mutations(lab: &Lab, seed: u64, r: &mut SplitMix) {
    const COUNT: usize = 60;
    let root = lab.0.join("files");
    fs::create_dir(&root).unwrap();
    let mut frames = Vec::new();
    let mut expected = Vec::new();
    let mut codes = std::collections::BTreeSet::new();
    for i in 0..COUNT {
        let name = format!("f{i:03}");
        let path = root.join(&name);
        let len = match r.pick(8) {
            0 => 0,
            1 => 1,
            2 => 4095 + r.pick(3),
            3 => 16383 + r.pick(3),
            _ => 1 + r.pick(70_000),
        };
        let data: Bytes = (0..len).map(|_| r.byte(0)).collect();
        fs::write(&path, &data).unwrap();
        let limit = match r.pick(10) {
            0 => 0,
            1 => (1 << 32) + 1 + r.next() % (1 << 40),
            2 => 1 << 32,
            3 | 4 => (len as u64).saturating_sub(1),
            5 => len as u64 + 1,
            _ => len as u64,
        };
        // Case kinds rotate, so each seed covers every predicate.
        let bits = match i % 10 {
            0 => [0o620, 0o602, 0o666][r.pick(3)],
            1 => [0o2600, 0o4600, 0o6644][r.pick(3)],
            2 => 0o200,
            _ => [0o600, 0o400, 0o644, 0o755][r.pick(4)],
        };
        match i % 10 {
            3 => fs::hard_link(&path, root.join(format!("h{i:03}"))).unwrap(),
            4 => {
                fs::rename(&path, root.join(format!("t{i:03}"))).unwrap();
                symlink(format!("t{i:03}"), &path).unwrap();
            }
            5 => fs::remove_file(&path).unwrap(),
            _ => (),
        }
        if !matches!(i % 10, 4 | 5) {
            fs::set_permissions(&path, fs::Permissions::from_mode(bits)).unwrap();
        }
        // Read the state back, because the OS can drop setuid and setgid bits.
        let (status, code) = match fs::symlink_metadata(&path) {
            Err(_) => (1, 2),
            Ok(m) if m.is_symlink() => (1, 40),
            Ok(_) if fs::File::open(&path).is_err() => (1, 13),
            Ok(_) if limit == 0 || limit > 1 << 32 || len == 0 => (2, 22),
            Ok(_) if len as u64 > limit => (2, 27),
            Ok(m) if m.nlink() != 1 || m.mode() & 0o6022 != 0 => (2, 1),
            Ok(_) => (0, 0),
        };
        codes.insert((status, code));
        let mapped = status == 0;
        let size = if mapped { len as u64 } else { 0 };
        let mut want = [status, code, size].map(u64::to_le_bytes).concat();
        if mapped {
            want.extend(&data);
            want.extend([0; 8]); // mmap_close succeeded.
        }
        expected.push(want);
        let mut frame = limit.to_le_bytes().to_vec();
        frame.extend(name.as_bytes());
        frame.extend([0; 4]);
        frames.push(frame);
    }
    let source = SNAPSHOT.replace("@COUNT@", &COUNT.to_string());
    let context = format!("SILEX_SIM_SEED={seed} lane=1-snapshot");
    let outputs = sandboxed(lab, "snapshot", &source, &root, &frames.concat());
    for (mode, out) in MODES.iter().zip(&outputs) {
        let mut rest = &out.stdout[..];
        for (i, want) in expected.iter().enumerate() {
            let got = &rest[..want.len().min(rest.len())];
            let at = got.iter().zip(want).position(|(a, b)| a != b);
            assert!(
                got == want,
                "{context} {mode} case={i} frame={:?} lengths {} and {}, first difference {at:?}, {}",
                frames[i],
                got.len(),
                want.len(),
                out.status
            );
            rest = &rest[want.len()..];
        }
        assert!(
            out.status.success() && rest.is_empty(),
            "{context} {mode} {} {}",
            out.status,
            text(&out.stderr)
        );
    }
    // Statuses, error codes, lengths and raw snapshot bytes of both backends.
    assert!(outputs[0].stdout == outputs[1].stdout, "{context}");
    eprintln!("1-snapshot: {COUNT} cases, statuses {codes:?}");
}

#[test]
fn mutations() {
    let seed = seed();
    let lab = Lab::new("mutations");
    let mut batch = Batch::default();
    gpu_mutations(&mut batch, &mut SplitMix(seed));
    // Two unmodified bases precede the 240 GPU mutations. 60 are snapshots.
    assert_eq!(batch.0.len(), 2 + 240, "SILEX_SIM_SEED={seed}");
    thread::scope(|s| {
        s.spawn(|| {
            lab.probes();
            batch.check(&lab, seed, "1-gpu-mutation");
        });
        s.spawn(|| {
            snapshot_mutations(&lab, seed, &mut SplitMix(seed ^ 0x736e_6170));
        });
    });
}

/// `verify_gpu_evidence_v2` end to end inside Sandbox executables. Each input
/// arrives through `fs_mmap_ro_strict`, so both new APIs run confined.
#[test]
fn sandboxed_verifier() {
    let lab = Lab::new("sandbox");
    let Frozen {
        crls,
        chains,
        bases: [h100, full],
    } = frozen();
    let mut batch = Batch::default();
    batch.some("H100 base", h100.clone());
    batch.some("full base", full.clone());
    batch.none("expected nonce", full.with(|c| c.nonce[0] ^= 1));
    batch.none("expected measurement", full.with(|c| c.record[0] ^= 1));
    batch.none("missing CRL", full.with(|c| drop(c.crls.pop())));
    batch.none("mask without its CRL", h100.with(|c| c.mask = 0b1110));
    batch.none("no root edge", full.with(|c| c.mask = 0b0111));
    batch.none(
        "another root pinned",
        full.with(|c| c.root = chains[1][3].clone()),
    );
    batch.none("expired CRLs", full.with(|c| c.now += 10 * 365 * 86_400));
    batch.none(
        "CRL signature",
        full.with(|c| *c.crls[0].last_mut().unwrap() ^= 1),
    );
    batch.none(
        "on-die CA without cRLSign",
        h100.with(|c| {
            c.mask = FULL;
            c.crls.clone_from(&crls);
        }),
    );
    let mut signature = full.report.clone();
    *signature.last_mut().unwrap() ^= 1;
    batch.none("SPDM signature", full.with_report(&signature));
    let mut leaf = chains[1].clone();
    *leaf[0].last_mut().unwrap() ^= 1;
    batch.none("certificate signature", full.with_pem(&pems(&leaf)));

    let root = lab.0.join("files");
    fs::create_dir(&root).unwrap();
    for (name, (_, case, _)) in ('a'..='z').zip(&batch.0) {
        let path = root.join(format!("c{name}"));
        fs::write(&path, case.frame()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let source = [RECORDER, SANDBOXED]
        .concat()
        .replace("@COUNT@", &batch.0.len().to_string());
    let [dev, release] = sandboxed(&lab, "gpu", &source, &root, &[]);
    for (mode, out) in MODES.iter().zip([&dev, &release]) {
        assert!(
            out.status.success(),
            "{mode} {} {}",
            out.status,
            text(&out.stderr)
        );
        assert_eq!(out.stdout.len(), batch.0.len() * RECORD_LEN, "{mode}");
        for ((label, case, accept), got) in batch.0.iter().zip(out.stdout.chunks(RECORD_LEN)) {
            assert_eq!(
                to_hex(got),
                to_hex(&case.expected(*accept)),
                "{mode} {label}"
            );
        }
    }
    assert!(dev.stdout == release.stdout);
    let accepts = batch.0.iter().filter(|c| c.2).count();
    assert_eq!((accepts, batch.0.len()), (2, 13));
    eprintln!("1-sandbox: 13 GPU evidence controls, {accepts} accepts");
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
fn usage(bits: [u8; 2]) -> Bytes {
    ext(&[85, 29, 15], true, &der(3, &bits))
}
fn basic(path: u8) -> Bytes {
    ext(&[85, 29, 19], true, &seq(&[der(1, &[255]), int(path)]))
}
fn ecdsa(sha384: bool) -> Bytes {
    seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2 + u8::from(sha384)])])
}
const KEY_CERT_SIGN: [u8; 2] = [2, 4];
const CRL_SIGN: [u8; 2] = [1, 2];
const BOTH_SIGN: [u8; 2] = [1, 6];
const DIGITAL_SIGNATURE: [u8; 2] = [7, 128];
/// The DER-encoded Hopper FWID extension OID (2.23.133.5.4.1).
const FWID: &[u8] = &[6, 6, 103, 129, 5, 5, 4, 1];
/// 2027-01-15 08:00:00 UTC, also written as a DER time below.
const NOW: u64 = 1_800_000_000;
const NOW_DER: &str = "270115080000Z";
const CURRENT: [&str; 2] = ["240101000000Z", "350101000000Z"];

struct Signer {
    name: &'static str,
    spki: Bytes,
}
/// A CRL that revokes one serial number, with every field open to change.
struct Crl<'a> {
    issuer: &'a Signer,
    name: &'a str,
    dates: Vec<&'a str>,
    revoked: u8,
    version: u8,
    sha384: bool,
    entry: Option<Bytes>,
    extension: Option<Bytes>,
}
impl<'a> Crl<'a> {
    /// No certificate in this gate has serial number 99.
    fn new(issuer: &'a Signer) -> Self {
        Self {
            issuer,
            name: issuer.name,
            dates: vec!["260101000000Z", "300101000000Z"],
            revoked: 99,
            version: 1,
            sha384: false,
            entry: None,
            extension: None,
        }
    }
}
impl Lab {
    /// Derive a P-384 key from the seed through a SEC 1 private-key encoding.
    fn key(&self, r: &mut SplitMix, name: &'static str) -> Signer {
        let mut scalar = r.array::<48>();
        scalar[0] = 1 + (scalar[0] & 63); // Stay in 1..n.
        let curve = der(160, &oid(&[43, 129, 4, 0, 34]));
        let key = seq(&[int(1), der(4, &scalar), curve]);
        self.openssl(&["pkey", "-inform", "DER", "-out", name], &key);
        let spki = self.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[]);
        Signer { name, spki }
    }
    fn sign(&self, key: &Signer, sha384: bool, msg: &[u8]) -> Bytes {
        let hash = if sha384 { "-sha384" } else { "-sha256" };
        self.openssl(&["dgst", hash, "-sign", key.name], msg)
    }
    fn signed(&self, key: &Signer, sha384: bool, tbs: Bytes) -> Bytes {
        let sig = [vec![0], self.sign(key, sha384, &tbs)].concat();
        seq(&[tbs, ecdsa(sha384), der(3, &sig)])
    }
    fn cert(
        &self,
        issuer: &Signer,
        (subject, spki): (&str, &[u8]),
        serial: u8,
        dates: [&str; 2],
        extensions: &[Bytes],
    ) -> Bytes {
        let tbs = seq(&[
            der(160, &int(2)),
            int(serial),
            ecdsa(true),
            dn(issuer.name),
            seq(&dates.map(|d| der(23, d.as_bytes()))),
            dn(subject),
            spki.to_vec(),
            der(163, &seq(extensions)),
        ]);
        self.signed(issuer, true, tbs)
    }
    fn crl(&self, c: Crl) -> Bytes {
        let date = der(23, b"260101000000Z");
        let mut entry = vec![int(c.revoked), date];
        entry.extend(c.entry.map(|e| seq(&[e])));
        let mut extensions = vec![ext(&[85, 29, 20], false, &int(1))];
        extensions.extend(c.extension);
        let mut fields = vec![int(c.version), ecdsa(c.sha384), dn(c.name)];
        fields.extend(c.dates.iter().map(|d| der(23, d.as_bytes())));
        fields.push(seq(&[seq(&entry)]));
        fields.push(der(160, &seq(&extensions)));
        self.signed(c.issuer, c.sha384, seq(&fields))
    }
    /// Append a raw `r || s` signature to an SPDM transcript.
    fn transcript(&self, key: &Signer, s: &Spdm) -> Bytes {
        let mut out = vec![17, 224, 1, 255];
        out.extend(s.nonce);
        out.extend([3, 17, 96, 0, 3, 2]);
        out.extend(&u32::try_from(s.record.len()).unwrap().to_le_bytes()[..3]);
        out.extend(&s.record);
        out.extend(s.responder);
        let opaque = s.opaque();
        out.extend(u16::try_from(opaque.len()).unwrap().to_le_bytes());
        out.extend(opaque);
        let sig = self.sign(key, true, &out);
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
    fn digest(&self, hash: &str, msg: &[u8]) -> Bytes {
        self.openssl(&["dgst", hash, "-binary"], msg)
    }
}
#[derive(Clone)]
struct Spdm {
    nonce: [u8; 32],
    responder: [u8; 32],
    record: Bytes,
    fwid: [u8; 48],
    vendor: Bytes,
}
impl Spdm {
    fn new(r: &mut SplitMix) -> Self {
        // Two DMTF blocks, then a vendor entry before the FWID entry.
        let mut record = Vec::new();
        for index in 1..=2 {
            let value: Bytes = (0..=r.pick(40)).map(|_| r.byte(0)).collect();
            let n = u8::try_from(value.len()).unwrap();
            record.extend([index, 1, n + 3, 0, 1, n, 0]);
            record.extend(value);
        }
        Self {
            nonce: r.array(),
            responder: r.array(),
            record,
            fwid: r.array(),
            vendor: (0..r.pick(32)).map(|_| r.byte(0)).collect(),
        }
    }
    fn opaque(&self) -> Bytes {
        let mut out = vec![7, 0, u8::try_from(self.vendor.len()).unwrap(), 0];
        out.extend(&self.vendor);
        out.extend([20, 0, 48, 0]);
        out.extend(self.fwid);
        out
    }
}
const NAMES: [&str; 6] = ["root", "l1", "l2", "l3", "leaf", "spare"];
/// Seeded keys and serials. CA `i` is self-signed for 0, else signed by `i - 1`.
struct Pki<'a> {
    lab: &'a Lab,
    keys: Vec<Signer>,
    serials: [u8; 5],
    spdm: Spdm,
    ordinal: [u8; 4],
}
impl<'a> Pki<'a> {
    fn new(lab: &'a Lab, r: &mut SplitMix) -> Self {
        Self {
            lab,
            keys: NAMES.map(|n| lab.key(r, n)).into(),
            serials: std::array::from_fn(|i| u8::try_from(16 * (i + 1) + r.pick(16)).unwrap()),
            spdm: Spdm::new(r),
            ordinal: r.array(),
        }
    }
    fn ca_with(&self, i: usize, dates: [&str; 2], extensions: &[Bytes]) -> Bytes {
        let subject = (NAMES[i], &self.keys[i].spki[..]);
        let issuer = &self.keys[i.saturating_sub(1)];
        self.lab
            .cert(issuer, subject, self.serials[i], dates, extensions)
    }
    fn ca(&self, i: usize) -> Bytes {
        self.ca_with(i, CURRENT, &[basic(4), usage(BOTH_SIGN)])
    }
    /// The Hopper FWID extension, bound to the public key of the issuing CA.
    fn fwid(&self, issuer: usize) -> Bytes {
        let hash = oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]);
        let info = seq(&[
            int(1),
            self.keys[issuer].spki.clone(),
            seq(&[hash, der(4, &self.spdm.fwid)]),
        ]);
        ext(&FWID[2..], false, &info)
    }
    fn leaf_with(&self, issuer: usize, dates: [&str; 2], extensions: &[Bytes]) -> Bytes {
        let subject = (NAMES[4], &self.keys[4].spki[..]);
        self.lab.cert(
            &self.keys[issuer],
            subject,
            self.serials[4],
            dates,
            extensions,
        )
    }
    fn leaf(&self, issuer: usize) -> Bytes {
        self.leaf_with(
            issuer,
            CURRENT,
            &[usage(DIGITAL_SIGNATURE), self.fwid(issuer)],
        )
    }
    /// Leaf first, root last.
    fn chain(&self, k: usize) -> Vec<Bytes> {
        let cas = (0..k - 1).rev().map(|i| self.ca(i));
        std::iter::once(self.leaf(k - 2)).chain(cas).collect()
    }
    /// Current CRLs of the first `n` CAs, root first.
    fn crls(&self, n: usize) -> Vec<Bytes> {
        (0..n)
            .map(|i| self.lab.crl(Crl::new(&self.keys[i])))
            .collect()
    }
    /// `issuer` indexes the CA whose edge must reject the certificate below it.
    fn revoked(&self, issuer: usize, below: usize) -> Bytes {
        let mut c = Crl::new(&self.keys[issuer]);
        c.revoked = self.serials[below];
        self.lab.crl(c)
    }
    fn case(&self, chain: &[Bytes], crls: Vec<Bytes>, mask: u8) -> Case {
        self.case_spdm(chain, crls, mask, &self.spdm)
    }
    fn case_spdm(&self, chain: &[Bytes], crls: Vec<Bytes>, mask: u8, spdm: &Spdm) -> Case {
        let report = self.lab.transcript(&self.keys[4], spdm);
        let binding = [&self.ordinal[..], &self.spdm.nonce].concat();
        let opaque = self.lab.digest("-sha384", &spdm.opaque());
        Case {
            raw: sxga(&report, &pems(chain), &binding),
            root: chain[chain.len() - 1].clone(),
            crls,
            report,
            mask,
            now: NOW,
            nonce: self.spdm.nonce,
            record: self.lab.digest("-sha384", &spdm.record),
            digests: [opaque, hex(&sha256::digest(chain[0].clone()))].concat(),
            chain_len: chain.len(),
        }
    }
}

fn gpu_policies(lab: &Lab, r: &mut SplitMix) -> Batch {
    let mut batch = Batch::default();
    let pki = Pki::new(lab, r);
    // Every chain length passes with each of its edges covered.
    for k in 2..=5 {
        let mask = (1u8 << (k - 1)) - 1;
        batch.some(
            format!("{k} certificates, mask {mask:#b}"),
            pki.case(&pki.chain(k), pki.crls(k - 1), mask),
        );
    }
    let chain = pki.chain(5);
    let crls = pki.crls(4);
    let good = pki.case(&chain, crls.clone(), FULL);
    let masked = |mask| {
        good.with(|c| {
            c.mask = mask;
            c.crls = selected(&crls, mask);
        })
    };
    let bundle = |crls: Vec<Bytes>| good.with(|c| c.crls = crls);
    let at = |i: usize, crl: Bytes| {
        let mut crls = crls.clone();
        crls[i] = crl;
        bundle(crls)
    };
    batch.some("full 0b1111", good.clone());
    for mask in [0b1000, 0b1001, 0b1010, H100, 0b1110] {
        batch.some(format!("partial {mask:#b}"), masked(mask));
    }

    // Revoke CA1, CA2, CA3 and the leaf one at a time.
    for i in 0..4 {
        batch.none(
            format!("{} revoked", NAMES[i + 1]),
            at(i, pki.revoked(i, i + 1)),
        );
    }
    for (mask, edge) in [(H100, 0), (H100, 1), (0b1110, 2)] {
        let c = masked(mask).with(|c| c.crls[edge] = pki.revoked(edge, edge + 1));
        batch.none(format!("{} revoked under {mask:#b}", NAMES[edge + 1]), c);
    }
    // A CRL for the wrong certificate has no effect, so the serial decides.
    batch.some("sibling serial revoked", at(0, pki.revoked(0, 2)));

    // Each invalid mask comes with the CRLs that its low four bits select.
    for mask in [
        0, 0b0001, 0b0100, 0b0111, 0b1_0000, 0b1_1000, 0b1_1111, 0xff,
    ] {
        batch.none(format!("invalid mask {mask:#b}"), masked(mask));
    }
    batch.none(
        "mask 0b1000 for three certificates",
        pki.case(&pki.chain(3), pki.crls(1), 0b1000),
    );

    // Bundle shape and order.
    for i in 0..4 {
        let mut short = crls.clone();
        short.remove(i);
        batch.none(format!("missing CRL {i}"), bundle(short));
    }
    batch.none("empty bundle", bundle(vec![]));
    for i in 0..3 {
        let mut swapped = crls.clone();
        swapped.swap(i, i + 1);
        batch.none(format!("swapped CRLs {i} and {}", i + 1), bundle(swapped));
    }
    let partial = masked(H100);
    for (label, extra) in [("next", &crls[2]), ("repeated", &crls[1])] {
        let c = partial.with(|c| c.crls.push(extra.clone()));
        batch.none(format!("{label} extra CRL"), c);
    }
    batch.none("fifth CRL", bundle([&crls[..], &crls[3..]].concat()));
    batch.none("trailing byte", bundle([&crls[..], &[vec![0]]].concat()));

    // One defect in a signed CRL, on the root edge and on a seeded lower edge.
    for edge in [0, 1 + r.pick(3)] {
        let issuer = &pki.keys[edge];
        let edited = |edit: &dyn Fn(&mut Crl)| {
            let mut c = Crl::new(issuer);
            edit(&mut c);
            lab.crl(c)
        };
        let other = seq(&[der(164, &dn("spare"))]);
        let defects: [(&str, Bytes); 11] = [
            (
                "signer",
                lab.crl(Crl {
                    name: issuer.name,
                    ..Crl::new(&pki.keys[5])
                }),
            ),
            ("issuer name", edited(&|c| c.name = "spare")),
            ("version", edited(&|c| c.version = 0)),
            (
                "indirect entry",
                edited(&|c| c.entry = Some(ext(&[85, 29, 29], true, &other))),
            ),
            (
                "critical entry extension",
                edited(&|c| c.entry = Some(ext(&[42, 3, 6], true, &int(1)))),
            ),
            (
                "delta indicator",
                edited(&|c| c.extension = Some(ext(&[85, 29, 27], true, &int(1)))),
            ),
            (
                "issuing distribution point",
                edited(&|c| {
                    let point = seq(&[der(132, &[255])]);
                    c.extension = Some(ext(&[85, 29, 28], true, &point));
                }),
            ),
            (
                "critical extension",
                edited(&|c| c.extension = Some(ext(&[42, 3, 6], true, &int(1)))),
            ),
            ("expired", edited(&|c| c.dates[1] = "260201000000Z")),
            ("future", edited(&|c| c.dates[0] = "280101000000Z")),
            ("no nextUpdate", edited(&|c| c.dates.truncate(1))),
        ];
        for (label, crl) in defects {
            batch.none(format!("edge {edge} CRL {label}"), at(edge, crl));
        }
        batch.some(
            format!("edge {edge} SHA-384 CRL"),
            at(edge, edited(&|c| c.sha384 = true)),
        );
        // now < nextUpdate and thisUpdate <= now, one second either side.
        let next = at(edge, edited(&|c| c.dates[1] = NOW_DER));
        batch.none(format!("edge {edge} now == nextUpdate"), next.clone());
        batch.some(
            format!("edge {edge} now == nextUpdate - 1"),
            next.with(|c| c.now -= 1),
        );
        let this = at(edge, edited(&|c| c.dates[0] = NOW_DER));
        batch.some(format!("edge {edge} now == thisUpdate"), this.clone());
        batch.none(
            format!("edge {edge} now == thisUpdate - 1"),
            this.with(|c| c.now -= 1),
        );
    }

    // The H100 shape: the on-die CA can sign certificates but not CRLs.
    let mut h100 = chain.clone();
    h100[1] = pki.ca_with(3, CURRENT, &[basic(4), usage(KEY_CERT_SIGN)]);
    let shaped = |mask| pki.case(&h100, selected(&crls, mask), mask);
    batch.some("H100 0b1100", shaped(H100));
    batch.some("H100 0b1110", shaped(0b1110));
    // The published H100 collateral holds two CRLs, l1-root.crl and
    // l2-gh100.crl. They cover the two upper edges and no others.
    let published = |mask| pki.case(&h100, crls[..2].to_vec(), mask);
    let upper = published(H100);
    let record = upper.expected(true);
    // covered_edge_mask() == 0b1100 and all_edges_covered() == false.
    assert_eq!(record[RECORD_LEN - 2..], [0b1100, 0]);
    batch.some("H100 two CRLs, 0b1100", upper);
    batch.none("H100 two CRLs, 0b1110", published(0b1110));
    batch.none("H100 two CRLs, 0b1111", published(FULL));
    batch.none("H100 0b1101", shaped(0b1101));
    batch.none("H100 0b1111", shaped(FULL));
    for i in 0..3 {
        let mut c = chain.clone();
        c[4 - i] = pki.ca_with(i, CURRENT, &[basic(4), usage(KEY_CERT_SIGN)]);
        batch.none(
            format!("{} without cRLSign", NAMES[i]),
            pki.case(&c, crls.clone(), FULL),
        );
    }

    // One certificate defect. Pin the replacement, so that a bad root reaches
    // the policy checks.
    let replace = |i: usize, cert: Bytes| {
        let mut c = chain.clone();
        c[i] = cert;
        pki.case(&c, crls.clone(), FULL)
    };
    let normal = [basic(4), usage(BOTH_SIGN)];
    for (label, dates) in [
        ("expired", ["240101000000Z", "260101000000Z"]),
        ("not yet valid", ["280101000000Z", "350101000000Z"]),
    ] {
        for (i, name) in NAMES.iter().enumerate().take(4) {
            batch.none(
                format!("{name} {label}"),
                replace(4 - i, pki.ca_with(i, dates, &normal)),
            );
        }
        let extensions = [usage(DIGITAL_SIGNATURE), pki.fwid(3)];
        batch.none(
            format!("leaf {label}"),
            replace(0, pki.leaf_with(3, dates, &extensions)),
        );
    }
    let i = r.pick(4);
    for (label, extensions) in [
        ("without keyCertSign", vec![basic(4), usage(CRL_SIGN)]),
        ("without KeyUsage", vec![basic(4)]),
        ("without BasicConstraints", vec![usage(BOTH_SIGN)]),
    ] {
        batch.none(
            format!("{} {label}", NAMES[i]),
            replace(4 - i, pki.ca_with(i, CURRENT, &extensions)),
        );
    }
    batch.none(
        "pathLen zero above two CAs",
        replace(3, pki.ca_with(1, CURRENT, &[basic(0), usage(BOTH_SIGN)])),
    );
    let l2 = lab.cert(
        &pki.keys[5],
        (NAMES[2], &pki.keys[2].spki),
        pki.serials[2],
        CURRENT,
        &normal,
    );
    batch.none("CA issued by another CA", replace(2, l2));
    for (label, extensions) in [
        ("without KeyUsage", vec![pki.fwid(3)]),
        (
            "with keyCertSign usage",
            vec![usage(KEY_CERT_SIGN), pki.fwid(3)],
        ),
        ("without FWID", vec![usage(DIGITAL_SIGNATURE)]),
        (
            "FWID bound to another CA",
            vec![usage(DIGITAL_SIGNATURE), pki.fwid(2)],
        ),
        (
            "that is a CA",
            vec![basic(0), usage(DIGITAL_SIGNATURE), pki.fwid(3)],
        ),
    ] {
        batch.none(
            format!("leaf {label}"),
            replace(0, pki.leaf_with(3, CURRENT, &extensions)),
        );
    }

    // The root must be present and must be the pinned certificate.
    batch.none("root omitted", good.with_pem(&pems(&chain[..4])));
    // Now only the root is absent. The mask and the three CRLs are valid for the
    // four remaining certificates, and the original root stays pinned.
    let stripped = good.with(|c| {
        c.raw = sxga(&c.report, &pems(&chain[..4]), &good.raw[8..44]);
        c.mask = 0b111;
        c.crls = crls[1..].to_vec();
    });
    assert_eq!((stripped.crls.len(), &stripped.root), (3, &chain[4]));
    batch.none("only the root omitted", stripped);
    let mut reissued = pki.ca(0);
    if reissued == chain[4] {
        reissued = pki.ca_with(0, CURRENT, &[basic(3), usage(BOTH_SIGN)]);
    }
    batch.none(
        "another certificate pinned",
        good.with(|c| c.root = reissued),
    );

    // Correct signatures over evidence that differs from the caller's policy.
    batch.none("expected nonce", good.with(|c| r.flip(&mut c.nonce)));
    batch.none("expected measurement", good.with(|c| r.flip(&mut c.record)));
    batch.none("envelope nonce", good.with(|c| r.flip(&mut c.raw[12..44])));
    let resigned = |edit: &mut dyn FnMut(&mut Spdm)| {
        let mut s = pki.spdm.clone();
        edit(&mut s);
        pki.case_spdm(&chain, crls.clone(), FULL, &s)
    };
    batch.none("request nonce", resigned(&mut |s| r.flip(&mut s.nonce)));
    batch.none("SPDM FWID", resigned(&mut |s| r.flip(&mut s.fwid)));
    batch.none(
        "measurement record",
        resigned(&mut |s| *s.record.last_mut().unwrap() ^= 1)
            .with(|c| c.record.clone_from(&good.record)),
    );
    // The same edits pass once the caller expects them.
    batch.some(
        "measurement record accepted",
        resigned(&mut |s| *s.record.last_mut().unwrap() ^= 1),
    );
    batch.some(
        "responder nonce",
        resigned(&mut |s| r.flip(&mut s.responder)),
    );
    let forged = lab.transcript(&pki.keys[5], &pki.spdm);
    batch.none("SPDM signer", good.with_report(&forged));
    batch
}

#[test]
fn signed_policies() {
    let seed = seed();
    let lab = Lab::new("policies");
    let batch = thread::scope(|s| {
        s.spawn(|| lab.probes());
        gpu_policies(&lab, &mut SplitMix(seed ^ 0x6c61_6e65_3200_0000))
    });
    // Pin both counts, so that no family can shrink or vanish.
    let accepts = batch.0.iter().filter(|c| c.2).count();
    assert_eq!(
        (accepts, batch.0.len() - accepts),
        (22, 91),
        "SILEX_SIM_SEED={seed}"
    );
    batch.check(&lab, seed, "2-signed-policy");
}

/// Select the verifier's own record, so that no other chain can pass for it.
/// `main` holds only this call, so its chain must be its frame plus that record.
const CHAINS: &str = r#"
import json, sys
functions = json.load(sys.stdin)["functions"]
def one(module, name):
    found, = [f for f in functions if (f["module"], f["name"]) == (module, name)]
    return found["frame_bytes"], found["max_call_chain_bytes"]
print(*one("std.tee", "verify_gpu_evidence_v2"), *one("m", "main"))
"#;

/// The compiler reports the measured call chain, so a regression names it.
#[test]
fn verifier_stack() {
    // An elided or dead verifier call would leave a much smaller chain.
    const STACK_FLOOR: usize = 40_000;
    let lab = Lab::new("stack");
    lab.write("m.sx", STACK);
    let inspected = lab.silexc(&["inspect", "--json", "m.sx"]);
    let chains = text(&lab.run("python3", &["-c", CHAINS], inspected.as_bytes()));
    // An unknown frame or edge is null, which prints as None and fails here.
    let chains: Vec<usize> = chains
        .split_whitespace()
        .map(|n| n.parse().unwrap_or_else(|e| panic!("{chains}: {e}")))
        .collect();
    let [verifier_frame, verifier, main_frame, main] = chains[..] else {
        panic!("{chains:?}")
    };
    assert!(0 < verifier_frame && verifier_frame < verifier);
    assert!(
        (STACK_FLOOR..=STACK_LIMIT).contains(&verifier),
        "{verifier}"
    );
    assert_eq!(main, main_frame + verifier, "main must reach the verifier");
    thread::scope(|s| {
        for mode in MODES {
            let lab = &lab;
            s.spawn(move || {
                let limit = format!("--max-stack-bytes={STACK_LIMIT}");
                let report = lab.silexc(&[
                    "build",
                    "m.sx",
                    mode,
                    "--emit=exe",
                    "--no-cache",
                    "--diag=json",
                    "--out",
                    &format!("out{mode}"),
                    &limit,
                ]);
                // An unknown frame or edge would make the total "unbounded".
                assert!(report.contains(r#""host_stack":[{"entry":"main""#));
                assert!(!report.contains("unbounded") && !report.contains(r#""frame_bytes":null"#));
                // Exactly one chain, which is the inspected one from main.
                let (_, chain) = report.split_once(r#""max_call_chain_bytes":"#).unwrap();
                assert!(!chain.contains("max_call_chain_bytes"), "{report}");
                let stack: usize = chain.split([',', '}']).next().unwrap().parse().unwrap();
                eprintln!("verify_gpu_evidence_v2 {mode} chain {verifier}, from main {stack}");
                assert!(stack > 0 && stack <= STACK_LIMIT, "{mode} {stack}");
                assert!(stack >= STACK_FLOOR, "{mode} {stack}");
                assert_eq!(stack, main, "{mode}");
            });
        }
    });
}

// ---- Lane 3: Vulkan runtime over a mock driver ----

/// State shared by the mock driver and the harness.
const MOCK_H: &str = r"
/* A child can only be destroyed once, on its own device, while the queue is
 * idle. After a quarantine every call that reaches the device, one of its
 * children or its instance aborts, so zero destroys is enforced throughout. */
typedef struct {
    unsigned live, destroyed;
    bool dead, quarantined;
} Life;
struct VkInstance_T {
    Life life;
};
struct VkDevice_T {
    Life life;
    VkInstance parent;
    VkCommandBuffer pending;
};
typedef struct {
    const char *name; /* the call to fail, NULL when disarmed */
    unsigned at;      /* fail its at-th invocation */
    VkDevice device;  /* only on this device, or on any if NULL */
    bool quarantine, hit;
} Fault;
extern Fault fault;
extern bool coherent;
extern unsigned dispatches, shaders;
extern VkInstance last_instance;
/* The declared elements of k(x: Slice[u16], n: u64, y: MutSlice[u32]). Each one
 * is zero-extended into an 8-byte storage word. */
typedef uint16_t In;
typedef uint32_t Out;
";

/// A Vulkan 1.2 model with separate host and device views of memory. It runs
/// one fixed kernel, y[i] = (x[i] as u32) ^ (n as u32) with u16 x and u32 y, and
/// does not interpret SPIR-V.
const MOCK: &str = r#"
#include "mock.h"
#include <assert.h>
#define API12 ((1u << 22) | (2u << 12))
#define UNUSED (void)pAllocator
Fault fault;
bool coherent;
unsigned dispatches, shaders;
VkInstance last_instance;

typedef struct {
    VkDevice dev;
    bool dead;
} Object;
struct VkDeviceMemory_T {
    Object o;
    size_t size;
    bool touched;
    unsigned char host[1024], store[1024];
};
struct VkBuffer_T {
    Object o;
    size_t size;
    VkDeviceMemory memory;
};
struct VkCommandPool_T {
    Object o;
};
struct VkCommandBuffer_T {
    VkCommandPool pool;
    bool open;
    VkBuffer fill;
    VkDescriptorSet set;
    unsigned grid, barriers;
};
struct VkDescriptorSet_T {
    VkDescriptorPool pool;
    unsigned count;
    VkDescriptorBufferInfo info[8];
};
struct VkDescriptorPool_T { Object o; };
struct VkShaderModule_T { Object o; };
struct VkDescriptorSetLayout_T { Object o; };
struct VkPipelineLayout_T { Object o; };
struct VkPipeline_T { Object o; };
static struct VkPhysicalDevice_T { VkInstance parent; } physical[4096];
static unsigned physicals;

static void instance_ok(VkInstance i) { assert(i && !i->life.dead && !i->life.quarantined); }
static void device_ok(VkDevice d) {
    assert(d && !d->life.dead && !d->life.quarantined);
    instance_ok(d->parent);
}
static bool fails(const char *name, VkDevice d) {
    if (!fault.name || strcmp(fault.name, name) || (fault.device && fault.device != d) ||
        --fault.at)
        return false;
    fault.name = NULL;
    fault.hit = true;
    if (fault.quarantine)
        d->life.quarantined = d->parent->life.quarantined = true;
    return true;
}
/* A failed call leaves its outputs undefined. Make any use of them crash. */
#define GARBAGE ((void *)(uintptr_t)0xdead0000)
#define FAULT(device, out)                                                                         \
    do {                                                                                           \
        if (fails(__func__, device)) {                                                             \
            *(out) = GARBAGE;                                                                      \
            return -4;                                                                             \
        }                                                                                          \
    } while (0)
static void *child(VkDevice d, size_t size) {
    Object *o = calloc(1, size);
    assert(o);
    o->dev = d;
    d->life.live++;
    return o;
}
static void child_ok(VkDevice d, const Object *o) {
    device_ok(d);
    assert(o && o->dev == d && !o->dead);
}
static void drop(VkDevice d, Object *o) {
    child_ok(d, o);
    assert(!d->pending);
    o->dead = true;
    d->life.live--;
    d->life.destroyed++;
}
#define CREATE(name, Info, T)                                                                      \
    VkResult name(VkDevice device, const Info *pCreateInfo,                                        \
                  const VkAllocationCallbacks *pAllocator, T *out) {                               \
        UNUSED;                                                                                    \
        (void)pCreateInfo;                                                                         \
        device_ok(device);                                                                         \
        FAULT(device, out);                                                                        \
        *out = child(device, sizeof **out);                                                        \
        return 0;                                                                                  \
    }
#define DESTROY(name, T)                                                                           \
    void name(VkDevice device, T object, const VkAllocationCallbacks *pAllocator) {                \
        UNUSED;                                                                                    \
        drop(device, &object->o);                                                                  \
    }
CREATE(vkCreateDescriptorSetLayout, VkDescriptorSetLayoutCreateInfo, VkDescriptorSetLayout)
DESTROY(vkDestroyDescriptorSetLayout, VkDescriptorSetLayout)
CREATE(vkCreatePipelineLayout, VkPipelineLayoutCreateInfo, VkPipelineLayout)
DESTROY(vkDestroyPipelineLayout, VkPipelineLayout)
CREATE(vkCreateDescriptorPool, VkDescriptorPoolCreateInfo, VkDescriptorPool)
DESTROY(vkDestroyDescriptorPool, VkDescriptorPool)
CREATE(vkCreateCommandPool, VkCommandPoolCreateInfo, VkCommandPool)
DESTROY(vkDestroyCommandPool, VkCommandPool)
DESTROY(vkDestroyPipeline, VkPipeline)
DESTROY(vkDestroyShaderModule, VkShaderModule)
DESTROY(vkDestroyBuffer, VkBuffer)

VkResult vkCreateInstance(const VkInstanceCreateInfo *pCreateInfo,
                          const VkAllocationCallbacks *pAllocator, VkInstance *pInstance) {
    UNUSED;
    assert(pCreateInfo->pApplicationInfo->apiVersion == API12);
    FAULT(NULL, pInstance);
    last_instance = *pInstance = calloc(1, sizeof **pInstance);
    return 0;
}
void vkDestroyInstance(VkInstance instance, const VkAllocationCallbacks *pAllocator) {
    UNUSED;
    instance_ok(instance);
    assert(!instance->life.live);
    instance->life.dead = true;
}
VkResult vkEnumeratePhysicalDevices(VkInstance instance, uint32_t *pPhysicalDeviceCount,
                                    VkPhysicalDevice *pPhysicalDevices) {
    instance_ok(instance);
    if (fails(__func__, NULL))
        return -4;
    *pPhysicalDeviceCount = 1;
    if (pPhysicalDevices) {
        assert(physicals < sizeof physical / sizeof *physical);
        physical[physicals].parent = instance;
        *pPhysicalDevices = &physical[physicals++];
    }
    return 0;
}
void vkGetPhysicalDeviceProperties(VkPhysicalDevice physicalDevice,
                                   VkPhysicalDeviceProperties *pProperties) {
    instance_ok(physicalDevice->parent);
    pProperties->apiVersion = API12;
    pProperties->limits = (VkPhysicalDeviceLimits){.maxComputeWorkGroupCount = {4, 1, 1},
                                                   .maxComputeWorkGroupSize = {128, 1, 1},
                                                   .maxComputeWorkGroupInvocations = 128,
                                                   .maxComputeSharedMemorySize = 16,
                                                   .minStorageBufferOffsetAlignment = 64,
                                                   .maxStorageBufferRange = 1024,
                                                   .maxDescriptorSetStorageBuffers = 8,
                                                   .maxPerStageDescriptorStorageBuffers = 8};
}
void vkGetPhysicalDeviceFeatures2(VkPhysicalDevice physicalDevice,
                                  VkPhysicalDeviceFeatures2 *pFeatures) {
    instance_ok(physicalDevice->parent);
    VkPhysicalDeviceVulkan12Features *v = pFeatures->pNext;
    v->shaderInt8 = 1;
    pFeatures->features = (VkPhysicalDeviceFeatures){
        .shaderInt16 = 1, .shaderInt64 = 1, .shaderFloat64 = 1, .robustBufferAccess = 1};
}
void vkGetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice physicalDevice,
                                              uint32_t *pQueueFamilyPropertyCount,
                                              VkQueueFamilyProperties *pQueueFamilyProperties) {
    instance_ok(physicalDevice->parent);
    *pQueueFamilyPropertyCount = 1;
    if (pQueueFamilyProperties)
        *pQueueFamilyProperties = (VkQueueFamilyProperties){.queueFlags = 2, .queueCount = 1};
}
void vkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice physicalDevice,
                                         VkPhysicalDeviceMemoryProperties *pMemoryProperties) {
    instance_ok(physicalDevice->parent);
    pMemoryProperties->memoryTypeCount = 1;
    pMemoryProperties->memoryTypes[0].propertyFlags = coherent ? 6 : 2;
}
VkResult vkCreateDevice(VkPhysicalDevice physicalDevice, const VkDeviceCreateInfo *pCreateInfo,
                        const VkAllocationCallbacks *pAllocator, VkDevice *pDevice) {
    UNUSED;
    (void)pCreateInfo;
    instance_ok(physicalDevice->parent);
    FAULT(NULL, pDevice);
    *pDevice = calloc(1, sizeof **pDevice);
    (*pDevice)->parent = physicalDevice->parent;
    physicalDevice->parent->life.live++;
    return 0;
}
void vkDestroyDevice(VkDevice device, const VkAllocationCallbacks *pAllocator) {
    UNUSED;
    device_ok(device);
    assert(!device->life.live && !device->pending);
    device->life.dead = true;
    device->parent->life.live--;
}
void vkGetDeviceQueue(VkDevice device, uint32_t queueFamilyIndex, uint32_t queueIndex,
                      VkQueue *pQueue) {
    device_ok(device);
    assert(!queueFamilyIndex && !queueIndex);
    *pQueue = (VkQueue)device;
}
VkResult vkCreateBuffer(VkDevice device, const VkBufferCreateInfo *pCreateInfo,
                        const VkAllocationCallbacks *pAllocator, VkBuffer *pBuffer) {
    UNUSED;
    device_ok(device);
    FAULT(device, pBuffer);
    assert(pCreateInfo->size % 8 == 0 && pCreateInfo->size <= 1024);
    *pBuffer = child(device, sizeof **pBuffer);
    (*pBuffer)->size = pCreateInfo->size;
    return 0;
}
void vkGetBufferMemoryRequirements(VkDevice device, VkBuffer buffer,
                                   VkMemoryRequirements *pMemoryRequirements) {
    child_ok(device, &buffer->o);
    *pMemoryRequirements = (VkMemoryRequirements){buffer->size, 8, 1};
}
VkResult vkAllocateMemory(VkDevice device, const VkMemoryAllocateInfo *pAllocateInfo,
                          const VkAllocationCallbacks *pAllocator, VkDeviceMemory *pMemory) {
    UNUSED;
    device_ok(device);
    FAULT(device, pMemory);
    VkDeviceMemory m = child(device, sizeof *m);
    m->size = pAllocateInfo->allocationSize;
    memset(m->host, 0xab, sizeof m->host);
    memset(m->store, 0xab, sizeof m->store);
    *pMemory = m;
    return 0;
}
void vkFreeMemory(VkDevice device, VkDeviceMemory memory, const VkAllocationCallbacks *pAllocator) {
    UNUSED;
    /* Memory that ever held data must be wiped before its release. */
    for (size_t i = 0; memory->touched && i < memory->size; i++)
        assert(!(coherent ? memory->host : memory->store)[i]);
    drop(device, &memory->o);
}
VkResult vkBindBufferMemory(VkDevice device, VkBuffer buffer, VkDeviceMemory memory,
                            VkDeviceSize memoryOffset) {
    child_ok(device, &buffer->o);
    child_ok(device, &memory->o);
    if (fails(__func__, device))
        return -4;
    assert(!memoryOffset && !buffer->memory && buffer->size <= memory->size);
    buffer->memory = memory;
    return 0;
}
VkResult vkMapMemory(VkDevice device, VkDeviceMemory memory, VkDeviceSize offset, VkDeviceSize size,
                     VkMemoryMapFlags flags, void **ppData) {
    (void)flags;
    child_ok(device, &memory->o);
    FAULT(device, ppData);
    assert(!offset && size == UINT64_MAX);
    memory->touched = coherent;
    *ppData = memory->host;
    return 0;
}
void vkUnmapMemory(VkDevice device, VkDeviceMemory memory) { child_ok(device, &memory->o); }
static VkResult sync(const char *name, VkDevice device, uint32_t n, const VkMappedMemoryRange *r,
                     bool flush) {
    child_ok(device, &r->memory->o);
    assert(n == 1 && !r->offset && r->size == UINT64_MAX && !coherent);
    if (fails(name, device))
        return -4;
    VkDeviceMemory m = r->memory;
    memcpy(flush ? m->store : m->host, flush ? m->host : m->store, m->size);
    m->touched |= flush;
    return 0;
}
VkResult vkFlushMappedMemoryRanges(VkDevice device, uint32_t memoryRangeCount,
                                   const VkMappedMemoryRange *pMemoryRanges) {
    return sync(__func__, device, memoryRangeCount, pMemoryRanges, true);
}
VkResult vkInvalidateMappedMemoryRanges(VkDevice device, uint32_t memoryRangeCount,
                                        const VkMappedMemoryRange *pMemoryRanges) {
    return sync(__func__, device, memoryRangeCount, pMemoryRanges, false);
}
VkResult vkCreateShaderModule(VkDevice device, const VkShaderModuleCreateInfo *pCreateInfo,
                              const VkAllocationCallbacks *pAllocator,
                              VkShaderModule *pShaderModule) {
    UNUSED;
    device_ok(device);
    FAULT(device, pShaderModule);
    assert(pCreateInfo->pCode[0] == 0x07230203 && pCreateInfo->codeSize % 4 == 0);
    shaders++;
    *pShaderModule = child(device, sizeof **pShaderModule);
    return 0;
}
VkResult vkCreateComputePipelines(VkDevice device, VkPipelineCache pipelineCache,
                                  uint32_t createInfoCount,
                                  const VkComputePipelineCreateInfo *pCreateInfos,
                                  const VkAllocationCallbacks *pAllocator, VkPipeline *pPipelines) {
    UNUSED;
    (void)pipelineCache;
    child_ok(device, &pCreateInfos->stage.module->o);
    child_ok(device, &pCreateInfos->layout->o);
    FAULT(device, pPipelines);
    assert(createInfoCount == 1 && !strcmp(pCreateInfos->stage.pName, "k"));
    *pPipelines = child(device, sizeof **pPipelines);
    return 0;
}
VkResult vkAllocateDescriptorSets(VkDevice device, const VkDescriptorSetAllocateInfo *pAllocateInfo,
                                  VkDescriptorSet *pDescriptorSets) {
    child_ok(device, &pAllocateInfo->descriptorPool->o);
    child_ok(device, &(*pAllocateInfo->pSetLayouts)->o);
    FAULT(device, pDescriptorSets);
    *pDescriptorSets = calloc(1, sizeof **pDescriptorSets);
    (*pDescriptorSets)->pool = pAllocateInfo->descriptorPool;
    return 0;
}
void vkUpdateDescriptorSets(VkDevice device, uint32_t descriptorWriteCount,
                            const VkWriteDescriptorSet *pDescriptorWrites,
                            uint32_t descriptorCopyCount,
                            const VkCopyDescriptorSet *pDescriptorCopies) {
    (void)pDescriptorCopies;
    device_ok(device);
    assert(descriptorWriteCount == 5 && !descriptorCopyCount);
    for (uint32_t i = 0; i < descriptorWriteCount; i++) {
        const VkWriteDescriptorSet *w = pDescriptorWrites + i;
        const VkDescriptorBufferInfo *b = w->pBufferInfo;
        child_ok(device, &w->dstSet->pool->o);
        child_ok(device, &b->buffer->o);
        assert(w->dstBinding == i && w->descriptorType == 7 && w->descriptorCount == 1);
        assert(b->offset % 64 == 0 && b->range && b->range <= b->buffer->size - b->offset);
        w->dstSet->info[i] = *b;
        w->dstSet->count = i + 1;
    }
}
VkResult vkAllocateCommandBuffers(VkDevice device, const VkCommandBufferAllocateInfo *pAllocateInfo,
                                  VkCommandBuffer *pCommandBuffers) {
    child_ok(device, &pAllocateInfo->commandPool->o);
    FAULT(device, pCommandBuffers);
    *pCommandBuffers = calloc(1, sizeof **pCommandBuffers);
    (*pCommandBuffers)->pool = pAllocateInfo->commandPool;
    return 0;
}
static VkDevice owner(VkCommandBuffer c) {
    VkDevice d = c->pool->o.dev;
    child_ok(d, &c->pool->o);
    return d;
}
VkResult vkBeginCommandBuffer(VkCommandBuffer commandBuffer,
                              const VkCommandBufferBeginInfo *pBeginInfo) {
    (void)pBeginInfo;
    if (fails(__func__, owner(commandBuffer)))
        return -4;
    commandBuffer->open = true;
    return 0;
}
VkResult vkEndCommandBuffer(VkCommandBuffer commandBuffer) {
    VkDevice d = owner(commandBuffer);
    assert(commandBuffer->open);
    if (fails(__func__, d))
        return -4;
    commandBuffer->open = false;
    return 0;
}
void vkCmdFillBuffer(VkCommandBuffer commandBuffer, VkBuffer dstBuffer, VkDeviceSize dstOffset,
                     VkDeviceSize size, uint32_t data) {
    child_ok(owner(commandBuffer), &dstBuffer->o);
    assert(commandBuffer->open && !dstOffset && !data && size == dstBuffer->size);
    commandBuffer->fill = dstBuffer;
}
void vkCmdPipelineBarrier(VkCommandBuffer commandBuffer, VkPipelineStageFlags srcStageMask,
                          VkPipelineStageFlags dstStageMask, VkDependencyFlags dependencyFlags,
                          uint32_t memoryBarrierCount, const VkMemoryBarrier *pMemoryBarriers,
                          uint32_t bufferMemoryBarrierCount,
                          const VkBufferMemoryBarrier *pBufferMemoryBarriers,
                          uint32_t imageMemoryBarrierCount,
                          const VkImageMemoryBarrier *pImageMemoryBarriers) {
    (void)srcStageMask, (void)dstStageMask, (void)dependencyFlags, (void)pMemoryBarriers;
    (void)pBufferMemoryBarriers, (void)pImageMemoryBarriers;
    owner(commandBuffer);
    assert(memoryBarrierCount == 1 && !bufferMemoryBarrierCount && !imageMemoryBarrierCount);
    /* One before the dispatch, one after a dispatch or fill. */
    assert(commandBuffer->barriers == (commandBuffer->grid ? 1 : 0));
    commandBuffer->barriers++;
}
void vkCmdBindPipeline(VkCommandBuffer commandBuffer, VkPipelineBindPoint pipelineBindPoint,
                       VkPipeline pipeline) {
    child_ok(owner(commandBuffer), &pipeline->o);
    assert(pipelineBindPoint == 1);
}
void vkCmdBindDescriptorSets(VkCommandBuffer commandBuffer, VkPipelineBindPoint pipelineBindPoint,
                             VkPipelineLayout layout, uint32_t firstSet,
                             uint32_t descriptorSetCount, const VkDescriptorSet *pDescriptorSets,
                             uint32_t dynamicOffsetCount, const uint32_t *pDynamicOffsets) {
    (void)pDynamicOffsets;
    child_ok(owner(commandBuffer), &layout->o);
    assert(pipelineBindPoint == 1 && !firstSet && descriptorSetCount == 1 && !dynamicOffsetCount);
    commandBuffer->set = *pDescriptorSets;
}
void vkCmdDispatch(VkCommandBuffer commandBuffer, uint32_t groupCountX, uint32_t groupCountY,
                   uint32_t groupCountZ) {
    owner(commandBuffer);
    assert(commandBuffer->barriers == 1 && groupCountX && groupCountY == 1 && groupCountZ == 1);
    commandBuffer->grid = groupCountX;
}
VkResult vkQueueSubmit(VkQueue queue, uint32_t submitCount, const VkSubmitInfo *pSubmits,
                       VkFence fence) {
    VkDevice d = (VkDevice)queue;
    device_ok(d);
    assert(submitCount == 1 && pSubmits->commandBufferCount == 1 && !fence && !d->pending);
    VkCommandBuffer c = *pSubmits->pCommandBuffers;
    assert(owner(c) == d && !c->open && c->barriers == (c->grid ? 2 : 1));
    if (fails(__func__, d))
        return -4;
    d->pending = c;
    return 0;
}
static unsigned char *view(const VkDescriptorBufferInfo *b) {
    VkDeviceMemory m = b->buffer->memory;
    return (coherent ? m->host : m->store) + b->offset;
}
static uint64_t word(const VkDescriptorBufferInfo *b, uint64_t i) {
    uint64_t x;
    assert(i < b->range / 8);
    memcpy(&x, view(b) + i * 8, 8);
    return x;
}
VkResult vkQueueWaitIdle(VkQueue queue) {
    VkDevice d = (VkDevice)queue;
    device_ok(d);
    if (fails(__func__, d))
        return -4;
    VkCommandBuffer c = d->pending;
    d->pending = NULL;
    if (c && c->fill) {
        VkDescriptorBufferInfo all = {c->fill, 0, c->fill->size};
        memset(view(&all), 0, c->fill->size);
    } else if (c) {
        const VkDescriptorBufferInfo *b = c->set->info;
        uint64_t n = word(b + 4, 0);
        assert(b[0].range == word(b + 1, 0) * 8 && b[3].range == n * 8);
        for (uint64_t i = 0; i < n && i < c->grid * 64; i++) {
            uint64_t v = (Out)(In)word(b, i) ^ (Out)word(b + 2, 0);
            memcpy(view(b + 3) + i * 8, &v, 8);
        }
        dispatches++;
    }
    return 0;
}
"#;

/// Runs fault scenarios or an admission list. An assertion names the line.
const HARNESS: &str = r#"
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
static unsigned closes;
static int tracked_close(void *lib) {
    closes++;
    return dlclose(lib);
}
#define dlclose tracked_close
#include "silex_gpu_rt_vk.c"
#include "mock.h"
static uint8_t spirv[1 << 20];
static size_t spirv_len;
static uint64_t rng;
static uint64_t next(void) {
    uint64_t z = rng += 0x9e3779b97f4a7c15u;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}
typedef struct {
    silex_gpu_session_t s;
    silex_gpu_stream_t t;
    silex_gpu_buffer_t x, y;
    silex_gpu_module_t m;
    silex_gpu_kernel_t k;
    VkInstance instance;
    VkDevice device;
} World;
enum { BYTES = 1018, WORDS = 48, OFFSET = 128 };
static Status copy(World *w, silex_gpu_buffer_t b, void *data, uint64_t n, uint32_t dir) {
    uint64_t done = 1;
    Status r = silex_gpu_transfer(w->s, w->t, b, 0, data, n, n, dir, 0, &done);
    assert(done == (r ? 0 : n));
    return r;
}
static Status dispatch(World *w, uint64_t scalar, uint64_t count) {
    silex_gpu_launch_desc_t d = {1 + (uint32_t)(next() % 4), 1, 1, 64, 1, 1, 0, 0};
    silex_gpu_arg_t a[3] = {
        {.kind = 1, .buffer = w->x, .byte_offset = OFFSET, .elem_count = count, .elem_bytes = sizeof(In)},
        {.kind = 3, .scalar_u64 = scalar},
        {.kind = 2, .buffer = w->y, .byte_offset = OFFSET, .elem_count = count, .elem_bytes = sizeof(Out)}};
    return silex_gpu_launch(w->s, w->t, w->k, &d, a, 3);
}
/* Upload, dispatch and download with fresh data. Bytes outside the slice must
 * keep their values. */
static void works(World *w) {
    unsigned char in[BYTES], out[BYTES], want[BYTES];
    for (size_t i = 0; i < BYTES; i++) {
        in[i] = (unsigned char)next();
        want[i] = (unsigned char)next();
    }
    for (uint64_t i = 0; i < WORDS; i++) {
        uint64_t x = (In)next();
        memcpy(in + OFFSET + i * 8, &x, 8);
    }
    uint64_t scalar = next(), count = 1 + next() % WORDS;
    unsigned before = dispatches;
    assert(!copy(w, w->x, in, BYTES, 1) && !copy(w, w->y, want, BYTES, 1));
    assert(!dispatch(w, scalar, count) && dispatches == before + 1);
    for (uint64_t i = 0; i < count; i++) {
        uint64_t v;
        memcpy(&v, in + OFFSET + i * 8, 8);
        v = (Out)(In)v ^ (Out)scalar;
        memcpy(want + OFFSET + i * 8, &v, 8);
    }
    assert(!copy(w, w->y, out, BYTES, 2) && !memcmp(out, want, BYTES));
}
static Status load(World *w) { return silex_gpu_module_load(w->s, 2, spirv, spirv_len, &w->m); }
static World open_world(void) {
    World w = {0};
    assert(!silex_gpu_session_open(0, 0, 0, &w.s));
    w.instance = resources[w.s.id].ctx.instance;
    w.device = resources[w.s.id].ctx.device;
    assert(!silex_gpu_stream_create(w.s, &w.t));
    assert(!silex_gpu_buffer_alloc(w.s, BYTES, 0, &w.x));
    assert(!silex_gpu_buffer_alloc(w.s, BYTES, 0, &w.y));
    assert(!load(&w) && !silex_gpu_kernel_get(w.s, w.m, "k", 1, &w.k));
    works(&w);
    return w;
}
static void released(const World *w) {
    assert(w->device->life.dead && !w->device->life.live && w->instance->life.dead);
}
/* Every operation on w must return the same status, with s as its session. */
static void refused(const World *w, silex_gpu_session_t s, Status want) {
    World old = *w;
    unsigned char b[8] = {0};
    old.s = s;
    assert(silex_gpu_stream_sync(s, w->t) == want);
    assert(copy(&old, w->x, b, 8, 1) == want && copy(&old, w->y, b, 8, 2) == want);
    assert(silex_gpu_buffer_wipe(s, w->t, w->x) == want);
    assert(silex_gpu_buffer_free(s, w->y) == want);
    assert(dispatch(&old, 1, 1) == want);
    silex_gpu_kernel_t k;
    assert(silex_gpu_kernel_get(s, w->m, "k", 1, &k) == want && !k.id);
    assert(silex_gpu_module_unload(s, w->m) == want);
    assert(silex_gpu_stream_destroy(s, w->t) == want);
}
#define IS(name) (!strcmp(op, name))
static bool quarantined;
static void scenario(const char *op, const char *name, unsigned at, int want, bool isolate,
                     bool shut) {
    assert(!silex_gpu_rt_init(2));
    void *loader = library;
    assert(!!loader == quarantined);
    unsigned closed = closes;
    World healthy = open_world(), w = open_world();
    loader = library;
    VkInstance before = last_instance;
    unsigned ran = dispatches;
    unsigned char data[BYTES] = {1};
    silex_gpu_session_t s;
    silex_gpu_buffer_t b;
    Status got = 0;
    fault = (Fault){name, at, IS("open") ? NULL : w.device, isolate, false};
    if (IS("open")) {
        got = silex_gpu_session_open(0, 0, 0, &s);
        assert(!s.id && (last_instance == before || last_instance->life.dead));
    } else if (IS("alloc")) {
        got = silex_gpu_buffer_alloc(w.s, 1 + next() % 1024, 0, &b);
        assert(!b.id);
    } else if (IS("h2d")) {
        got = copy(&w, w.x, data, BYTES, 1);
    } else if (IS("d2h")) {
        got = copy(&w, w.y, data, BYTES, 2);
    } else if (IS("load")) {
        silex_gpu_module_t old = w.m;
        got = load(&w);
        assert(!w.m.id);
        w.m = old;
    } else if (IS("launch")) {
        got = dispatch(&w, next(), 1 + next() % WORDS);
        /* Only a failed cleanup flush follows a completed dispatch. */
        assert(dispatches == ran + (isolate && !strcmp(name, "vkFlushMappedMemoryRanges")));
    } else if (IS("sync")) {
        got = silex_gpu_stream_sync(w.s, w.t);
    } else if (IS("wipe")) {
        got = silex_gpu_buffer_wipe(w.s, w.t, w.x);
    } else if (IS("free")) {
        got = silex_gpu_buffer_free(w.s, w.y);
    } else if (IS("close")) {
        got = silex_gpu_session_close(w.s);
    } else {
        assert(IS("shutdown"));
        silex_gpu_rt_shutdown();
    }
    assert(got == want);
    /* A fault that is never reached would make the case vacuous. */
    assert(fault.hit && !fault.name);
    if (!IS("shutdown")) {
        if (!isolate) {
            works(&w);
        } else if (IS("close")) {
            refused(&w, w.s, SILEX_GPU_ERR_STALE_HANDLE);
        } else {
            refused(&w, w.s, SILEX_GPU_ERR_SESSION_POISONED);
        }
        works(&healthy);
        refused(&w, healthy.s, IS("close") || isolate ? SILEX_GPU_ERR_STALE_HANDLE
                                                      : SILEX_GPU_ERR_FOREIGN_HANDLE);
        if (!shut) {
            assert(silex_gpu_session_close(w.s) ==
                   (IS("close") ? SILEX_GPU_ERR_STALE_HANDLE : 0));
            assert(silex_gpu_session_close(w.s) == SILEX_GPU_ERR_STALE_HANDLE);
            assert(!silex_gpu_session_close(healthy.s));
        }
        silex_gpu_rt_shutdown();
    }
    refused(&w, w.s, SILEX_GPU_ERR_NOT_INITIALIZED);
    quarantined |= isolate;
    released(&healthy);
    if (isolate) {
        assert(!w.device->life.dead && w.device->life.live && w.device->life.quarantined);
        assert(!w.instance->life.dead && w.instance->life.live == 1);
    } else {
        released(&w);
    }
    assert(closes == closed + !quarantined && library == (quarantined ? loader : NULL));

    /* Reinitialization reuses slots, but never revives an old handle. */
    assert(!silex_gpu_rt_init(2));
    World fresh = open_world();
    for (int i = 0; i < 2; i++) {
        const World *old = i ? &w : &healthy;
        assert(silex_gpu_session_close(old->s) == SILEX_GPU_ERR_STALE_HANDLE);
        refused(old, old->s, SILEX_GPU_ERR_STALE_HANDLE);
        refused(old, fresh.s, SILEX_GPU_ERR_STALE_HANDLE);
    }
    works(&fresh);
    assert(!silex_gpu_session_close(fresh.s));
    released(&fresh);
    silex_gpu_rt_shutdown();
    assert(closes == closed + 2 * !quarantined && library == (quarantined ? loader : NULL));
}
/* Records of the expected status, or -1 for any clean verdict, and a length. */
static void admission(FILE *f) {
    int32_t head[2];
    unsigned accepted = 0, count = 0;
    World w = {0};
    assert(!silex_gpu_rt_init(2) && !silex_gpu_session_open(0, 0, 0, &w.s));
    VkDevice device = resources[w.s.id].ctx.device;
    for (; fread(head, sizeof head, 1, f) == 1; count++) {
        fprintf(stderr, "stream %u expects %d\n", count, head[0]);
        spirv_len = (size_t)head[1];
        assert(spirv_len <= sizeof spirv && fread(spirv, 1, spirv_len, f) == spirv_len);
        unsigned before = shaders;
        Status got = load(&w);
        assert(head[0] < 0 ? !got || got == SILEX_GPU_ERR_MODULE_INVALID ||
                                 got == SILEX_GPU_ERR_UNSUPPORTED
                           : got == head[0]);
        /* The driver sees a module only after its admission. */
        assert(shaders == before + !got && !w.m.id == !!got && device->life.live == !got);
        if (!got) {
            accepted++;
            assert(!silex_gpu_module_unload(w.s, w.m));
        }
    }
    assert(feof(f) && !silex_gpu_session_close(w.s));
    printf("%u %u\n", count, accepted);
}
int main(int argc, char **argv) {
    assert(argc == 3);
    FILE *f = fopen(argv[1], "rb");
    assert(f);
    spirv_len = fread(spirv, 1, sizeof spirv, f);
    if (!strcmp(argv[2], "admission")) {
        rewind(f);
        admission(f);
        return 0;
    }
    assert(feof(f));
    char op[16], name[64];
    unsigned at, isolate, shut, mapped, count = 0;
    int want;
    while (scanf("%15s %63s %u %d %u %u %u %" SCNu64, op, name, &at, &want, &isolate, &shut,
                 &mapped, &rng) == 8) {
        fprintf(stderr, "scenario %u: %s %s at=%u\n", count++, op, name, at);
        coherent = mapped;
        scenario(op, name, at, want, isolate, shut);
    }
    assert(feof(stdin));
    printf("%u\n", count);
    return 0;
}
"#;

/// A SPIR-V module as separate instructions, so that one can be changed.
#[derive(Clone)]
struct Module {
    header: [u32; 5],
    code: Vec<Vec<u32>>,
}
const RECORD: &str =
    "silex.spv.abi.v2 k local_size_x=64 shared_bytes=0 args=ro2@gpu,u64@host,rw4@gpu";
const INVALID: i32 = 13;
const UNSUPPORTED: i32 = 2;
fn op(code: u32, operands: &[u32]) -> Vec<u32> {
    let len = u32::try_from(operands.len() + 1).unwrap();
    [&[len << 16 | code], operands].concat()
}
/// `OpModuleProcessed` with a NUL-terminated, zero-padded literal.
fn processed(line: &[u8]) -> Vec<u32> {
    let mut b = line.to_vec();
    b.resize(b.len() / 4 * 4 + 4, 0);
    let words: Vec<_> = b
        .chunks(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    op(330, &words)
}
impl Module {
    /// The kernel `k(let x: Slice[u16]@gpu, copy n: u64, inout y: MutSlice[u32]@gpu)`
    /// with an empty body. `members` moves `NonWritable` to the struct type.
    fn fixture(members: bool) -> Self {
        let mut code = vec![
            op(17, &[1]),
            op(17, &[11]),
            op(14, &[0, 1]),
            op(15, &[5, 1, 107, 10, 11, 24, 12, 13, 14]),
            op(16, &[1, 17, 64, 1, 1]),
            op(5, &[1, 107]),
            processed(RECORD.as_bytes()),
            op(71, &[24, 11, 26]),
            op(71, &[5, 6, 8]),
        ];
        for ty in [6, 8] {
            code.push(op(71, &[ty, 2]));
            code.push(op(72, &[ty, 0, 35, 0]));
        }
        if members {
            code.push(op(72, &[6, 0, 24]));
        }
        for i in 0..5 {
            code.push(op(71, &[10 + i, 34, 0]));
            code.push(op(71, &[10 + i, 33, i]));
            if i != 3 && !members {
                code.push(op(71, &[10 + i, 24]));
            }
        }
        code.extend([
            op(19, &[2]),
            op(33, &[3, 2]),
            op(21, &[4, 64, 0]),
            op(29, &[5, 4]),
            op(30, &[6, 5]),
            op(32, &[7, 12, 6]),
            op(30, &[8, 5]),
            op(32, &[9, 12, 8]),
            op(21, &[21, 32, 0]),
            op(23, &[22, 21, 3]),
            op(32, &[23, 1, 22]),
            op(59, &[23, 24, 1]),
        ]);
        code.extend((0..5).map(|i| op(59, &[if i == 3 { 9 } else { 7 }, 10 + i, 12])));
        code.extend([
            op(54, &[2, 1, 0, 3]),
            op(248, &[20]),
            op(253, &[]),
            op(56, &[]),
        ]);
        Self {
            header: [0x0723_0203, 0x0001_0500, 0, 64, 0],
            code,
        }
    }
    fn parse(b: &[u8]) -> Self {
        let words: Vec<_> = b
            .chunks(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        let (header, mut rest) = words.split_at(5);
        let mut code = Vec::new();
        while !rest.is_empty() {
            let (first, tail) = rest.split_at((rest[0] >> 16) as usize);
            code.push(first.to_vec());
            rest = tail;
        }
        Self {
            header: header.try_into().unwrap(),
            code,
        }
    }
    fn bytes(&self) -> Bytes {
        self.header
            .iter()
            .chain(self.code.iter().flatten())
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }
    fn at(&self, matches: impl Fn(u32, &[u32]) -> bool) -> usize {
        self.code
            .iter()
            .position(|i| matches(i[0] & 0xffff, &i[1..]))
            .unwrap()
    }
    fn with(&self, edit: impl FnOnce(&mut Self)) -> Self {
        let mut m = self.clone();
        edit(&mut m);
        m
    }
    fn record(&self) -> usize {
        self.at(|o, _| o == 330)
    }
    fn line(&self, line: &[u8]) -> Self {
        self.with(|m| {
            let at = m.record();
            m.code[at] = processed(line);
        })
    }
    /// The instruction that decorates the storage variable at `binding`.
    fn decoration(&self, binding: u32, kind: u32) -> usize {
        let at = self.at(|o, a| o == 71 && a.len() == 3 && a[1] == 33 && a[2] == binding);
        let var = self.code[at][1];
        self.at(|o, a| o == 71 && a[0] == var && a[1] == kind)
    }
    /// Remove `NonWritable` from a binding, on its variable or its struct type.
    fn writable(&self, binding: u32) -> Self {
        let at = self.at(|o, a| o == 71 && a.len() == 3 && a[1] == 33 && a[2] == binding);
        let var = self.code[at][1];
        let pointer = self.code[self.at(|o, a| o == 59 && a[1] == var)][1];
        let ty = self.code[self.at(|o, a| o == 32 && a[0] == pointer)][3];
        let m = self.with(|m| {
            m.code
                .retain(|i| i[..] != op(71, &[var, 24]) && i[..] != op(72, &[ty, 0, 24]));
        });
        assert!(m.code.len() < self.code.len(), "binding {binding}");
        m
    }
}

/// Streams with one defect each, and the status that must reject them.
fn tampered(r: &mut SplitMix, good: &Module) -> Vec<(String, Bytes, i32)> {
    let mut out = Vec::new();
    let mut add = |label: String, m: &Module, want| out.push((label, m.bytes(), want));
    add("unmodified".into(), good, 0);
    // The record text. The compiler emits the expected line for this kernel.
    assert_eq!(good.code[good.record()], processed(RECORD.as_bytes()));
    for (from, to, want) in [
        ("v2 ", "v1 ", INVALID),
        ("silex", "Silex", INVALID),
        (" k ", " z ", INVALID),
        ("=64", "=32", INVALID),
        ("=64", "=064", INVALID),
        ("=64", "=4294967360", INVALID),
        ("shared_bytes=0", "shared_bytes=17", INVALID),
        ("ro2@gpu", "u64@host", INVALID),
        ("ro2@gpu,", "", INVALID),
        ("ro2", "ro3", INVALID),
        ("ro2", "ro", INVALID),
        ("ro2", "wo2", INVALID),
        ("ro2", "ro16", UNSUPPORTED),
        ("rw4", "rw32", UNSUPPORTED),
        ("u64@host", "u64@gpu", INVALID),
        ("rw4@gpu", "rw4@cpu", INVALID),
        ("rw4@gpu", "rw4@gpu,", INVALID),
        ("rw4@gpu", "rw4@gpu,u64@host", INVALID),
        // Binding 3 lacks NonWritable, as the source declares it inout.
        ("rw4", "ro4", INVALID),
        ("ro2@gpu,u64@host,rw4@gpu", "none", INVALID),
        ("ro2@gpu,u64@host,rw4@gpu", "", INVALID),
    ] {
        assert!(RECORD.contains(from));
        let line = RECORD.replacen(from, to, 1);
        add(
            format!("record {from:?} to {to:?}"),
            &good.line(line.as_bytes()),
            want,
        );
    }
    for _ in 0..24 {
        let mut line = RECORD.as_bytes().to_vec();
        let at = r.pick(line.len());
        line[at] = b"\x01!#%~\xff"[r.pick(6)];
        add(format!("record byte {at}"), &good.line(&line), INVALID);
        line.truncate(at);
        add(
            format!("record truncated at {at}"),
            &good.line(&line),
            INVALID,
        );
    }
    let edit = |f: &dyn Fn(&mut Module)| good.with(f);
    let record = good.record();
    add(
        "no record".into(),
        &edit(&|m| drop(m.code.remove(record))),
        INVALID,
    );
    add(
        "repeated record".into(),
        &edit(&|m| m.code.insert(record, m.code[record].clone())),
        INVALID,
    );
    add(
        "record for a missing entry".into(),
        &edit(&|m| {
            m.code
                .insert(record, processed(RECORD.replace(" k ", " x ").as_bytes()));
        }),
        INVALID,
    );
    add(
        "record padding".into(),
        &edit(&|m| {
            let mut i = m.code[record][1..].to_vec();
            i.push(1);
            m.code[record] = op(330, &i);
        }),
        INVALID,
    );
    // NonWritable on slice data, slice lengths and scalars.
    for binding in [0, 1, 2, 4] {
        add(
            format!("binding {binding} without NonWritable"),
            &good.writable(binding),
            INVALID,
        );
    }
    let b = u32::try_from(r.pick(5)).unwrap();
    let (set, binding) = (good.decoration(b, 34), good.decoration(b, 33));
    for (label, at, value) in [
        ("descriptor set", set, r.byte(1).into()),
        ("binding gap", binding, 5 + u32::from(r.byte(0))),
        ("repeated binding", binding, (b + 1) % 5),
    ] {
        add(
            format!("{b} {label}"),
            &edit(&|m| m.code[at][3] = value),
            INVALID,
        );
        add(
            format!("{b} {label} removed"),
            &edit(&|m| drop(m.code.remove(at))),
            INVALID,
        );
    }
    let mode = good.at(|o, _| o == 16);
    let entry = good.at(|o, _| o == 15);
    let bad = [2, 3, 9, 12, 38, 61][r.pick(6)];
    for (label, m) in [
        ("capability", edit(&|m| m.code.insert(0, op(17, &[bad])))),
        (
            "no Shader",
            edit(&|m| m.code.retain(|i| i[..] != op(17, &[1]))),
        ),
        ("local size", edit(&|m| m.code[mode][3] = 63)),
        ("local size y", edit(&|m| m.code[mode][4] = 2)),
        ("no local size", edit(&|m| drop(m.code.remove(mode)))),
        ("execution model", edit(&|m| m.code[entry][1] = 4)),
        (
            "repeated entry",
            edit(&|m| m.code.insert(entry, m.code[entry].clone())),
        ),
        ("decoration group", edit(&|m| m.code.push(op(73, &[60])))),
        ("magic", edit(&|m| m.header[0] ^= 1)),
        ("version", edit(&|m| m.header[1] = 0x0001_0600)),
        ("zero bound", edit(&|m| m.header[3] = 0)),
        ("small bound", edit(&|m| m.header[3] = 2)),
        ("schema", edit(&|m| m.header[4] = 1)),
        ("zero word count", edit(&|m| m.code[record][0] &= 0xffff)),
        (
            "overlong last instruction",
            edit(&|m| m.code.last_mut().unwrap()[0] = 0xffff_0038),
        ),
    ] {
        add(label.into(), &m, INVALID);
    }
    let bytes = good.bytes();
    let last = good.code[..record].iter().map(Vec::len).sum::<usize>() * 4 + 20;
    for (label, n) in [
        ("short header", r.pick(20)),
        (
            "cut inside the record",
            last + 4 * (1 + r.pick(good.code[record].len() - 1)),
        ),
        ("unaligned length", bytes.len() - 1 - r.pick(3)),
    ] {
        out.push((label.into(), bytes[..n].to_vec(), INVALID));
    }
    // Arbitrary damage has no single correct verdict, but must stay memory
    // safe and return one of the documented ones.
    for i in 0..160 {
        let mut b = bytes.clone();
        for _ in 0..=i % 4 {
            r.flip(&mut b);
        }
        if i % 5 == 0 {
            b.truncate(r.pick(b.len() / 4 + 1) * 4);
        }
        out.push((format!("damage {i}"), b, -1));
    }
    out
}

/// Every reachable fault: operation, call, last invocation, status, isolation.
/// Alloc, transfer and launch preparation precede any submission, so their
/// objects are idle and are released. Failures from the submission onward
/// leave the device state unknown and quarantine it.
fn fault_table() -> Vec<(&'static str, &'static str, u32, i32, bool)> {
    const FAULT: i32 = 17;
    let mut out = Vec::new();
    let mut add = |op, name, range: std::ops::RangeInclusive<u32>, status, isolate| {
        out.extend(range.map(|at| (op, name, at, status, isolate)));
    };
    add("open", "vkCreateInstance", 1..=1, UNSUPPORTED, false);
    add("open", "vkEnumeratePhysicalDevices", 1..=2, FAULT, false);
    add("open", "vkCreateDevice", 1..=1, UNSUPPORTED, false);
    add("load", "vkCreateShaderModule", 1..=1, INVALID, false);
    // A launch stages three values: two slice lengths and one scalar.
    for (op, n) in [("alloc", 1), ("launch", 3)] {
        for name in [
            "vkCreateBuffer",
            "vkAllocateMemory",
            "vkBindBufferMemory",
            "vkMapMemory",
        ] {
            add(op, name, 1..=n, FAULT, false);
        }
    }
    add("alloc", "vkFlushMappedMemoryRanges", 1..=1, FAULT, false);
    add("h2d", "vkInvalidateMappedMemoryRanges", 1..=1, FAULT, false);
    add("h2d", "vkFlushMappedMemoryRanges", 1..=1, FAULT, false);
    add("d2h", "vkInvalidateMappedMemoryRanges", 1..=1, FAULT, false);
    for name in [
        "vkCreateDescriptorSetLayout",
        "vkCreateDescriptorPool",
        "vkAllocateDescriptorSets",
        "vkCreatePipelineLayout",
        "vkCreateComputePipelines",
        "vkCreateCommandPool",
        "vkAllocateCommandBuffers",
        "vkBeginCommandBuffer",
    ] {
        add("launch", name, 1..=1, FAULT, false);
    }
    // Each staged value is flushed twice before the dispatch and once after.
    add("launch", "vkFlushMappedMemoryRanges", 1..=6, FAULT, false);
    add("launch", "vkFlushMappedMemoryRanges", 7..=9, FAULT, true);
    add("sync", "vkQueueWaitIdle", 1..=1, FAULT, true);
    for name in ["vkEndCommandBuffer", "vkQueueSubmit", "vkQueueWaitIdle"] {
        add("launch", name, 1..=1, FAULT, true);
    }
    for (op, n, status) in [
        ("wipe", 1, FAULT),
        ("free", 1, FAULT),
        ("close", 2, FAULT),
        // Shutdown returns no status.
        ("shutdown", 2, 0),
    ] {
        for name in [
            "vkCreateCommandPool",
            "vkAllocateCommandBuffers",
            "vkBeginCommandBuffer",
            "vkEndCommandBuffer",
            "vkQueueSubmit",
            "vkQueueWaitIdle",
        ] {
            add(op, name, 1..=n, status, true);
        }
    }
    out
}

/// Compile a real kernel when both tools exist. CI sets the variable that
/// turns a missing tool into a failure.
fn real_module(lab: &Lab) -> Option<Module> {
    for tool in ["mlir-translate", "spirv-val"] {
        if let Err(e) = Command::new(tool).arg("--version").output() {
            assert!(
                e.kind() == std::io::ErrorKind::NotFound
                    && env::var("SILEX_REQUIRE_SPIRV_TOOLS").as_deref() != Ok("1"),
                "{tool}: {e}"
            );
            eprintln!("skipping the real spv-bin module because {tool} is missing");
            return None;
        }
    }
    lab.write(
        "silex.toml",
        "[package]\nname=\"m\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[\"Gpu\",\"Unsafe\"]\n",
    );
    lab.write("m.sx", "module m kernel fn k(let x:Slice[u16]@gpu,copy n:u64,inout y:MutSlice[u32]@gpu){let i=gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();if i<y.len(){y[i]=(x[i] as u32)^(n as u32);}}");
    lab.silexc(&[
        "build",
        "m.sx",
        "--release",
        "--emit=spv-bin",
        "--no-cache",
        "--out",
        "out",
    ]);
    let bytes = fs::read(lab.0.join("out/m.spv")).unwrap();
    // The host authenticates the module against this digest before loading it.
    let meta = fs::read_to_string(lab.0.join("out/m.spv.bin.gpu.json")).unwrap();
    assert!(meta.contains(&sha256::digest(bytes.clone())), "{meta}");
    let module = Module::parse(&bytes);
    assert_eq!(module.bytes(), bytes);
    Some(module)
}

#[test]
fn vulkan_faults() {
    let start = Instant::now();
    let seed = seed();
    let lab = Lab::new("vulkan");
    let runtime = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtime");
    let source = fs::read_to_string(runtime.join("silex_gpu_rt_vk.c")).unwrap();
    let (abi, _) = source.split_once("/* Runtime state */").unwrap();
    lab.write("mock.h", MOCK_H);
    lab.write("mock.c", format!("{abi}\n{MOCK}"));
    lab.write("check.c", format!("#include <inttypes.h>\n{HARNESS}"));
    let include = format!("-I{}", runtime.display());
    let library = lab.0.join("libvulkan.so").display().to_string();
    let loader = format!(r#"-DSILEX_VULKAN_LOADER_PATH="{library}""#);
    let mut flags = vec!["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-g"];
    let shared = if cfg!(target_os = "macos") {
        flags.push("-fsanitize=address,undefined");
        "-dynamiclib"
    } else {
        flags.push("-fsanitize=undefined");
        "-shared"
    };
    flags.extend(["-fno-sanitize-recover=all", "-I.", &include]);
    let cc = |args: &[&str]| lab.run("cc", &[&flags[..], args].concat(), &[]);
    cc(&[shared, "-fPIC", "mock.c", "-o", &library]);
    cc(&[&loader, "check.c", &library, "-ldl", "-o", "check"]);
    let exe = lab.0.join("check").display().to_string();
    let check = |file: &str, mode: &str, input: &str| {
        let out = lab.output(&exe, &[file, mode], input.as_bytes());
        assert!(
            out.status.success(),
            "SILEX_SIM_SEED={seed} lane=3-vulkan: {exe} {file} {mode}\n{input}{}\n{}",
            out.status,
            text(&out.stderr)
        );
        text(&out.stdout).trim().to_owned()
    };

    let real = real_module(&lab);
    let mut r = SplitMix(seed ^ 0x6c61_6e65_3300_0000);
    let mut modules = vec![
        ("fixture", Module::fixture(false)),
        ("member", Module::fixture(true)),
    ];
    modules.extend(real.map(|m| ("real", m)));
    for (name, module) in &modules {
        lab.write(&format!("{name}.spv"), module.bytes());
        let streams = tampered(&mut r, module);
        let mut list = Vec::new();
        for (_, bytes, want) in &streams {
            list.extend(want.to_ne_bytes());
            list.extend(i32::try_from(bytes.len()).unwrap().to_ne_bytes());
            list.extend(bytes);
        }
        lab.write(&format!("{name}.list"), list);
        let labels: String = streams
            .iter()
            .enumerate()
            .fold(String::new(), |s, (i, t)| format!("{s}{i}: {}\n", t.0));
        lab.write(&format!("{name}.labels"), labels);
        let result = check(&format!("{name}.list"), "admission", "");
        let (count, accepted) = result.split_once(' ').unwrap();
        assert_eq!(count, streams.len().to_string());
        eprintln!("3-admission {name}: {count} streams, {accepted} accepted");
    }

    let table = fault_table();
    let isolating = table.iter().filter(|c| c.4).count();
    assert_eq!((table.len(), isolating), (82, 43));
    let line = |r: &mut SplitMix, i: usize| {
        let (op, name, at, status, isolate) = table[i];
        // Flush and invalidate are reached only on non-coherent memory.
        let coherent = !name.contains("Mapped") && r.pick(2) == 1;
        format!(
            "{op} {name} {at} {status} {} {} {} {}\n",
            u8::from(isolate),
            r.pick(2),
            u8::from(coherent),
            r.next()
        )
    };
    // Each fault alone in a new process, then seeded sequences in which
    // quarantined devices from earlier scenarios persist.
    let mut runs: Vec<_> = (0..table.len()).map(|i| line(&mut r, i)).collect();
    for _ in 0..8 {
        runs.push(
            (0..24)
                .map(|_| {
                    let i = r.pick(table.len());
                    line(&mut r, i)
                })
                .collect(),
        );
    }
    for (name, _) in &modules {
        let file = format!("{name}.spv");
        thread::scope(|s| {
            for worker in 0..4 {
                let (runs, file, check) = (&runs, &file, &check);
                s.spawn(move || {
                    for run in runs.iter().skip(worker).step_by(4) {
                        assert_eq!(check(file, "faults", run), run.lines().count().to_string());
                    }
                });
            }
        });
        eprintln!(
            "3-faults {name}: {} isolated scenarios and 8 sequences of 24, {:?}",
            table.len(),
            start.elapsed()
        );
    }
}

// ---- Lane 3: x86-64-vnni-int8 machine code ----

const LINUX: &str = "x86_64-unknown-linux-gnu";
const VNNI: &str = "--cpu-profile=x86-64-vnni-int8";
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
/// One instruction: address, encoding bytes, mnemonic and operands without
/// spaces, and the symbol that objdump names or the relocation supplies.
struct Inst {
    at: u64,
    code: Bytes,
    op: String,
    args: String,
    symbol: String,
}
/// Disassemble one function with its relocations as `reloc` pseudo-instructions.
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
/// VEX (c4, c5) and EVEX (62) are not valid with other meanings in 64-bit code.
fn is_avx(i: &Inst) -> bool {
    matches!(i.code.first(), Some(0xc4 | 0xc5 | 0x62)) || i.op.starts_with('v')
}
fn is_branch(i: &Inst) -> bool {
    i.op.starts_with('j') || i.op.starts_with("loop") || i.op.starts_with("call")
}
/// The symbols of all control transfers in `main`, each of which must be a real
/// direct call instruction. A relocation applies to the instruction before it.
fn calls(main: &[Inst]) -> Vec<&str> {
    main.iter()
        .enumerate()
        .filter(|(_, i)| is_branch(i))
        .map(|(n, i)| {
            assert!(
                matches!(i.op.as_str(), "call" | "callq") && !i.args.starts_with('*'),
                "main: {} {}",
                i.op,
                i.args
            );
            match main.get(n + 1).filter(|r| r.op == "reloc") {
                Some(r) => {
                    let end = i.at + i.code.len() as u64;
                    assert!((i.at..end).contains(&r.at), "main: {}", r.args);
                    &r.symbol[..]
                }
                None => &i.symbol,
            }
        })
        .collect()
}
/// The startup path runs before the CPU check, so `main` and the guard must be
/// baseline code, and the guard must be the first call in `main`.
fn check_startup(guard: &[Inst], main: &[Inst], order: [&str; 3], asm: &str) {
    for op in ["cpuid", "xgetbv"] {
        assert!(guard.iter().any(|i| i.op == op), "{asm}");
    }
    for code in [guard, main] {
        assert!(code.len() > 1);
        assert!(
            !code.iter().any(|i| is_avx(i) || i.op == "<unknown>"),
            "{asm}"
        );
    }
    assert_eq!(calls(main), order, "{asm}");
}

#[test]
fn vnni_code() {
    let seed = seed();
    let lab = Lab::new("vnni");
    let tool = objdump();
    let dump = |file: &str| text(&lab.run(tool.to_str().unwrap(), &["-d", "-r", file], &[]));
    let mut r = SplitMix(seed ^ 0x766e_6e69);
    // A chain of dependent dot products with seeded loads. Each one has a
    // single accumulator use, so each must become one vpdpbssd.
    let count = 1 + r.pick(8);
    let mut body = String::from("let r0=simd_load_i32x4(o[..],0usize);");
    for i in 0..count {
        let [a, b] = [0; 2].map(|_| r.pick(8) * 16);
        write!(
            body,
            "let x{i}=simd_load_i8x16(a,{a}usize);let y{i}=simd_load_i8x16(b,{b}usize);let r{}=simd_dot_acc_i8x16(x{i},y{i},r{i});",
            i + 1
        )
        .unwrap();
    }
    lab.write(
        "m.sx",
        format!(
            r#"module m
export "C" fn dots(let a:Slice[i8],let b:Slice[i8],inout o:MutSlice[i32]){{{body}simd_store_i32x4(inout o[..],0usize,r{count});}}
export "C" fn eq(let a:u64,let b:u64)->u8{{ct_eq_u64(a,b)}}
export "C" fn pick(let c:u8,let a:u64,let b:u64)->u64{{ct_select_u64(c,a,b)}}
export "C" fn eq_slice(let a:Slice[u8],let b:Slice[u8])->u8{{ct_eq_bytes(a,b)}}
"#
        ),
    );
    lab.silexc(&[
        "build",
        "m.sx",
        "--release",
        "--emit=obj",
        "--no-cache",
        "--out",
        "out",
        "--target",
        LINUX,
        VNNI,
    ]);
    let asm = dump("out/m.o");
    let dots = function(&asm, "dots");
    let fused = dots.iter().filter(|i| i.op == "vpdpbssd").count();
    let context = format!("SILEX_SIM_SEED={seed} lane=3-vnni count={count}");
    assert_eq!(fused, count, "{context}\n{asm}");
    // The AVX detector must see the profile's own code.
    assert!(dots.iter().any(is_avx), "{context}");

    // Constant-time helpers. Only the public slice length may steer eq_bytes.
    for name in ["eq_u64", "select_u64", "eq_bytes"] {
        let code = function(&asm, &format!("__silex_ct_{name}"));
        assert!(code.len() > 1 && code.iter().any(|i| i.op.starts_with("ret")));
        let mut flags = String::new();
        let mut branches = Vec::new();
        let mut jumps = Vec::new();
        for i in &code {
            assert!(
                !i.op.contains("div") && i.op != "<unknown>",
                "{name}: {}",
                i.op
            );
            if i.op == "reloc" {
                panic!("{name} refers to {}", i.args);
            } else if is_branch(i) {
                branches.push((i.op.clone(), flags.clone()));
                let target = i.args.trim_start_matches("0x");
                let target = u64::from_str_radix(target, 16)
                    .unwrap_or_else(|e| panic!("{name}: {} {}: {e}", i.op, i.args));
                jumps.push((i.at, target));
            } else {
                flags = format!("{}{}", i.op.trim_end_matches('q'), i.args)
                    .replace("cmp%rsi,%rcx", "cmp%rcx,%rsi");
            }
        }
        let public: &[(&str, &str)] = if name == "eq_bytes" {
            &[
                ("jne", "cmp%rcx,%rsi"),
                ("je", "test%rsi,%rsi"),
                ("jne", "dec%rsi"),
            ]
        } else {
            &[]
        };
        let public: Vec<_> = public
            .iter()
            .map(|&(op, condition)| (op.to_owned(), condition.to_owned()))
            .collect();
        assert_eq!(branches, public, "{name}");
        // Padding after the last instruction is not part of the helper.
        let last = code.iter().rposition(|i| !i.op.starts_with("nop")).unwrap();
        let (start, end) = (code[0].at, code[last].at);
        for (n, &(at, target)) in jumps.iter().enumerate() {
            assert!(
                target > start && target <= end && code[1..=last].iter().any(|i| i.at == target),
                "{name}: {at:#x} jumps to {target:#x}, outside ({start:#x}..={end:#x}]\n{asm}"
            );
            // Two forward exits, then the backward loop branch (strictly inside helper).
            assert!(
                if n < 2 { target > at } else { target < at },
                "{name}: {at:#x} jumps to {target:#x}\n{asm}"
            );
        }
    }

    let profile = CpuProfile::X86_64VnniInt8;
    let guard = native_verify::cpu_guard(profile, LINUX).unwrap();
    assert_eq!(guard, "__silex_cpu_guard_x86_64_vnni_int8");
    assert_eq!(native_verify::profile_flags(profile), 1 << 12);
    lab.write("cpu.c", CPU_RUNTIME);
    lab.write(
        "entry.c",
        format!(
            "extern void copy_args(void);\nextern int silex_main(void);\nint main(void){{{}return silex_main();}}\n",
            entry_startup(profile, LINUX, "copy_args();", "")
        ),
    );
    for file in ["cpu.c", "entry.c"] {
        let mut args = vec![
            "-target",
            LINUX,
            "-ffreestanding",
            "-fPIC",
            "-O2",
            // Keep the last call a call, so that one rule covers all three.
            "-fno-optimize-sibling-calls",
            "-c",
            file,
        ];
        args.extend(startup_flags(profile));
        lab.run("clang", &args, &[]);
    }
    let (cpu, entry) = (dump("cpu.o"), dump("entry.o"));
    assert_eq!(
        cpu.matches("<__silex_cpu_guard_").count(),
        cpu.matches(&format!("<{guard}")).count()
    );
    let probe = function(&cpu, guard);
    let main = function(&entry, "main");
    let order = [guard, "copy_args", "silex_main"];
    check_startup(&probe, &main, order, &format!("{cpu}{entry}"));
    // Keep the independent check of the relocation order.
    let relocations: Vec<_> = main
        .iter()
        .filter(|i| i.op == "reloc" && !i.symbol.starts_with('.'))
        .map(|i| &i.symbol[..])
        .collect();
    assert_eq!(relocations, order, "{entry}");
    // Only this host links the target, so inspect the compiler's own executable.
    // Its copy_args is __silex_args_init, which the Args grant adds.
    if silex_ir::HOST == LINUX {
        fs::create_dir(lab.0.join("exe")).unwrap();
        lab.write(
            "exe/silex.toml",
            "[package]\nname=\"m\"\nversion=\"0.1.0\"\n[policy]\ncapabilities=[\"Args\"]\n",
        );
        lab.write(
            "exe/m.sx",
            format!(
                r#"module m
export "C" fn dots(let a:Slice[i8],let b:Slice[i8],inout o:MutSlice[i32]){{{body}simd_store_i32x4(inout o[..],0usize,r{count});}}
fn main(sink root:RootCap){{
 let a=[1i8;128];
 let b=[2i8;128];
 var o=[0i32;4];
 dots(a[..],b[..],inout o[..]);
 // The index check keeps the dot products live.
 let kept=[0u8;4];
 let _=kept[o[0] as usize];
}}
"#
            ),
        );
        lab.silexc(&[
            "build",
            "exe/m.sx",
            "--release",
            "--emit=exe",
            "--no-cache",
            "--out",
            "exe",
            "--target",
            LINUX,
            VNNI,
        ]);
        let asm = dump("exe/m");
        let order = [guard, "__silex_args_init", "silex_main"];
        check_startup(&function(&asm, guard), &function(&asm, "main"), order, &asm);
        // The image holds profile code, which the guard therefore protects.
        assert!(asm.contains("vpdpbssd"), "{context}");
        eprintln!("3-vnni: checked the startup order of the linked executable");
    }
    eprintln!("3-vnni: {fused} vpdpbssd for {count} seeded dot products");
}

/// The release size baselines. M119 and M116 also pin the image digests.
#[test]
fn image_sizes() {
    let lab = Lab::new("images");
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/freestanding_vm/main.sx"
    );
    thread::scope(|s| {
        for (name, size, opts) in [
            ("pvh", 12_288, &["--boot-format=pvh"][..]),
            ("snp", 65_536, &["--boot-format=igvm", "--boot-tee=sev-snp"]),
            ("tdx", 65_536, &["--boot-format=igvm", "--boot-tee=tdx"]),
        ] {
            let lab = &lab;
            s.spawn(move || {
                let mut args = vec![
                    "build",
                    example,
                    "--release",
                    "--freestanding",
                    "--target",
                    "x86_64-unknown-none-elf",
                    "--emit=exe",
                    "--no-cache",
                    "--out",
                    name,
                ];
                args.extend(opts);
                lab.silexc(&args);
                let image = fs::read(lab.0.join(name).join("main")).unwrap();
                assert_eq!(image.len(), size, "{name}");
            });
        }
    });
}

// Public test vectors produced by the lane 2 builders. Keep the signed bytes
// fixed for replay. No private keys are stored. DIGESTS holds the record and
// opaque-data SHA-384 and the leaf SHA-256. CERTS holds the leaf, three CAs,
// the root, and the on-die CA without cRLSign. CRLS starts at the root.
const REPORT: &str = "\
11e001ff07070707070707070707070707070707070707070707070707070707070707070311600003022d0000010106
0001030018ba1a02011f00011c00ade67ef3e753738b9e6956f51f4e8f84db4eeb81f801b4fb9ca2d248da2718df5d30
b6795c77ca071c7757ecc81ebb92204f6764c87228e05d12a0d9510007001900681466abf1d66a5280a7880d782959ae
c94576069699fa809214003000cd1a18153f8c087f5f1cfe0a73404393f4eeed61c9d3e8260079fe418dc9a3f25be5f8
65c72880fca461aa386b6ca96869a4feb7117b0a6ed819f9750cc6256af995b30d6a079d663268c4bcc61b292938a72a
6716baee5641ebf0fd10667d5fd2db0d7eea22626bee3bdbb0947c31f86fc724b6264a62d1b6bd70a83da2634526e952
e46206ea10aeb7a83c5308b45d";
const DIGESTS: &str = "\
cf05bded63ccebea8f44f118cbd36f32113e6484849baf21f8de651a767c5301d4a9a020811e2529f62509058e8b9dd8
b3f5626e62e90cfd981dcb7bc01d4098532c68a7153aa75394f216ee3a87fce9b06411e73ca07955612a0d47be3dc7c3
a4f7a3fe9670fd31515e0d233e98dab3a7706272124a98efdff6b9f3a944e19b";
const CERTS: &str = "\
30820226308201ada003020102020159300a06082a8648ce3d040303300d310b300906035504030c026c33301e170d32
34303130313030303030305a170d3335303130313030303030305a300f310d300b06035504030c046c65616630763010
06072a8648ce3d020106052b8104002203620004204cdf8fad507690ffbebbcef5d79d299c0ca0b1ed34960633c83db1
cf9a3746a1cdc4d19732a6f6173734144deb897c0990478598d82a34c808b817f0178848f5977787b1c72f9cc33cebaf
1aa420853cb67a629d6d9c8ca3b1ab7c08654024a381de3081db300e0603551d0f0101ff0404030207803081c8060667
81050504010481bd3081ba0201013076301006072a8648ce3d020106052b81040022036200043eac55ce118f1c9a1313
770a17f2637a9767e3c577568d77ed9fa14af856282ec66cc0d933cc146246abba29e9cebc593e3429e6a2cf4066be24
8e98cf7b48ddb54c991fcd59fdcb73345f9bb7d76505f11719d6041e16db447d79da0f8e0fa2303d0609608648016503
0402020430cd1a18153f8c087f5f1cfe0a73404393f4eeed61c9d3e8260079fe418dc9a3f25be5f865c72880fca461aa
386b6ca968300a06082a8648ce3d04030303670030640230094f5d7c73b83f43419acf5db5497ddc23c89a9ce6e80db4
541af9566701dafa8587c5b1a70620d56cd523202a66c31f0230378b168d938fa64a30e3f95624f838d523deac4f320a
bbfdd238e5273295fb221b8580b4fd48da6fbd3e9565c1e90e163082016a3081f2a00302010202014c300a06082a8648
ce3d040303300d310b300906035504030c026c32301e170d3234303130313030303030305a170d333530313031303030
3030305a300d310b300906035504030c026c333076301006072a8648ce3d020106052b81040022036200043eac55ce11
8f1c9a1313770a17f2637a9767e3c577568d77ed9fa14af856282ec66cc0d933cc146246abba29e9cebc593e3429e6a2
cf4066be248e98cf7b48ddb54c991fcd59fdcb73345f9bb7d76505f11719d6041e16db447d79da0f8e0fa2a326302430
120603551d130101ff040830060101ff020104300e0603551d0f0101ff040403020106300a06082a8648ce3d04030303
6700306402302077b72eedb189c76e186e32d29f2ce51865c972ec08acf8ba046296539ffc206ff7e1e5634b5afc0e42
cb80c73cc6f50230119630f7a0def41526868aac3daf744c7aaab526885e8f606df9ad0f0e997861f5edd45da4bc37c4
5bdc8360af93adc63082016a3081f2a00302010202013a300a06082a8648ce3d040303300d310b300906035504030c02
6c31301e170d3234303130313030303030305a170d3335303130313030303030305a300d310b300906035504030c026c
323076301006072a8648ce3d020106052b8104002203620004cc561ce2de3ce18ef5d1c71407a27b58efc57ff474f9e0
538c416b78161922c23a7ad85d9b8632060f13c2c9bbbace821c7f8b0ce4d0eb4df5e6728e367f1e697bcac82a4a9f81
22b7f43be3775d3c4c08d124a8bcad1a9b4070eaeeae6bba7da326302430120603551d130101ff040830060101ff0201
04300e0603551d0f0101ff040403020106300a06082a8648ce3d0403030367003064023064076356b78a786bac4a8831
f3691e048b4cb0e04093ce45019056e0a9398b4679a7e76550c901292a5efa8a7fd87c5502303b7ae1760201a8397b14
d6dcb6f5182ee626eb3dff51a9f87f2bd82d2dc026c13675ed512659e129e12629aa1d0e55393082016c3081f4a00302
0102020121300a06082a8648ce3d040303300f310d300b06035504030c04726f6f74301e170d32343031303130303030
30305a170d3335303130313030303030305a300d310b300906035504030c026c313076301006072a8648ce3d02010605
2b8104002203620004e81c763da24505137068afa439362d5e26713402814edb183d5e8f1c9b9a58cfdee382c6a34586
b2d08f90faa3fe792ad3ca794673fd5649c950e0af9fbbe06cf71954cf7ad6387221503947bb37f957e7682c47ee29de
bb7059116181a707a9a326302430120603551d130101ff040830060101ff020104300e0603551d0f0101ff0404030201
06300a06082a8648ce3d040303036700306402300b85785364a020155ea6ff6fe20b1ffb52c4859e7b23fdbba5c56f54
8d3523bd5a742f76d1ee87ae6d12331ca6a86ef0023020b7ce34a975cd191779300a2fa4b676e2458dce2d7f5f2269cd
170b58f5afbdaa099c1404ed6f909af68386e40e8700308201703081f6a00302010202011b300a06082a8648ce3d0403
03300f310d300b06035504030c04726f6f74301e170d3234303130313030303030305a170d3335303130313030303030
305a300f310d300b06035504030c04726f6f743076301006072a8648ce3d020106052b8104002203620004e775d2ec8b
7c89701f30f225260eb2da66c1dabe5dacbbe245469b2c78c4110cf36f5e76839c1f401c56ba1d7b2bc5c0d7b9a2cf2a
04c6ca0d264144a56ea5492df5ee88e3cc97afb1e3a5dfa9b9f31b025cc19ec3b5057810737b43b0da9c2ea326302430
120603551d130101ff040830060101ff020104300e0603551d0f0101ff040403020106300a06082a8648ce3d04030303
69003066023100b518fe4a790f0a9a50cc2c09260ae94ece3b4240958ed54274d96c445c69cdbabbbce4d04ed627e29c
eb1b30076d9713023100c267dbd4c6c7e1f7d1ef1ea0a9fd444cb606b00ed352b13ce15254cbb429b6c714583a453b3c
54a1da375e663fe2e0963082016c3081f2a00302010202014c300a06082a8648ce3d040303300d310b30090603550403
0c026c32301e170d3234303130313030303030305a170d3335303130313030303030305a300d310b300906035504030c
026c333076301006072a8648ce3d020106052b81040022036200043eac55ce118f1c9a1313770a17f2637a9767e3c577
568d77ed9fa14af856282ec66cc0d933cc146246abba29e9cebc593e3429e6a2cf4066be248e98cf7b48ddb54c991fcd
59fdcb73345f9bb7d76505f11719d6041e16db447d79da0f8e0fa2a326302430120603551d130101ff040830060101ff
020104300e0603551d0f0101ff040403020204300a06082a8648ce3d0403030369003066023100d45b03f5203ba6126a
85367fc7cb9c493757919be9f1166f14a22d86b045c3d3f78d9d16939bf80bf4ef8be24eefa46d023100826c0edb3c45
c7dbf606d2d1d7ff87cd8a34a3574d593d55acf81426eb9cb4c647c74c6929bafe8afc00e7b6bee98abb";
const CRLS: &str = "\
3081db3064020101300a06082a8648ce3d040302300f310d300b06035504030c04726f6f74170d323630313031303030
3030305a170d3330303130313030303030305a30143012020163170d3236303130313030303030305aa00e300c300a06
03551d140403020101300a06082a8648ce3d040302036700306402305991c491a1aeda43eaee65d2a17bc12f4c70b31d
b73930680135863450c9fc43e6b0136f22bd26fe2d90dd814768dffb02304af8479cdc171b21e0ff3f4258b5ca31214f
2fab2cd87ff180b54de83e6e88763609191bdd95c33ac7e31c8eae44aba43081d93062020101300a06082a8648ce3d04
0302300d310b300906035504030c026c31170d3236303130313030303030305a170d3330303130313030303030305a30
143012020163170d3236303130313030303030305aa00e300c300a0603551d140403020101300a06082a8648ce3d0403
02036700306402305357c044df4b1f68b2b75e3b1f461596a211d1bc7dc0fa47f89e33e2eb489a1be50537ce2d97e513
391d5a88c938d80c023053522eea28382de4e74792134040b06f116e7e342e397af9ce229e44888a54744d6b958f6aa7
8e8b88d591fc4508fcd03081db3062020101300a06082a8648ce3d040302300d310b300906035504030c026c32170d32
36303130313030303030305a170d3330303130313030303030305a30143012020163170d323630313031303030303030
5aa00e300c300a0603551d140403020101300a06082a8648ce3d0403020369003066023100c10b3a49105d8d6149f2d2
4c415e769b34bc0bf89b89a460d09f914baafe73239679c812fda486fb022069af55211c68023100ac2c2fdcaf7c4464
5736e9b2c7c33a1c71d865cf16d64193c543edb75a5bf61f215fd5ad85cf67e99d4299b57908c49c3081da3062020101
300a06082a8648ce3d040302300d310b300906035504030c026c33170d3236303130313030303030305a170d33303031
30313030303030305a30143012020163170d3236303130313030303030305aa00e300c300a0603551d14040302010130
0a06082a8648ce3d04030203680030650231009cf760aad149b0d85138eb76d9af71c5faf446774b612b7cf96c504797
9a2e68e95248dd3af1ec4325119aecb24552e10230447db7ef7012cb384b5131a4e023b9785c3c5401d24b07f0f4f35b
0079092f05d613e2eef89601c9cacee5e7be8cdd0f";
