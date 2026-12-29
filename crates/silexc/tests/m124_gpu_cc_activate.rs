#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", target_os = "macos"))]
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    process::Command,
    process::{Output, Stdio},
};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let dir = PathBuf::from(env!("CARGO_BIN_EXE_silexc"))
            .parent()
            .unwrap()
            .join(format!(
                "m124-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
fn run(mut cmd: Command, input: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}
impl Fixture {
    fn openssl(&self, args: &[&str], input: &[u8]) -> Vec<u8> {
        let mut cmd = Command::new("openssl");
        cmd.current_dir(&self.0).args(args);
        let o = run(cmd, input);
        assert!(
            o.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o.stdout
    }
}
type Bytes = Vec<u8>;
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
impl Fixture {
    fn pem(&self, cert: &[u8]) -> Bytes {
        let body = self.openssl(&["base64"], cert);
        [
            b"-----BEGIN CERTIFICATE-----\n".as_slice(),
            &body,
            b"-----END CERTIFICATE-----\n",
        ]
        .concat()
    }
    fn key(&self, name: &str) -> Bytes {
        self.openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:secp384r1",
                "-pkeyopt",
                "ec_param_enc:named_curve",
                "-out",
                name,
            ],
            &[],
        );
        self.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[])
    }
    fn signed(&self, key: &str, tbs: Bytes, sha384: bool) -> Bytes {
        let mut sig = vec![0];
        sig.extend(self.openssl(
            &[
                "dgst",
                if sha384 { "-sha384" } else { "-sha256" },
                "-sign",
                key,
            ],
            &tbs,
        ));
        seq(&[tbs, algo(sha384), der(3, &sig)])
    }
}
fn algo(sha384: bool) -> Bytes {
    seq(&[oid(&[
        42,
        134,
        72,
        206,
        61,
        4,
        3,
        if sha384 { 3 } else { 2 },
    ])])
}

const NAMES: [&str; 5] = ["leaf", "brom", "device", "intermediate", "root"];
const RECORD: &[u8] = &[1, 1, 5, 0, 1, 2, 0, 11, 12, 254, 1, 3, 0, 128, 0, 0];

fn firmware(value: u8) -> Bytes {
    seq(&[
        oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]),
        der(4, &[value; 48]),
    ])
}

impl Fixture {
    fn write(&self, name: &str, b: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), b).unwrap();
    }
    fn certificate(&self, keys: &[Bytes; 5], i: usize, profile: &str, case: &str) -> Bytes {
        let parent = NAMES[(i + 1).min(4)];
        let black = profile == "blackwell";
        let usage = match i {
            0 => [7, 128],
            1 if profile == "h100" => [2, 4],
            1 | 2 if black => [2, 4],
            _ => [1, 6],
        };
        let mut extensions = vec![ext(&[85, 29, 15], true, &der(3, &usage))];
        if i > 0 {
            extensions.push(ext(
                &[85, 29, 19],
                true,
                &seq(&[der(1, &[255]), int(u8::try_from(i - 1).unwrap())]),
            ));
        } else if black {
            let dice = seq(&[
                der(128, b"NVIDIA"),
                der(129, b"GB100"),
                der(130, b"GSP"),
                der(131, &[1]),
                der(166, &[firmware(9), firmware(0)].concat()),
                der(135, &[0, 128]),
            ]);
            extensions.push(ext(&[85, 29, 19], true, &seq(&[])));
            extensions.push(ext(&[103, 129, 5, 5, 4, 1, 1], true, &dice));
        } else {
            extensions.push(ext(
                &[103, 129, 5, 5, 4, 1],
                false,
                &seq(&[int(1), keys[1].clone(), firmware(9)]),
            ));
        }
        let start = if case == "future" {
            der(24, b"20990101000000Z")
        } else {
            der(23, b"200101000000Z")
        };
        let end = if case == "expired" {
            der(23, b"210101000000Z")
        } else {
            der(24, b"21000101000000Z")
        };
        self.signed(
            parent,
            seq(&[
                der(160, &int(2)),
                int(u8::try_from(5 - i).unwrap()),
                algo(true),
                dn(parent),
                seq(&[start, end]),
                dn(NAMES[i]),
                keys[i].clone(),
                der(163, &seq(&extensions)),
            ]),
            true,
        )
    }
    fn crl(&self, edge: usize, revoked: bool, expired: bool) -> Bytes {
        let issuer = NAMES[edge + 1];
        let serial = if revoked {
            u8::try_from(5 - edge).unwrap()
        } else {
            99
        };
        let date = der(23, b"200101000000Z");
        let end = if expired {
            der(23, b"210101000000Z")
        } else {
            der(23, b"490101000000Z")
        };
        self.signed(
            issuer,
            seq(&[
                int(1),
                algo(false),
                dn(issuer),
                date.clone(),
                end,
                seq(&[seq(&[int(serial), date])]),
                der(160, &seq(&[ext(&[85, 29, 20], false, &int(1))])),
            ]),
            false,
        )
    }

    // The mock sends each live nonce through a pipe. Convert the OpenSSL
    // DER signature to the fixed-width SPDM r || s representation.
    fn report(&self, nonce: &[u8; 32], tamper: bool) -> Bytes {
        let mut r = vec![17, 224, 1, 255];
        r.extend(nonce);
        if tamper {
            r[4] ^= 1;
        }
        r.extend([3, 17, 96, 0, 3, 2]);
        r.extend(&RECORD.len().to_le_bytes()[..3]);
        r.extend(RECORD);
        r.extend([8; 32]);
        r.extend([52, 0, 20, 0, 48, 0]);
        r.extend([9; 48]);
        let sig = self.openssl(&["dgst", "-sha384", "-sign", "leaf"], &r);
        let mut pos = 2;
        for _ in 0..2 {
            assert_eq!(sig[pos], 2);
            let end = pos + 2 + usize::from(sig[pos + 1]);
            let scalar = &sig[(pos + 2).max(end.saturating_sub(48))..end];
            r.resize(r.len() + 48 - scalar.len(), 0);
            r.extend(scalar);
            pos = end;
        }
        assert_eq!(pos, sig.len());
        r
    }
    fn scenario(&self, profile: &str, case: &str) {
        eprintln!("{profile} {case}");
        let mut child = Command::new(self.0.join("probe"))
            .current_dir(&self.0)
            .args([profile, case])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut previous = [0; 32];
        loop {
            let mut nonce = [0; 32];
            if output.read(&mut nonce[..1]).unwrap() == 0 {
                break;
            }
            output.read_exact(&mut nonce[1..]).unwrap();
            assert_ne!(nonce, previous);
            previous = nonce;
            let report = self.report(&nonce, case == "nonce");
            let input = child.stdin.as_mut().unwrap();
            input
                .write_all(&u32::try_from(report.len()).unwrap().to_ne_bytes())
                .unwrap();
            input.write_all(&report).unwrap();
        }
        assert!(child.wait().unwrap().success(), "{profile} {case}");
    }
    fn evidence(&self, profile: &str) {
        let keys = NAMES.map(|name| self.key(name));
        let certs = [0, 1, 2, 3, 4].map(|i| self.certificate(&keys, i, profile, ""));
        let mut chain = certs.each_ref().map(|cert| self.pem(cert));
        assert!(chain.concat().len() <= 5120);
        self.write("chain", chain.concat());
        self.write("root.der", &certs[4]);
        self.write(
            "digest",
            self.openssl(&["dgst", "-sha384", "-binary"], RECORD),
        );
        let count = if profile == "hopper" { 4 } else { 2 };
        let crls = [3, 2, 1, 0].map(|i| self.crl(i, false, false));
        self.write("crls", crls[..count].concat());
        self.scenario(profile, "ok");
        if profile == "h100" {
            return;
        }
        for case in ["nonce", "root", "fwid", "digest"] {
            self.scenario(profile, case);
        }
        if profile == "blackwell" {
            for case in [
                "mask",
                "trailing",
                "indefinite",
                "nonminimal",
                "tag",
                "single",
                "truncated",
                "black-limit",
            ] {
                self.scenario(profile, case);
            }
        } else {
            for case in CASES {
                self.scenario(profile, case);
            }
            self.write("crls", crls[1..].concat());
            self.scenario(profile, "no-root");
        }
        for idx in 0..count {
            let mut revoked = crls.clone();
            revoked[idx] = self.crl(3 - idx, true, false);
            self.write("crls", revoked[..count].concat());
            self.scenario(profile, &format!("revoked-{}", 3 - idx));
        }
        let mut expired = crls.clone();
        expired[0] = self.crl(3, false, true);
        self.write("crls", expired[..count].concat());
        self.scenario(profile, "expired-crl");
        self.write("crls", crls[..count].concat());
        for case in ["expired", "future"] {
            chain[0] = self.pem(&self.certificate(&keys, 0, profile, case));
            self.write("chain", chain.concat());
            self.scenario(profile, case);
        }
    }
    fn cc(&self) -> Command {
        let mut cmd = Command::new("cc");
        cmd.current_dir(&self.0)
            .args([
                "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-I.", "-I",
            ])
            .arg(repo().join("include"))
            .arg("-I")
            .arg(repo().join("runtime"))
            .arg("-I")
            .arg(repo().join("crates/silexc/src"));
        cmd
    }
    fn build(&self, mode: &str, limit: u32) -> Command {
        self.write(
            "silex_gpu_cc_verifier.sx",
            include_str!("../../../runtime/silex_gpu_cc_verifier.sx"),
        );
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        cmd.current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "")
            .args([
                "build",
                "silex_gpu_cc_verifier.sx",
                mode,
                "--emit=obj,header",
                "--no-cache",
            ])
            .arg(format!("--max-stack-bytes={limit}"));
        cmd
    }
    fn mocks(&self) {
        let shared = if cfg!(target_os = "macos") {
            "-dynamiclib"
        } else {
            "-shared"
        };
        for (name, src, pinned) in [("cuda", CUDA, CUDA_SYMBOLS), ("nvml", NVML, NVML_SYMBOLS)] {
            self.write(&format!("{name}.c"), src);
            let lib = self.0.join(format!("lib{name}.so"));
            check(
                self.cc()
                    .args([shared, "-fPIC"])
                    .arg(format!("{name}.c"))
                    .arg("-o")
                    .arg(&lib),
            );
            let symbols = Command::new("nm").arg("-g").arg(lib).output().unwrap();
            assert!(symbols.status.success());
            let output = String::from_utf8(symbols.stdout).unwrap();
            let mut actual: Vec<_> = output
                .lines()
                .filter(|l| l.contains(" T "))
                .map(|l| l.split_whitespace().last().unwrap().trim_start_matches('_'))
                .filter(|s| s.starts_with("cu") || s.starts_with("nvml"))
                .collect();
            actual.sort_unstable();
            let mut expected: Vec<_> = pinned.split_whitespace().collect();
            expected.sort_unstable();
            assert_eq!(actual, expected);
        }
    }
    fn link(&self, enabled: bool) {
        let mut cc = self.cc();
        for (name, lib) in [("CUDA_DRIVER", "cuda"), ("NVML", "nvml")] {
            let path = self.0.join(format!("lib{lib}.so"));
            cc.arg(format!(r#"-DSILEX_{name}_PATH="{}""#, path.display()));
        }
        if enabled {
            cc.args([
                "-DSILEX_GPU_CUDA_ENABLE_CONFIDENTIAL_COMPUTE",
                "silex_gpu_cc_verifier.o",
            ]);
        }
        self.write("probe.c", HARNESS);
        check(
            cc.arg(repo().join("runtime/silex_gpu_rt_cuda.c"))
                .args(["probe.c", "-ldl", "-o", "probe"]),
        );
    }
}
fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn check(c: &mut Command) {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{c:?} {o:?}");
}

#[test]
fn stack_budget() {
    let f = Fixture::new();
    for mode in ["--dev", "--release"] {
        let o = f.build(mode, 1).output().unwrap();
        assert!(
            !o.status.success()
                && String::from_utf8_lossy(&o.stderr).contains("E0606_STACK_BUDGET_EXCEEDED"),
            "{o:?}"
        );
    }
}
#[test]
fn activation() {
    let f = Fixture::new();
    assert!(f.openssl(&["version"], &[]).starts_with(b"OpenSSL 3."));
    f.mocks();
    f.link(false);
    f.scenario("hopper", "default");
    for mode in ["--dev", "--release"] {
        check(&mut f.build(mode, 73728));
        f.link(true);
        for profile in ["hopper", "h100", "blackwell"] {
            f.evidence(profile);
        }
    }
}

#[test]
fn unsupported_backends() {
    let f = Fixture::new();
    for source in ["sim.c", "silex_gpu_rt_vk.c"] {
        f.write("stub.c", format!("#include \"{source}\"\n{STUB}"));
        check(f.cc().args([
            r#"-DSILEX_VULKAN_LOADER_PATH="/mock""#,
            "stub.c",
            "-ldl",
            "-o",
            "stub",
        ]));
        check(&mut Command::new(f.0.join("stub")));
    }
}
const STUB: &str = r"
#include <assert.h>
int main(void) {
    silex_gpu_session_t s={0};
    silex_gpu_cc_policy_t p={0};
    assert(silex_gpu_session_activate_confidential(s,NULL)==12);
    assert(!silex_gpu_rt_init(2));
    assert(silex_gpu_session_activate_confidential(s,NULL)==10);
    assert(silex_gpu_session_activate_confidential(s,&p)==3);
    s.id=reserve(Session,0);
    s.generation=resources[s.id].generation;
    assert(silex_gpu_session_activate_confidential(s,&p)==16);
    resources[s.id].poisoned=true;
    assert(silex_gpu_session_activate_confidential(s,&p)==18);
}
";
const CUDA_SYMBOLS:&str="cuInit cuDeviceGetCount cuDeviceGet cuDeviceGetPCIBusId cuDeviceGetUuid
cuCtxCreate_v2 cuCtxPopCurrent_v2 cuCtxPushCurrent_v2 cuCtxDestroy_v2 cuCtxSynchronize
cuStreamCreate cuStreamDestroy_v2 cuStreamSynchronize cuMemAlloc_v2 cuMemFree_v2 cuMemsetD8Async
cuMemcpyHtoD_v2 cuMemcpyDtoH_v2 cuModuleLoadDataEx cuModuleUnload cuModuleGetFunction cuLaunchKernel";
const NVML_SYMBOLS:&str="nvmlInit_v2 nvmlShutdown nvmlSystemGetConfComputeState
nvmlSystemGetConfComputeGpusReadyState nvmlDeviceGetUUID nvmlDeviceGetHandleByPciBusId_v2
nvmlDeviceGetMigMode nvmlDeviceGetConfComputeGpuAttestationReport nvmlDeviceGetConfComputeGpuCertificate";

const CUDA: &str = r#"
#include <assert.h>
#include <string.h>
typedef unsigned long long Ptr;
const char *fault="";
#define IS(x) (!strcmp(fault,x))
int creates, destroys, copies, frees, wipes, launches, post;
static int contexts[8], stream, module, kernel;
static void *current;
static unsigned char data[8];
int cuInit(unsigned flags){return flags!=0;}
int cuDeviceGetCount(int *n){*n=1;return 0;}
int cuDeviceGet(int *d,int i){*d=42;return i;}
int cuDeviceGetPCIBusId(char *p,int n,int d){
    assert(n==32 && d==42);
    strcpy(p,post && (IS("swap")||IS("pci")||IS("destroy"))?"0000:66:00.0":"0000:65:00.0");
    return (post?IS("post-pci"):IS("pre-pci"))?700:0;
}
typedef struct {char bytes[16];} CUuuid;
int cuDeviceGetUuid(CUuuid *u,int d){
    assert(d==42);
    memset(u->bytes,post && (IS("swap")||IS("uuid"))?0x22:0x11,16);
    return (post?IS("post-uuid"):IS("pre-uuid"))?700:0;
}
int cuCtxCreate_v2(void **p,unsigned flags,int d){
    assert(!flags && d==42);
    ++creates;
    if(IS("create"))return 700;
    if(IS("retry"))return 2;
    *p=current=&contexts[creates];post=1;return 0;
}
int cuCtxPopCurrent_v2(void **p){*p=IS("wrong-pop")?NULL:current;current=NULL;return IS("pop");}
int cuCtxPushCurrent_v2(void *p){current=p;return !p;}
int cuCtxDestroy_v2(void *p){assert(p);++destroys;return IS("destroy");}
int cuCtxSynchronize(void){return IS("sync") && wipes>1;}
int cuStreamCreate(void **p,unsigned f){*p=&stream;return f!=0;}
int cuStreamDestroy_v2(void *p){return p!=&stream;}
int cuStreamSynchronize(void *p){return p!=&stream;}
int cuMemAlloc_v2(Ptr *p,size_t n){*p=4096;return n!=8;}
int cuMemFree_v2(Ptr p){assert(p==4096 && !memcmp(data,(unsigned char[8]){0},8));++frees;return 0;}
int cuMemsetD8Async(Ptr p,unsigned char v,size_t n,void *s){
    assert(p==4096 && !v && n==8 && (!s||s==&stream));++wipes;
    if(IS("free")||IS("close"))return 1;
    memset(data,0,8);return 0;
}
int cuMemcpyHtoD_v2(Ptr p,const void *h,size_t n){++copies;assert(p==4096 && n==8);memcpy(data,h,n);return 0;}
int cuMemcpyDtoH_v2(void *h,Ptr p,size_t n){++copies;assert(p==4096 && n==8);memcpy(h,data,n);return 0;}
int cuModuleLoadDataEx(void **m,const void *p,unsigned n,int *opts,void **vals){
    assert(p && !n && !opts && !vals);*m=&module;return 0;
}
int cuModuleUnload(void *m){return m!=&module;}
int cuModuleGetFunction(void **k,void *m,const char *name){
    assert(m==&module && !strcmp(name,"k"));*k=&kernel;return 0;
}
int cuLaunchKernel(void *k,unsigned x,unsigned y,unsigned z,unsigned a,unsigned b,unsigned c,
                   unsigned shared,void *s,void **params,void **extra){
    assert(k==&kernel && x==1 && y==1 && z==1 && a==1 && b==1 && c==1 && !shared && s==&stream && !extra);
    Ptr ptr,count;memcpy(&ptr,params[0],8);memcpy(&count,params[1],8);
    assert(ptr==4096 && count==1);++launches;data[0]++;return 0;
}
"#;

const NVML: &str = r#"
#include <assert.h>
#include <string.h>
#include <stdio.h>
const char *fault="";
#define IS(x) (!strcmp(fault,x))
static int device, other;
int checks,reports;
void (*on_ready)(void);
int nvmlInit_v2(void){return 0;}
int nvmlShutdown(void){return 0;}
int nvmlSystemGetConfComputeState(unsigned *s){
    s[0]=IS("environment")?1:2;s[1]=!IS("disabled");s[2]=IS("tools");return 0;
}
int nvmlSystemGetConfComputeGpusReadyState(unsigned *r){
    if(on_ready)on_ready();
    ++checks;*r=!(IS("ready")||(checks==2 && IS("post-ready")));return IS("ready-error");
}
int nvmlDeviceGetHandleByPciBusId_v2(const char *pci,void **d){
    assert(!strcmp(pci,"0000:65:00.0")||!strcmp(pci,"0000:66:00.0"));
    *d=IS("handle")?&other:&device;return 0;
}
int nvmlDeviceGetMigMode(void *d,unsigned *a,unsigned *b){
    assert(d==&device);*a=IS("mig");*b=IS("pending");return 0;
}
int nvmlDeviceGetUUID(void *d,char *p,unsigned n){
    assert(d==&device && n==48);
    strcpy(p,IS("mismatch")||(checks==2 && (IS("swap")||IS("uuid")))?
           "GPU-22222222-2222-2222-2222-222222222222":"GPU-11111111-1111-1111-1111-111111111111");
    if(IS("separator"))p[12]='1';
    if(IS("hex"))p[10]='g';
    if(IS("termination"))p[40]='1';
    return 0;
}
int nvmlDeviceGetConfComputeGpuAttestationReport(void *d,unsigned char *r){
    assert(d==&device);++reports;
    assert(fwrite(r+12,1,32,stdout)==32 && fflush(stdout)==0);
    unsigned n;
    assert(fread(&n,4,1,stdin)==1 && n<=8192 && fread(r+44,1,n,stdin)==n);
    if(IS("oversize"))n=8193;
    memcpy(r+4,&n,4);return IS("report")?7:0;
}
int nvmlDeviceGetConfComputeGpuCertificate(void *d,unsigned char *c){
    assert(d==&device);
    FILE *f=fopen("chain","rb");assert(f);
    unsigned n=(unsigned)fread(c+4104,1,5120,f);assert(n && fgetc(f)==EOF);fclose(f);
    if(IS("empty"))n=0;
    memcpy(c+4,&n,4);return IS("cert")?7:0;
}
"#;
const CASES: &[&str] = &[
    "snapshot",
    "flags",
    "pad",
    "zero",
    "maximum",
    "profile",
    "mask",
    "high",
    "null-root",
    "null-crls",
    "root-limit",
    "crl-limit",
    "root-empty",
    "crls-empty",
    "root-wrap",
    "crls-wrap",
    "floor",
    "environment",
    "disabled",
    "tools",
    "ready",
    "ready-error",
    "mig",
    "pending",
    "handle",
    "mismatch",
    "separator",
    "hex",
    "termination",
    "swap",
    "pci",
    "uuid",
    "post-ready",
    "report",
    "cert",
    "oversize",
    "empty",
    "pre-pci",
    "pre-uuid",
    "post-pci",
    "post-uuid",
    "create",
    "retry",
    "pop",
    "wrong-pop",
    "destroy",
    "free",
    "close",
    "sync",
    "foreign",
    "ordinary",
];

const HARNESS: &str = r#"
#include "silex_gpu_rt.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
#define IS(x) (!strcmp(test,x))
#define OK(expr) assert((expr)==0)
#define BLOCK(expr) assert((expr)==16)
#define GET(lib,name) int *name=dlsym(lib,#name);assert(name)
#define ACT(s) silex_gpu_session_activate_confidential(s,&p)
#define COPY(dir,prot) silex_gpu_transfer(s,t,b,0,host,8,8,dir,prot,&done)
static size_t load(const char *name,unsigned char *p,size_t size){
    FILE *f=fopen(name,"rb");assert(f);
    size_t n=fread(p,1,size,f);assert(n && fgetc(f)==EOF);fclose(f);return n;
}
// Change the caller's storage after the snapshot, before evidence collection.
static silex_gpu_cc_policy_t *caller;
static unsigned char root[4096],crls[262144];
static void mutate(void){
    memset(caller,0,sizeof(*caller));
    memset(root,0,sizeof root);
    memset(crls,0,sizeof crls);
}
int main(int argc,char **argv){
    assert(argc==3);
    const char *test=argv[2];
    int black=!strcmp(argv[1],"blackwell");
    silex_gpu_session_t s={0},other={0};
    silex_gpu_stream_t t={0};
    silex_gpu_buffer_t b={0};
    silex_gpu_module_t m={0};
    silex_gpu_kernel_t k={0};
    unsigned char host[8]={42};
    uint64_t done=0;
    silex_gpu_cc_policy_t p={.profile=black?2:1,.min_utc_secs=1,
        .required_edge_mask=black?0:!strcmp(argv[1],"h100")?12:15};
    assert(silex_gpu_session_activate_confidential(s,NULL)==12);
    OK(silex_gpu_rt_init(2));
    assert(silex_gpu_session_activate_confidential(s,NULL)==10);
    assert(ACT(s)==3);
    OK(silex_gpu_session_open(0,!IS("ordinary"),0,&s));
    if(IS("default")){BLOCK(ACT(s));return 0;}
    void *cuda=dlopen(SILEX_CUDA_DRIVER_PATH,RTLD_NOW);
    void *nvml=dlopen(SILEX_NVML_PATH,RTLD_NOW);
    assert(cuda && nvml);
    GET(cuda,creates);GET(cuda,destroys);GET(cuda,copies);GET(cuda,wipes);GET(cuda,frees);
    GET(cuda,launches);GET(cuda,post);GET(nvml,checks);GET(nvml,reports);
    const char **cf=dlsym(cuda,"fault"),**nf=dlsym(nvml,"fault");
    assert(cf && nf);
    if(IS("ordinary")){
        assert(ACT(s)==7);
        OK(silex_gpu_stream_create(s,&t));OK(silex_gpu_buffer_alloc(s,8,0,&b));
        assert(COPY(1,1)==7 && !*copies);OK(COPY(2,1));OK(silex_gpu_session_close(s));return 0;
    }
    BLOCK(silex_gpu_buffer_alloc(s,8,1,&b));
    BLOCK(silex_gpu_buffer_free(s,b));
    BLOCK(COPY(1,1));BLOCK(COPY(2,1));
    BLOCK(silex_gpu_buffer_wipe(s,t,b));
    BLOCK(silex_gpu_stream_create(s,&t));
    BLOCK(silex_gpu_stream_destroy(s,t));
    BLOCK(silex_gpu_stream_sync(s,t));
    BLOCK(silex_gpu_module_load(s,1,host,8,&m));
    BLOCK(silex_gpu_module_unload(s,m));
    BLOCK(silex_gpu_kernel_get(s,m,"k",1,&k));
    BLOCK(silex_gpu_launch(s,t,k,NULL,NULL,0));
    assert(!*creates && !*copies && !*reports);
    if(IS("snapshot")){
        void (**hook)(void)=dlsym(nvml,"on_ready");assert(hook);
        caller=&p;*hook=mutate;
    }
    p.trusted_root_der=root;p.trusted_root_len=load("root.der",root,sizeof root);
    p.edge_crls_der=crls;p.edge_crls_len=load("crls",crls,sizeof crls);
    memset(p.expected_fwid,9,48);
    assert(load("digest",p.expected_measurement_record_sha384,48)==48);
    if(IS("flags"))p.flags=1;
    if(IS("pad"))p._pad[6]=1;
    if(IS("zero"))p.min_utc_secs=0;
    if(IS("maximum"))p.min_utc_secs=253402300800ULL;
    if(IS("profile"))p.profile=3;
    if(IS("mask"))p.required_edge_mask=black?1:0;
    if(IS("high"))p.required_edge_mask=16;
    if(IS("null-root"))p.trusted_root_der=NULL;
    if(IS("null-crls"))p.edge_crls_der=NULL;
    if(IS("root-limit"))p.trusted_root_len=4097;
    if(IS("crl-limit"))p.edge_crls_len=262145;
    if(IS("black-limit"))p.edge_crls_len=131073;
    if(IS("root-empty"))p.trusted_root_len=0;
    if(IS("crls-empty"))p.edge_crls_len=0;
    if(IS("root-wrap"))p.trusted_root_der=(void *)(UINTPTR_MAX-1);
    if(IS("crls-wrap"))p.edge_crls_der=(void *)(UINTPTR_MAX-1);
    if(IS("flags")||IS("pad")||IS("zero")||IS("maximum")||IS("profile")||IS("mask")||IS("high")||
       IS("null-root")||IS("null-crls")||IS("root-limit")||IS("crl-limit")||IS("black-limit")||
       IS("root-empty")||IS("crls-empty")||IS("root-wrap")||IS("crls-wrap")){
        assert(ACT(s)==10 && !*checks && !*creates);return 0;
    }
    if(IS("floor"))p.min_utc_secs=253402300799ULL;
    if(IS("no-root"))p.required_edge_mask=7;
    if(IS("fwid"))p.expected_fwid[47]^=1;
    if(IS("digest"))p.expected_measurement_record_sha384[47]^=1;
    if(IS("root"))root[p.trusted_root_len-1]^=1;
    if(IS("tag"))crls[0]=0x31;
    if(IS("trailing"))p.edge_crls_len++;
    if(IS("truncated"))p.edge_crls_len--;
    if(IS("indefinite"))crls[1]=0x80;
    if(IS("single")){assert(crls[1]==129);p.edge_crls_len=3+crls[2];}
    if(IS("nonminimal")){
        assert(crls[1]==129);memmove(crls+3,crls+2,p.edge_crls_len-2);
        crls[1]=130;crls[2]=0;p.edge_crls_len++;
    }
    int fatal=IS("pre-pci")||IS("pre-uuid")||IS("post-pci")||IS("post-uuid")||
              IS("create")||IS("pop")||IS("wrong-pop")||IS("destroy");
    if(fatal || IS("foreign")){
        OK(silex_gpu_session_open(0,1,0,&other));OK(ACT(other));
        OK(silex_gpu_stream_create(other,&t));OK(silex_gpu_buffer_alloc(other,8,1,&b));
        OK(silex_gpu_transfer(other,t,b,0,host,8,8,1,1,&done));
        *post=*checks=0;
    }
    int wipe_fault=IS("free")||IS("close")||IS("sync");
    if(!wipe_fault)*cf=*nf=test;
    int status=ACT(s);
    if(fatal){
        assert(status==17 && *destroys==(IS("post-pci")||IS("post-uuid")||IS("destroy")));
        assert(silex_gpu_stream_sync(other,t)==18 && ACT(s)==18);
        *cf=*nf="";
        OK(silex_gpu_session_close(other));assert(*wipes==2 && *frees==1);
        OK(silex_gpu_session_close(s));silex_gpu_rt_shutdown();OK(silex_gpu_rt_init(2));
        assert(silex_gpu_session_open(0,1,0,&other)==18);return 0;
    }
    if(IS("foreign")){
        OK(status);assert(silex_gpu_buffer_free(s,b)==5);
        OK(silex_gpu_session_close(s));OK(silex_gpu_session_close(other));return 0;
    }
    if(!IS("ok") && !IS("snapshot") && !wipe_fault){
        int fault=IS("report")||IS("cert")||IS("ready-error")||IS("oversize")||IS("empty")||IS("retry");
        int changed=IS("swap")||IS("pci")||IS("uuid")||IS("post-ready");
        assert(status==(fault?17:16) && *destroys==changed && *creates==(changed||IS("retry")));
        BLOCK(silex_gpu_stream_create(s,&t));
        if(IS("retry")){
            *cf=*nf="";
            OK(ACT(s));assert(*creates==2 && *reports==2);
            OK(silex_gpu_stream_create(s,&t));
        }
        OK(silex_gpu_session_close(s));return 0;
    }
    if(IS("snapshot"))assert(!p.profile && !root[0] && !crls[0]);
    OK(status);assert(ACT(s)==10 && *creates==1 && *checks==2 && *reports==1);
    OK(silex_gpu_stream_create(s,&t));
    assert(silex_gpu_buffer_alloc(s,8,0,&b)==7);
    OK(silex_gpu_buffer_alloc(s,8,1,&b));
    assert(COPY(1,0)==7 && COPY(2,0)==7 && !*copies);
    OK(COPY(1,1));assert(done==8);
    if(wipe_fault){
        *cf=test;
        assert((IS("close")?silex_gpu_session_close(s):silex_gpu_buffer_free(s,b))==17);
        assert(!*frees && *wipes==2 && silex_gpu_stream_sync(s,t)==18);
        assert(silex_gpu_session_open(0,1,0,&other)==18);OK(silex_gpu_session_close(s));assert(!*frees);return 0;
    }
    const uint8_t ptx[]=".version 8.0\n.target sm_80\n// silex.abi.v2 k block=0:64:0 rw8\n"
                        ".visible .entry k(.param .u64 arg0, .param .u64 arg1){ret;}\n";
    OK(silex_gpu_module_load(s,1,ptx,sizeof ptx-1,&m));
    OK(silex_gpu_kernel_get(s,m,"k",1,&k));
    silex_gpu_launch_desc_t d={1,1,1,1,1,1,0,0};
    silex_gpu_arg_t a={.kind=2,.protection=1,.buffer=b,.elem_count=1,.elem_bytes=8};
    OK(silex_gpu_launch(s,t,k,&d,&a,1));OK(silex_gpu_stream_sync(s,t));
    OK(COPY(2,1));assert(done==8 && host[0]==43 && *copies==2 && *launches==1);
    OK(silex_gpu_buffer_wipe(s,t,b));OK(silex_gpu_buffer_free(s,b));
    OK(silex_gpu_session_close(s));assert(*wipes==3 && *frees==1 && *destroys==1);
    assert(ACT(s)==4);silex_gpu_rt_shutdown();
}
"#;
