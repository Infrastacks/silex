// Shared TDX Quote v5 fixtures and policy matrix for the M133, M135 and M138 suites.
use std::{fs, path::PathBuf, process::Command};

const MODES: [&str; 2] = ["--dev", "--release"];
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
                "m133-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn compile(&self, mode: &str, src: &str, limit: usize) -> (bool, String) {
        fs::write(self.0.join("m.sx"), src).unwrap();
        let exe = limit != 0;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        cmd.current_dir(&self.0).env("SILEX_CACHE_DIR", "").args([
            "build",
            "m.sx",
            mode,
            "--diag=json",
            "--no-cache",
        ]);
        if exe {
            cmd.arg("--emit=exe")
                .arg(format!("--max-stack-bytes={limit}"));
        } else {
            cmd.arg("--emit=obj");
        }
        let out = cmd.output().unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), msg)
    }
    fn build(&self, mode: &str, src: &str, limit: usize) {
        let (success, msg) = self.compile(mode, src, limit);
        assert!(success, "{mode} {msg}");
        if limit != 0 {
            assert!(msg.contains(r#""host_stack":[{"entry":"main""#));
            assert!(!msg.contains("unbounded") && !msg.contains(r#""frame_bytes":null"#));
            let stack = msg
                .split_once(r#""max_call_chain_bytes":"#)
                .unwrap()
                .1
                .split([',', '}'])
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            eprintln!("{mode} {limit} limit, {stack} bytes");
            assert!(stack > 0 && stack <= limit, "{msg}");
        }
    }
}
fn check_pcs_identity_is_sealed() {
    let f = Fixture::new();
    let forge = "module m import std.tee {VerifiedTdxPcsIdentityV5}; fn forge()->VerifiedTdxPcsIdentityV5{VerifiedTdxPcsIdentityV5{seal:0u8}}";
    for mode in MODES {
        let (success, msg) = f.compile(mode, forge, 0);
        assert!(
            !success && msg.contains("E0308_PRIVATE_FIELD"),
            "{mode} {msg}"
        );
    }
}
fn check_stack() {
    let f = Fixture::new();
    for mode in MODES {
        for (name, args, limit) in [
            (
                "verify_tdx_quote_v5_with_pcs",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0]",
                98304,
            ),
            (
                "verify_tdx_quote_v4_with_pcs",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48]",
                81472,
            ),
        ] {
            let src = format!(
                "module m\nimport std.tee {{{name}}}\nfn main(sink root:RootCap)->i32{{let b=[0u8;64]; match {name}({args}){{Option::None=>0i32,Option::Some(id)=>1i32}}}}"
            );
            f.build(mode, &src, limit);
        }
    }
}

use tee_abi_ref::*;

fn check_freestanding() {
    let f = Fixture::new();
    fs::write(
        f.0.join("m.sx"),
        r#"module m
import core.tee {parse_tdx_quote_v5}
export "C" fn parse(let raw:Slice[u8])->usize {
 match parse_tdx_quote_v5(raw){Option::None=>0usize,Option::Some(q)=>q.signed_len}
}"#,
    )
    .unwrap();
    for mode in MODES {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        cmd.current_dir(&f.0).env("SILEX_CACHE_DIR", "").args([
            "build",
            "m.sx",
            "--emit=obj",
            "--no-cache",
            mode,
        ]);
        // E0604 restricts freestanding code generation to the release backend.
        // Clang 18 on Linux spills 16,536 B in parse_tdx_quote_v5 vs <=16,384 B on Apple Clang.
        if mode == "--release" {
            cmd.args([
                "--freestanding",
                "--target=x86_64-unknown-none-elf",
                "--max-stack-bytes=17408",
            ]);
        }
        let output = cmd.output().unwrap();
        assert!(output.status.success(), "{mode} {output:?}");
    }
}

// 0 is rejection, 1 is acceptance, 2 is acceptance with incorrect fields.
const PROBE: &str = r#"module m
import core.tee {parse_tdx_quote_v5,TDX_QUOTE_BODY_TD10,TDX_QUOTE_BODY_TD15}
import std.tls {TlsWireBuf}
import std.tee {verify_tdx_quote_v4_with_pcs,verify_tdx_quote_v5_with_pcs,verified_tdx_v5_body_type,verified_tdx_v5_mrservicetd,
 verified_tdx_v5_tee_tcb_svn_2,verified_tdx_v5_qe_mrsigner,verified_tdx_v5_qe_isvsvn,verified_tdx_v5_mrtd,
 verified_tdx_v5_report_data,verified_tdx_v5_tee_tcb_svn,verified_tdx_v5_mrseam,verified_tdx_v5_mrsignerseam,
 verified_tdx_v5_td_attributes,verified_tdx_v5_seam_attributes,verified_tdx_v5_xfam,verified_tdx_v5_mrconfigid,
 verified_tdx_v5_mrowner,verified_tdx_v5_mrownerconfig,verified_tdx_v5_rtmr0,verified_tdx_v5_rtmr1,
 verified_tdx_v5_rtmr2,verified_tdx_v5_rtmr3,verified_tdx_v5_tcb_eval_data_number,verified_tdx_v5_qe_eval_data_number}
fn extensions(copy kind:u16,let current:Option[[u8;16]],let service:Option[[u8;48]],let raw:Slice[u8])->bool {
 let td15=kind==TDX_QUOTE_BODY_TD15;
 let a=match current {Option::None=>!td15,Option::Some(v)=>td15 && ct_eq_bytes(v[..],raw[638..654])==1u8};
 let b=match service {Option::None=>!td15,Option::Some(v)=>td15 && ct_eq_bytes(v[..],raw[654..702])==1u8};
 a && b && kind==(raw[48] as u16)
}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let leaf:Slice[u8],let ca:Slice[u8],let tcb:Slice[u8],let qe:Slice[u8],let expected:Slice[u8])->u32 {
 if size_of[TlsWireBuf]() != 108808usize {return 3u32;}
 if op==2u32 {
  return match parse_tdx_quote_v5(raw){
   Option::None=>0u32,
   Option::Some(q)=>{
    let valid=(q.body_type==TDX_QUOTE_BODY_TD10 && q.signed_len==638usize) || (q.body_type==TDX_QUOTE_BODY_TD15 && q.signed_len==702usize);
    if valid && extensions(q.body_type,q.tee_tcb_svn_2,q.mrservicetd,raw) && ct_eq_bytes(q.base.tee_tcb_svn[..],raw[54..70])==1u8 {1u32}else{2u32}
   }
  };
 }
 let data=[8u8;64];
 let measurement=[9u8;48];
 if op==3u32 {
  return match verify_tdx_quote_v4_with_pcs(raw,root,crl,ca,leaf,tcb,qe,1800000000u64,10u32,data[..],measurement[..]){
   Option::None=>0u32,Option::Some(id)=>1u32
  };
 }
 let signer=[7u8;32];
 match verify_tdx_quote_v5_with_pcs(raw,root,crl,ca,leaf,tcb,qe,1800000000u64,10u32,data[..],measurement[..],op==1u32,expected){
  Option::None=>0u32,
  Option::Some(id)=>{
   let td15=verified_tdx_v5_body_type(id)==TDX_QUOTE_BODY_TD15;
   let current=if td15 {raw[639]}else{raw[55]};
   let updated=td15 && (raw[638]!=raw[54] || current!=raw[55]);
   if id.launch_tdx_module_version()!=raw[55] || id.current_tdx_module_version()!=current || id.tdx_module_updated()!=updated {return 2u32;}
   if !extensions(verified_tdx_v5_body_type(id),verified_tdx_v5_tee_tcb_svn_2(id),verified_tdx_v5_mrservicetd(id),raw){return 2u32;}
   let s=verified_tdx_v5_qe_mrsigner(id);
   let m=verified_tdx_v5_mrtd(id);
   let r=verified_tdx_v5_report_data(id);
   let t=verified_tdx_v5_tee_tcb_svn(id);
   let a=verified_tdx_v5_mrseam(id);
   let b=verified_tdx_v5_mrsignerseam(id);
   let c=verified_tdx_v5_mrconfigid(id);
   let d=verified_tdx_v5_mrowner(id);
   let e=verified_tdx_v5_mrownerconfig(id);
   let f=verified_tdx_v5_rtmr0(id);
   let g=verified_tdx_v5_rtmr1(id);
   let h=verified_tdx_v5_rtmr2(id);
   let j=verified_tdx_v5_rtmr3(id);
   if verified_tdx_v5_tcb_eval_data_number(id)==12u32 && verified_tdx_v5_qe_eval_data_number(id)==11u32 && verified_tdx_v5_qe_isvsvn(id)==6u16 && ct_eq_bytes(s[..],signer[..])==1u8 && ct_eq_bytes(m[..],measurement[..])==1u8 && ct_eq_bytes(r[..],data[..])==1u8 && ct_eq_bytes(t[..],raw[54..70])==1u8 && ct_eq_bytes(a[..],raw[70..118])==1u8 &&
   ct_eq_bytes(b[..],raw[118..166])==1u8 &&
   ct_eq_bytes(c[..],raw[238..286])==1u8 &&
   ct_eq_bytes(d[..],raw[286..334])==1u8 &&
   ct_eq_bytes(e[..],raw[334..382])==1u8 &&
   ct_eq_bytes(f[..],raw[382..430])==1u8 &&
   ct_eq_bytes(g[..],raw[430..478])==1u8 &&
   ct_eq_bytes(h[..],raw[478..526])==1u8 &&
   ct_eq_bytes(j[..],raw[526..574])==1u8 && verified_tdx_v5_td_attributes(id)==256u64 && verified_tdx_v5_seam_attributes(id)==0u64 && verified_tdx_v5_xfam(id)==3u64 {1u32}else{2u32}
  }
 }
}"#;
const DRIVER: &str = r"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
extern uint32_t probe(uint32_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
int main(int argc,char **argv){
 static uint8_t data[8][65537];
 size_t n[8];
 if(argc!=10)return 3;
 for(int i=0;i<8;i++){
  n[i]=atoi(argv[i+2]);
  if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
 }
 return probe(atoi(argv[1]),data[0],n[0],data[1],n[1],data[2],n[2],data[3],n[3],data[4],n[4],data[5],n[5],data[6],n[6],data[7],n[7]);
}";
use std::{
    io::Write,
    process::{Output, Stdio},
};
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
        // The macOS system tool is LibreSSL. Use OpenSSL 3 if Homebrew has it.
        let brew = std::path::Path::new("/opt/homebrew/opt/openssl@3/bin");
        if cfg!(target_os = "macos") && brew.is_dir() {
            let path = std::env::var("PATH").unwrap_or_default();
            cmd.env("PATH", format!("{}:{path}", brew.display()));
        }
        cmd.current_dir(&self.0).args(args);
        let o = run(cmd, input);
        assert!(
            o.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o.stdout
    }
    fn probes(&self) {
        fs::write(self.0.join("driver.c"), DRIVER).unwrap();
        for mode in MODES {
            self.build(mode, PROBE, 0);
            assert!(
                Command::new("cc")
                    .current_dir(&self.0)
                    .args(["driver.c", "m.o", "-o", &format!("probe{mode}")])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    fn check(&self, label: &str, op: u8, parts: [&[u8]; 8], ok: bool) {
        for mode in MODES {
            let mut cmd = Command::new(self.0.join(format!("probe{mode}")));
            cmd.arg(op.to_string())
                .args(parts.map(|p| p.len().to_string()));
            let o = run(cmd, &parts.concat());
            assert_eq!(
                o.status.code(),
                Some(i32::from(ok)),
                "{mode} {label} op={op} {} {}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
            );
        }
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
fn algo() -> Bytes {
    seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])])
}
fn ca_ext(path: u8) -> Vec<Bytes> {
    vec![
        ext(&[85, 29, 19], true, &seq(&[der(1, &[255]), int(path)])),
        ext(&[85, 29, 15], true, &der(3, &[1, 6])),
    ]
}
impl Fixture {
    fn key(&self, name: &str) -> Bytes {
        self.openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-out",
                name,
            ],
            &[],
        );
        self.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[])
    }
    fn sign(&self, key: &str, msg: &[u8]) -> Bytes {
        self.openssl(&["dgst", "-sha256", "-sign", key], msg)
    }
    fn signed(&self, key: &str, tbs: Bytes, alg: Bytes) -> Bytes {
        let mut sig = vec![0];
        sig.extend(self.sign(key, &tbs));
        seq(&[tbs, alg, der(3, &sig)])
    }
    fn cert(
        &self,
        issuer: &str,
        subject: &str,
        key: &[u8],
        number: Bytes,
        extensions: &[Bytes],
    ) -> Bytes {
        let tbs = Self::cert_tbs(
            issuer,
            dn(subject),
            key,
            number,
            extensions,
            b"340101000000Z",
        );
        self.signed(issuer, tbs, algo())
    }
    fn cert_tbs(
        issuer: &str,
        subject: Bytes,
        key: &[u8],
        number: Bytes,
        extensions: &[Bytes],
        until: &[u8],
    ) -> Bytes {
        let alg = algo();
        let validity = seq(&[der(23, b"240101000000Z"), der(23, until)]);
        seq(&[
            der(160, &int(2)),
            number,
            alg,
            dn(issuer),
            validity,
            subject,
            key.to_vec(),
            der(163, &seq(extensions)),
        ])
    }
    fn crl(&self, issuer: &str, number: Bytes) -> Bytes {
        let extensions = [ext(&[85, 29, 20], false, &int(5))];
        let date = der(23, b"250101000000Z");
        let tbs = seq(&[
            int(1),
            algo(),
            dn(issuer),
            date.clone(),
            der(23, b"320101000000Z"),
            seq(&[seq(&[number, date])]),
            der(160, &seq(&extensions)),
        ]);
        self.signed(issuer, tbs, algo())
    }
    fn scalars(&self, key: &str, msg: &[u8], width: usize) -> Bytes {
        let sig = self.sign(key, msg);
        let mut out = vec![0; width * 2];
        let mut p = 2;
        for i in 1..=2 {
            assert_eq!(sig[p], 2);
            let n = sig[p + 1] as usize;
            p += 2;
            let len = n.min(width);
            out[i * width - len..i * width].copy_from_slice(&sig[p + n - len..p + n]);
            p += n;
        }
        assert_eq!(p, sig.len());
        out
    }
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
    fn resign(&self, q: &mut [u8], end: usize) {
        let sig = self.scalars("quote", &q[..end], 32);
        q[end + 4..end + 68].copy_from_slice(&sig);
    }
    fn quote(&self, key: &[u8], pem: &[u8], td15: bool, service: u8) -> Bytes {
        let (kind, size, end) = if td15 {
            (
                TDX_QUOTE_BODY_TD15,
                TDX_QUOTE_BODY_TD15_SIZE,
                TDX_QUOTE_V5_TD15_SIGNED_LEN,
            )
        } else {
            (
                TDX_QUOTE_BODY_TD10,
                TDX_QUOTE_BODY_TD10_SIZE,
                TDX_QUOTE_V5_TD10_SIGNED_LEN,
            )
        };
        let mut q = vec![0; end];
        q[..2].copy_from_slice(&TDX_QUOTE_V5_VERSION.to_le_bytes());
        q[2..4].copy_from_slice(&TDX_QUOTE_ATT_KEY_ECDSA_P256.to_le_bytes());
        q[4..8].copy_from_slice(&TDX_QUOTE_TEE_TYPE_TDX.to_le_bytes());
        q[8..12].fill(17);
        q[48..50].copy_from_slice(&kind.to_le_bytes());
        q[50..54].copy_from_slice(&size.to_le_bytes());
        q[54..70].fill(3);
        q[55] = 1;
        q[118..166].fill(12);
        for (i, off) in [70, 238, 286, 334, 382, 430, 478, 526]
            .into_iter()
            .enumerate()
        {
            q[off..off + 48].fill(u8::try_from(i).unwrap() + 14);
        }
        q[175] = 1;
        q[182] = 3;
        q[190..238].fill(9);
        q[574..638].fill(8);
        if td15 {
            q[638..654].fill(4);
            q[639] = 1;
            q[654..702].fill(service);
        }
        let mut sig = vec![0; 593];
        sig[64..128].copy_from_slice(&key[key.len() - 64..]);
        sig[128] = 6;
        sig[262..294].fill(7);
        sig[390] = 2;
        sig[392] = 6;
        sig[582] = 3;
        sig[584..587].copy_from_slice(&[17, 18, 19]);
        sig[587] = 5;
        let digest = self.openssl(
            &["dgst", "-sha256", "-binary"],
            &[&sig[64..128], &sig[584..587]].concat(),
        );
        sig[454..486].copy_from_slice(&digest);
        let qe = self.scalars("pck", &sig[134..518], 32);
        sig[518..582].copy_from_slice(&qe);
        sig.extend(pem);
        let n = u32::try_from(sig.len()).unwrap();
        sig[130..134].copy_from_slice(&(n - 134).to_le_bytes());
        sig[589..593].copy_from_slice(&(n - 593).to_le_bytes());
        q.extend(n.to_le_bytes());
        q.extend(sig);
        self.resign(&mut q, end);
        q
    }
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for x in bytes {
        write!(out, "{x:02x}").unwrap();
    }
    out
}
fn levels(svn: u8) -> String {
    format!(
        r#"[{{"tcb":{{"isvsvn":{svn}}},"tcbStatus":"UpToDate"}},{{"tcb":{{"isvsvn":0}},"tcbStatus":"OutOfDate"}}]"#
    )
}
fn module() -> String {
    format!(
        r#""mrsigner":"{}","attributes":"{}","attributesMask":"{}""#,
        "0c".repeat(48),
        "00".repeat(8),
        "ff".repeat(8)
    )
}
fn platform(version: u8) -> String {
    let components = |tdx: bool| {
        (0..16)
            .map(|i| {
                format!(
                    r#"{{"svn":{}}}"#,
                    if !tdx {
                        5
                    } else if version != 0 && i < 2 {
                        255
                    } else if i == 1 {
                        0
                    } else {
                        3
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let level = format!(
        r#"{{"tcb":{{"sgxtcbcomponents":[{}],"pcesvn":7,"tdxtcbcomponents":[{}]}},"tcbStatus":"UpToDate"}}"#,
        components(false),
        components(true)
    );
    format!(
        "[{level},{}]",
        level.replace(r#""pcesvn":7"#, r#""pcesvn":1"#)
    )
}

// The callback adds signed or malformed quotes to the fixed matrix. It gets
// the TD10 quote, the TD15 quote and a TD15 quote with a 0x17 service TD.
type Verify<'a> = &'a dyn Fn(&str, &[u8], bool, &[u8], bool);
fn check_signed_evidence(extra: impl FnOnce(&Fixture, Verify, [&[u8]; 3])) {
    let f = Fixture::new();
    f.probes();
    let Evidence {
        root,
        signing,
        pck_crl,
        crl,
        key,
        certs,
        qe_body,
    } = evidence(&f);
    let envelope = |field: &str, body: &str| f.envelope(field, body);
    let qe = envelope("enclaveIdentity", &qe_body);
    let identity = module_identity(1, &levels(3));
    let body = |v| tcb_body(v, &identity);
    let info = envelope("tcbInfo", &body(1));
    let verify = |label: &str, q: &[u8], require: bool, expected: &[u8], ok| {
        f.check(
            label,
            u8::from(require),
            [
                q,
                &root,
                &pck_crl,
                &signing,
                &crl,
                info.as_bytes(),
                qe.as_bytes(),
                expected,
            ],
            ok,
        );
    };
    let td10 = f.quote(&key, &certs, false, 0);
    let td15 = f.quote(&key, &certs, true, 0);
    let service = f.quote(&key, &certs, true, 23);
    let base_info = envelope("tcbInfo", &body(0));
    let mut base = td15.clone();
    base[55] = 0;
    base[639] = 0;
    f.resign(&mut base, 702);
    f.check(
        "base module",
        1,
        [
            &base,
            &root,
            &pck_crl,
            &signing,
            &crl,
            base_info.as_bytes(),
            qe.as_bytes(),
            &[],
        ],
        true,
    );
    for (label, off) in [
        ("base stale launch SVN", 54usize),
        ("base stale current SVN", 638usize),
    ] {
        let mut stale = base.clone();
        stale[off] = 2;
        f.resign(&mut stale, 702);
        f.check(
            label,
            1,
            [
                &stale,
                &root,
                &pck_crl,
                &signing,
                &crl,
                base_info.as_bytes(),
                qe.as_bytes(),
                &[],
            ],
            false,
        );
    }
    let mut unknown_td15 = td15.clone();
    unknown_td15[55] = 2;
    unknown_td15[639] = 2;
    f.resign(&mut unknown_td15, 702);
    verify(
        "TD15 unknown module version",
        &unknown_td15,
        true,
        &[],
        false,
    );

    // Negative collateral checks through verify_tdx_quote_v5_with_pcs (M-1).
    let flip_last_sig_hex = |doc: &str| {
        let mut b = doc.as_bytes().to_vec();
        let idx = b.len() - 3; // last hex char before `"}`
        b[idx] = if b[idx] == b'0' { b'1' } else { b'0' };
        b
    };
    let bad_info_sig = flip_last_sig_hex(&info);
    let bad_qe_sig = flip_last_sig_hex(&qe);
    let old_info = envelope(
        "tcbInfo",
        &body(1).replace(
            r#""tcbEvaluationDataNumber":12"#,
            r#""tcbEvaluationDataNumber":9"#,
        ),
    );
    let old_qe = envelope(
        "enclaveIdentity",
        &qe_body.replace(
            r#""tcbEvaluationDataNumber":11"#,
            r#""tcbEvaluationDataNumber":9"#,
        ),
    );
    let revoked_signer_crl = f.crl("root", int(4));
    let revoked_pck_crl = f.crl("platform", int(3));
    let other_root_key = f.key("other_root");
    let wrong_root = f.cert(
        "other_root",
        "other_root",
        &other_root_key,
        int(99),
        &ca_ext(1),
    );
    for (label, args) in [
        (
            "bad tcbInfo signature",
            [
                &td15[..],
                &root,
                &pck_crl,
                &signing,
                &crl,
                &bad_info_sig,
                qe.as_bytes(),
                &[],
            ],
        ),
        (
            "bad qeIdentity signature",
            [
                &td15[..],
                &root,
                &pck_crl,
                &signing,
                &crl,
                info.as_bytes(),
                &bad_qe_sig,
                &[],
            ],
        ),
        (
            "tcbInfo eval rollback",
            [
                &td15[..],
                &root,
                &pck_crl,
                &signing,
                &crl,
                old_info.as_bytes(),
                qe.as_bytes(),
                &[],
            ],
        ),
        (
            "qeIdentity eval rollback",
            [
                &td15[..],
                &root,
                &pck_crl,
                &signing,
                &crl,
                info.as_bytes(),
                old_qe.as_bytes(),
                &[],
            ],
        ),
        (
            "revoked TCB signer",
            [
                &td15[..],
                &root,
                &pck_crl,
                &signing,
                &revoked_signer_crl,
                info.as_bytes(),
                qe.as_bytes(),
                &[],
            ],
        ),
        (
            "revoked PCK",
            [
                &td15[..],
                &root,
                &revoked_pck_crl,
                &signing,
                &crl,
                info.as_bytes(),
                qe.as_bytes(),
                &[],
            ],
        ),
        (
            "wrong pinned root",
            [
                &td15[..],
                &wrong_root,
                &pck_crl,
                &signing,
                &crl,
                info.as_bytes(),
                qe.as_bytes(),
                &[],
            ],
        ),
    ] {
        f.check(label, 1, args, false);
    }
    verify("TD10", &td10, false, &[], true);
    verify("downgrade", &td10, true, &[], false);
    verify("TD10 has no service", &td10, false, &[0; 48], false);
    for require in [true, false] {
        verify("TD15 zero", &td15, require, &[], true);
        verify("TD15 pinned", &service, require, &[23; 48], true);
    }
    let mut wrong = [23; 48];
    wrong[47] ^= 1;
    verify("wrong service", &service, false, &wrong, false);
    verify("unrequested service", &service, false, &[], false);
    for n in [1, 32, 47, 49] {
        verify("bad pin length", &td15, false, &[0; 49][..n], false);
    }
    for (q, end, min) in [
        (
            &td10,
            TDX_QUOTE_V5_TD10_SIGNED_LEN,
            TDX_QUOTE_V5_TD10_MIN_LEN,
        ),
        (
            &td15,
            TDX_QUOTE_V5_TD15_SIGNED_LEN,
            TDX_QUOTE_V5_TD15_MIN_LEN,
        ),
    ] {
        assert_ne!(q[49], q[55]);
        parser_cases(&f, q, end, min);
        let reject = |label: &str, off: usize, value: u8| {
            let mut bad = q.clone();
            assert_ne!(bad[off], value);
            bad[off] = value;
            f.resign(&mut bad, end);
            verify(label, &bad, false, &[], false);
        };
        reject(
            "MIGRATABLE",
            TDX_QUOTE_V5_OFF_TDATTRIBUTES + 3,
            TDX_TDATTRIBUTES_MIGRATABLE_BIT.to_le_bytes()[3],
        );
        reject("seam attributes", 166, 1);
        reject("low TD attributes", 174, 128);
        reject("report data", 574, 1);
        reject("MRTD", 190, 1);
        reject("launch component", 69, 2);
        reject("launch module SVN", 54, 2);
        if end == 702 {
            reject("current module version", 639, 2);
            reject("current component", 653, 2);
            reject("current module SVN", 638, 2);
        } else {
            reject("unknown module version", 55, 2);
        }
        let mut omitted = q.clone();
        let sig = f.scalars("quote", &[&q[..48], &q[54..end]].concat(), 32);
        omitted[end + 4..end + 68].copy_from_slice(&sig);
        verify("signature omits descriptor", &omitted, false, &[], false);
        // Descriptor changes fail framing. The other mutations preserve policy.
        for off in [8, 47, 48, 49, 50, 51, 52, 53, 70, 573, end + 4] {
            let mut bad = q.clone();
            bad[off] ^= 1;
            verify(
                &format!("unsigned change at {off}"),
                &bad,
                false,
                &[],
                false,
            );
        }
    }
    for off in [638, 653, 654, 701] {
        let mut bad = service.clone();
        bad[off] ^= 1;
        verify("unsigned extension", &bad, true, &bad[654..702], false);
    }
    extra(&f, &verify, [&td10, &td15, &service]);
}

fn parser_cases(f: &Fixture, q: &[u8], end: usize, min: usize) {
    let parse = |label: &str, raw: &[u8], ok| {
        f.check(label, 2, [raw, &[], &[], &[], &[], &[], &[], &[]], ok);
    };
    parse("valid", q, true);
    let mut minimal = q[..min].to_vec();
    minimal[end + 4 + 582..].fill(0);
    minimal[end + 4 + 584] = 5;
    minimal[end + 4 + 586] = 1;
    minimal[end..end + 4].copy_from_slice(&591u32.to_le_bytes());
    minimal[end + 134..end + 138].copy_from_slice(&457u32.to_le_bytes());
    parse("exact minimum", &minimal, true);
    parse("short descriptor", &q[..53], false);
    for cut in [54usize, end, end + 3, min - 1] {
        parse(&format!("short payload {cut}"), &q[..cut], false);
    }
    let mut bad_auth_len = q.to_vec();
    bad_auth_len[end + 586..end + 588].copy_from_slice(&u16::MAX.to_le_bytes());
    parse("oversized auth_len", &bad_auth_len, false);
    for off in [
        0,
        2,
        4,
        TDX_QUOTE_V5_OFF_TDATTRIBUTES,
        end,
        end + 134,
        end + 593,
    ] {
        let mut bad = q.to_vec();
        bad[off] ^= 1;
        parse(&format!("invalid field at {off}"), &bad, false);
    }
    for (kind, size) in [
        (TDX_QUOTE_BODY_TD10, 648u32),
        (TDX_QUOTE_BODY_TD15, 584),
        (TDX_QUOTE_BODY_TD15EX_UNSUPPORTED, 584),
        (TDX_QUOTE_BODY_TD15EX_UNSUPPORTED, 648),
        (TDX_QUOTE_BODY_TD15EX_UNSUPPORTED, 885),
        (2, u32::MAX),
    ] {
        let mut bad = q.to_vec();
        bad[48..50].copy_from_slice(&kind.to_le_bytes());
        bad[50..54].copy_from_slice(&size.to_le_bytes());
        parse("unsupported descriptor", &bad, false);
    }
    let mut bad = q.to_vec();
    bad.push(0);
    parse("trailing byte", &bad, false);
    for off in [end, end + 134, end + 593] {
        let mut bad = q.to_vec();
        bad[off..off + 4].fill(255);
        parse("overflow length", &bad, false);
    }
}

struct Evidence {
    root: Bytes,
    signing: Bytes,
    pck_crl: Bytes,
    crl: Bytes,
    key: Bytes,
    certs: Bytes,
    qe_body: String,
}

const DATES: &str = r#""issueDate":"2025-01-01T00:00:00Z","nextUpdate":"2030-01-01T00:00:00Z""#;

fn evidence(f: &Fixture) -> Evidence {
    let pin = f.key("root");
    let ca = f.key("platform");
    let pck = f.key("pck");
    let key = f.key("quote");
    let signer = f.key("signer");
    let root = f.cert("root", "root", &pin, int(1), &ca_ext(1));
    let intermediate = f.cert("root", "platform", &ca, int(2), &ca_ext(0));
    let usage = ext(&[85, 29, 15], true, &der(3, &[7, 128]));
    let name = "Intel SGX TCB Signing";
    let basic = ext(&[85, 29, 19], true, &seq(&[]));
    let normal = [basic, usage.clone()];
    let signing = [
        f.pem(&f.cert("root", name, &signer, int(4), &normal)),
        f.pem(&root),
    ]
    .concat();
    let id = [42, 134, 72, 134, 248, 77, 1, 13, 1];
    let pair = |suffix: &[u8], value| seq(&[oid(&[&id[..], suffix].concat()), value]);
    let mut parts = (1..=16).map(|i| pair(&[2, i], int(5))).collect::<Vec<_>>();
    parts.push(pair(&[2, 17], int(7)));
    let fields = vec![
        pair(&[1], der(4, &[1; 16])),
        pair(&[2], seq(&parts)),
        pair(&[3], der(4, &[0, 1])),
        pair(&[4], der(4, &[1, 2, 3, 4, 5, 6])),
    ];
    let pck_chain = |extensions: &[Bytes]| {
        [
            f.pem(&f.cert("platform", "pck", &pck, int(3), extensions)),
            f.pem(&intermediate),
        ]
        .concat()
    };
    let pem = |sgx: &[Bytes]| pck_chain(&[usage.clone(), ext(&id, false, &seq(sgx))]);
    let certs = pem(&fields);
    let pck_crl = f.crl("platform", int(9));
    let crl = f.crl("root", int(9));
    let qe_body = format!(
        r#"{{"id":"TD_QE","version":2,{DATES},"tcbEvaluationDataNumber":11,"mrsigner":"{}","isvprodid":2,"attributes":"{}","attributesMask":"{}","miscselect":"00000000","miscselectMask":"ffffffff","tcbLevels":{}}}"#,
        "07".repeat(32),
        "00".repeat(16),
        "ff".repeat(16),
        levels(6)
    );
    Evidence {
        root,
        signing,
        pck_crl,
        crl,
        key,
        certs,
        qe_body,
    }
}

impl Fixture {
    fn envelope(&self, field: &str, body: &str) -> String {
        let sig = hex(&self.scalars("signer", body.as_bytes(), 32));
        format!(r#"{{"{field}" : {body} , "signature":"{sig}"}}"#)
    }

    #[allow(dead_code)]
    fn update(&self, td15: &[u8], launch: (u8, u8), current: (u8, u8)) -> Bytes {
        let mut q = td15.to_vec();
        q[54..56].copy_from_slice(&[launch.1, launch.0]);
        q[638..640].copy_from_slice(&[current.1, current.0]);
        self.resign(&mut q, TDX_QUOTE_V5_TD15_SIGNED_LEN);
        q
    }
}

fn module_identity(version: u8, levels: &str) -> String {
    format!(
        r#"{{"id":"TDX_{version:02X}",{},"tcbLevels":{levels}}}"#,
        module()
    )
}

fn tcb_body(v: u8, identity: &str) -> String {
    format!(
        r#"{{"id":"TDX", "version":3,{DATES},"tcbEvaluationDataNumber":12,"tcbType":0,"fmspc":"010203040506","pceId":"0001","tdxModule":{{{}}},"tcbLevels":{},"tdxModuleIdentities":[{identity}]}}"#,
        module(),
        platform(v)
    )
}
