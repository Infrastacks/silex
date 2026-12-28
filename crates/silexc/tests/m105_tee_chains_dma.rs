#![forbid(unsafe_code)]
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
                "m105-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn build(&self, src: &str, args: &[&str], error: Option<&str>) {
        fs::write(self.0.join("m.sx"), src).unwrap();
        let input = if self.0.join("silex.toml").exists() {
            "."
        } else {
            "m.sx"
        };
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .args(["build", input, "--emit=obj", "--diag=json", "--no-cache"])
            .args(args)
            .env("SILEX_CACHE_DIR", "")
            .output()
            .unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.status.success(),
            error.is_none(),
            "{args:?} {src} {msg}"
        );
        if let Some(e) = error {
            assert!(msg.contains(e), "{args:?} {src} {msg}");
        }
    }
}

#[test]
fn dma_privacy() {
    let f = Fixture::new();
    fs::write(f.0.join("silex.toml"), "").unwrap();
    fs::write(
        f.0.join("other.sx"),
        r"module other
@repr(C) struct Hidden {pub n:u32}
@repr(C) pub struct Token {pub inner:Hidden}
pub struct Closed {n:u32}
pub struct Nested {pub inner:Closed}
@repr(C) pub struct Tag[T] {pub n:u32}
enum Secret {Private}
@repr(C) pub struct EnumTag {pub tag:Tag[Secret]}
@repr(C) pub struct Phantom {pub tag:Tag[[Hidden;2]]}
",
    )
    .unwrap();
    fs::write(
        f.0.join("helper.sx"),
        r"module helper
pub fn get[T](let d:Slice[u8]@dma_shared)->T{dma_read_pod[T](d,0usize)}
pub fn put[T](inout d:MutSlice[u8]@dma_shared,let v:T){dma_write_pod[T](inout d,0usize,v);}
",
    )
    .unwrap();
    for mode in MODES {
        for ty in [
            "Local",
            "Token",
            "Closed",
            "Nested",
            "[Closed;2]",
            "Phantom",
            "EnumTag",
            "VerifiedTdxIdentity",
        ] {
            for write in [false, true] {
                let body = if write {
                    format!(
                        "fn test(inout d:MutSlice[u8]@dma_shared,let v:{ty}){{dma_write_pod[{ty}](inout d,0usize,v);}}"
                    )
                } else {
                    format!(
                        "fn test(let d:Slice[u8]@dma_shared)->{ty}{{dma_read_pod[{ty}](d,0usize)}}"
                    )
                };
                let src = format!(
                    "module m import other {{Token,Closed,Nested,Phantom,EnumTag}}; import helper {{get,put}}; import std.tee {{VerifiedTdxIdentity}}; @repr(C) struct Local {{pub n:u32}} {body}"
                );
                f.build(
                    &src,
                    &[mode],
                    (ty != "Local").then_some("E0308_PRIVATE_FIELD"),
                );
                if ty == "Closed" && !write {
                    f.build(
                        &src,
                        &[mode],
                        Some("DMA descriptor types, fields and type arguments"),
                    );
                }
                if matches!(ty, "Local" | "Phantom" | "EnumTag") {
                    f.build(
                        &src.replace("dma_read_pod", "get")
                            .replace("dma_write_pod", "put")
                            .replace(",0usize", ""),
                        &[mode],
                        Some("E0308_PRIVATE_FIELD"),
                    );
                }
            }
        }
        f.build("module m import std.tee {VerifiedTdxIdentity}; fn forge()->VerifiedTdxIdentity{VerifiedTdxIdentity{qe_isvsvn:0u16}}",&[mode],Some("E0308_PRIVATE_FIELD"));
    }
}

// A C probe keeps the independently generated evidence out of Silex literals.
// None, an exact match, and a malformed successful identity have distinct exits.
const PROBE: &str = r#"module m
import std.tee {verify_sev_snp_report_with_chain,verified_snp_reported_tcb,
 verify_tdx_quote_v4, verified_tdx_qe_mrsigner,verified_tdx_qe_isvsvn,verified_tdx_mrtd,
 verified_tdx_report_data,verified_tdx_tee_tcb_svn,verified_tdx_mrseam,verified_tdx_mrsignerseam,
 verified_tdx_td_attributes,verified_tdx_seam_attributes,verified_tdx_xfam,verified_tdx_mrconfigid,
 verified_tdx_mrowner,verified_tdx_mrownerconfig,verified_tdx_rtmr0,verified_tdx_rtmr1,verified_tdx_rtmr2,verified_tdx_rtmr3}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let leaf:Slice[u8],let ca:Slice[u8])->u32 {
 var now=1800000000u64;
 if op==6u32 {now=2100000000u64;}
 var data=[8u8;64];
 var measurement=[9u8;48];
 if op==4u32 {data[0]=0u8;}
 if op==5u32 {measurement[0]=0u8;}
 if leaf.len>0usize {
  var floor=0x8103000000000201u64;
  if op==1u32 {floor=0x8103000000000202u64;}
  if op==2u32 {floor=0x8103000000010201u64;}
  return match verify_sev_snp_report_with_chain(raw,leaf,ca,root,crl,now,data[..],measurement[..],floor){
   Option::None=>0u32,Option::Some(id)=>if verified_snp_reported_tcb(id)==0x8103000000000201u64 {1u32}else{2u32}
  };
 }
 var signer=[7u8;32];
 var svn=6u16;
 var tcb=[3u8;16];
 if op==1u32 {signer[0]=1u8;}
 if op==2u32 {svn=7u16;}
 if op==3u32 {tcb[15]=4u8;}
 match verify_tdx_quote_v4(raw,root,crl,now,data[..],measurement[..],signer[..],svn,tcb[..]){
  Option::None=>0u32,
  Option::Some(id)=>{
   let s=verified_tdx_qe_mrsigner(id);
   let m=verified_tdx_mrtd(id);
   let r=verified_tdx_report_data(id);
   let t=verified_tdx_tee_tcb_svn(id);
   let a=verified_tdx_mrseam(id);
   let b=verified_tdx_mrsignerseam(id);
   let c=verified_tdx_mrconfigid(id);
   let d=verified_tdx_mrowner(id);
   let e=verified_tdx_mrownerconfig(id);
   let f=verified_tdx_rtmr0(id);
   let g=verified_tdx_rtmr1(id);
   let h=verified_tdx_rtmr2(id);
   let j=verified_tdx_rtmr3(id);
   if verified_tdx_qe_isvsvn(id)==6u16 && ct_eq_bytes(s[..],signer[..])==1u8 && ct_eq_bytes(m[..],measurement[..])==1u8 && ct_eq_bytes(r[..],data[..])==1u8 && ct_eq_bytes(t[..],raw[48..64])==1u8 && a[0]==4u8 && b[0]==0u8 && c[0]==5u8 && d[0]==6u8 && e[0]==7u8 && f[0]==8u8 && g[0]==9u8 && h[0]==10u8 && j[0]==11u8 && verified_tdx_td_attributes(id)==256u64 && verified_tdx_seam_attributes(id)==0u64 && verified_tdx_xfam(id)==3u64 {1u32}else{2u32}
  }
 }
}"#;
const DRIVER: &str = r"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
extern uint32_t probe(uint32_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
int main(int argc,char **argv){
 static uint8_t data[5][65537];
 size_t n[5];
 if(argc!=7)return 3;
 for(int i=0;i<5;i++){
  n[i]=atoi(argv[i+2]);
  if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
 }
 return probe(atoi(argv[1]),data[0],n[0],data[1],n[1],data[2],n[2],data[3],n[3],data[4],n[4]);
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
            self.build(PROBE, &[mode, "--max-stack-bytes=98304"], None);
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
    fn check(&self, label: &str, op: u8, parts: [&[u8]; 5], ok: bool) {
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

#[test]
fn chains() {
    let f = Fixture::new();
    f.probes();
    f.check("empty", 0, [&[]; 5], false);
    amd(&f);
    intel(&f);
}

// Build the signed bytes directly. OpenSSL's certificate writer would
// normalize the explicit PSS default and reject duplicate extensions.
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
fn algo(amd: bool, trailer: bool) -> Bytes {
    if !amd {
        return seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])]);
    }
    let hash = seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), der(5, &[])]);
    let mgf = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 8]), hash.clone()]);
    let mut params = vec![der(160, &hash), der(161, &mgf), der(162, &int(48))];
    if trailer {
        params.push(der(163, &int(1)));
    }
    let p = seq(&params);
    assert_eq!(p[1], if trailer { 57 } else { 52 });
    seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 10]), p])
}
fn dp(critical: bool) -> Bytes {
    let uri = der(134, b"http://issuer.test/crl");
    ext(
        &[85, 29, 31],
        critical,
        &seq(&[seq(&[der(160, &der(160, &uri))])]),
    )
}
fn ca_ext(path: u8) -> Vec<Bytes> {
    vec![
        ext(&[85, 29, 19], true, &seq(&[der(1, &[255]), int(path)])),
        ext(&[85, 29, 15], true, &der(3, &[1, 6])),
    ]
}
impl Fixture {
    fn key(&self, name: &str, kind: &str) -> Bytes {
        self.openssl(
            &[
                "genpkey",
                "-algorithm",
                if kind == "4096" { "RSA" } else { "EC" },
                "-pkeyopt",
                &if kind == "4096" {
                    "rsa_keygen_bits:4096".into()
                } else {
                    format!("ec_paramgen_curve:{kind}")
                },
                "-out",
                name,
            ],
            &[],
        );
        self.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[])
    }
    fn sign(&self, key: &str, msg: &[u8]) -> Bytes {
        let mut args = vec![
            "dgst",
            if key.starts_with('a') {
                "-sha384"
            } else {
                "-sha256"
            },
            "-sign",
            key,
        ];
        if key == "ark" || key == "ask" {
            args.extend([
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:48",
            ]);
        }
        self.openssl(&args, msg)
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
        self.cert_signed_by(issuer, issuer, subject, key, number, extensions)
    }
    fn cert_signed_by(
        &self,
        issuer: &str,
        signer: &str,
        subject: &str,
        key: &[u8],
        number: Bytes,
        extensions: &[Bytes],
    ) -> Bytes {
        let alg = algo(issuer.starts_with('a'), true);
        let validity = seq(&[der(23, b"240101000000Z"), der(23, b"340101000000Z")]);
        let tbs = seq(&[
            der(160, &int(2)),
            number,
            alg.clone(),
            dn(issuer),
            validity,
            dn(subject),
            key.to_vec(),
            der(163, &seq(extensions)),
        ]);
        self.signed(signer, tbs, alg)
    }
    fn crl(&self, issuer: &str, number: Bytes, trailer: bool, case: &str) -> Bytes {
        self.crl_signed_by(issuer, issuer, number, trailer, case)
    }
    fn crl_signed_by(
        &self,
        issuer: &str,
        signer: &str,
        number: Bytes,
        trailer: bool,
        case: &str,
    ) -> Bytes {
        let alg = algo(issuer == "ark", trailer);
        let date = der(23, b"250101000000Z");
        let next = der(
            23,
            if case == "expired" {
                b"260101000000Z"
            } else {
                b"320101000000Z"
            },
        );
        let mut exts = vec![ext(&[85, 29, 20], false, &int(5))];
        match case {
            "delta" => exts.push(ext(&[85, 29, 27], false, &int(1))),
            "scoped" => exts.push(ext(&[85, 29, 28], false, &seq(&[der(129, &[255])]))),
            "redirect" => exts.push(ext(&[85, 29, 29], false, &seq(&[der(164, &dn("other"))]))),
            "critical" => exts.push(ext(&[85, 29, 99], true, &int(1))),
            _ => {}
        }
        let tbs = seq(&[
            int(1),
            alg.clone(),
            dn(issuer),
            date.clone(),
            next,
            seq(&[seq(&[number, date])]),
            der(160, &seq(&exts)),
        ]);
        self.signed(signer, tbs, alg)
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
fn amd_ext(case: &str) -> Vec<Bytes> {
    let field = |suffix: &[u8], v: Bytes| {
        ext(
            &[&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat(),
            false,
            &v,
        )
    };
    let mut chip = vec![6; 64];
    if case == "nested" {
        chip = der(4, &chip);
    }
    if case == "chip" {
        chip[63] ^= 1;
    }
    let mut fields = vec![
        field(&[1], int(u8::from(case == "version"))),
        field(&[4], chip),
    ];
    for (id, v) in [(1, 1), (2, 2), (3, 3), (8, 129)] {
        fields.push(field(
            &[3, if id == 8 && case == "oid" { 4 } else { id }],
            int(if id == 3 && case == "spl" { 4 } else { v }),
        ));
    }
    if case == "duplicate" {
        fields.push(fields[0].clone());
    }
    fields
}
fn amd(f: &Fixture) {
    let ark = f.key("ark", "4096");
    let ask = f.key("ask", "4096");
    let vcek = f.key("amd-leaf", "secp384r1");
    let root = f.cert("ark", "ark", &ark, int(1), &ca_ext(1));
    let mut fields = ca_ext(0);
    fields.push(dp(false));
    let ca = f.cert("ark", "ask", &ask, int(2), &fields);
    let leaf = f.cert("ask", "vcek", &vcek, int(0), &amd_ext(""));
    let report = |flags: u8, reserved: u8| {
        let mut b = vec![0; 1184];
        b[0] = 3;
        b[52] = 1;
        b[72] = flags;
        b[80..144].fill(8);
        b[144..192].fill(9);
        b[416..480].fill(6);
        b[384..392].copy_from_slice(&[1, 2, reserved, 0, 0, 0, 3, 129]);
        let mut s = f.scalars("amd-leaf", &b[..672], 48);
        s[..48].reverse();
        s[48..].reverse();
        b[672..720].copy_from_slice(&s[..48]);
        b[744..792].copy_from_slice(&s[48..]);
        b
    };
    let raw = report(0, 0);
    let parts = [&raw[..], &root, &[], &leaf, &ca];
    f.check("SNP", 0, parts, true);
    f.check("expired SNP certificates", 6, parts, false);
    let mut noncritical = fields.clone();
    noncritical[0] = ext(&[85, 29, 19], false, &seq(&[der(1, &[255]), int(0)]));
    let bad = f.cert("ark", "ask", &ask, int(2), &noncritical);
    f.check(
        "noncritical ASK BasicConstraints",
        0,
        [&raw, &root, &[], &leaf, &bad],
        false,
    );
    for op in [1, 2, 4, 5] {
        f.check("SNP policy", op, parts, false);
    }
    let bad = f.cert_signed_by("ask", "ark", "vcek", &vcek, int(0), &amd_ext(""));
    f.check("wrong VCEK signer", 0, [&raw, &root, &[], &bad, &ca], false);
    let bad = f.cert_signed_by("ark", "ask", "ask", &ask, int(2), &fields);
    f.check(
        "wrong ASK signer",
        0,
        [&raw, &root, &[], &leaf, &bad],
        false,
    );
    let bad = f.cert_signed_by("ark", "ask", "ark", &ark, int(1), &ca_ext(1));
    f.check(
        "wrong ARK self-signature",
        0,
        [&raw, &bad, &[], &leaf, &ca],
        false,
    );
    let bad = f.crl_signed_by("ark", "ask", int(3), true, "");
    f.check(
        "wrong ARK CRL signer",
        0,
        [&raw, &root, &bad, &leaf, &ca],
        false,
    );
    for trailer in [false, true] {
        for revoked in [false, true] {
            let crl = f.crl("ark", int(if revoked { 2 } else { 3 }), trailer, "");
            f.check("ASK CRL", 0, [&raw, &root, &crl, &leaf, &ca], !revoked);
        }
    }
    for case in ["version", "oid", "nested", "chip", "spl", "duplicate"] {
        let bad = f.cert("ask", "vcek", &vcek, int(0), &amd_ext(case));
        f.check(case, 0, [&raw, &root, &[], &bad, &ca], false);
    }
    for b in [report(4, 0), report(0, 1)] {
        f.check("report policy", 0, [&b, &root, &[], &leaf, &ca], false);
    }
    let bad = f.cert("ark", "ark", &ark, int(1), &ca_ext(0));
    f.check("pathLen", 0, [&raw, &bad, &[], &leaf, &ca], false);
}
fn serial(n: u8) -> Bytes {
    let mut v = [0x80; 21];
    v[0] = 0;
    v[20] = n;
    der(2, &v)
}
fn pck_ext(case: &str) -> Vec<Bytes> {
    let mut fields = vec![dp(case == "critical DP")];
    if case != "missing usage" {
        let usage = match case {
            "no signing" => [5, 32],
            "cert sign" => [2, 132],
            _ => [7, 128],
        };
        fields.push(ext(&[85, 29, 15], true, &der(3, &usage)));
    }
    if case != "missing SGX" {
        let id = [42, 134, 72, 134, 248, 77, 1, 13, 1];
        let entry = seq(&[oid(&[&id[..], &[1]].concat()), der(4, &[1; 16])]);
        let value = match case {
            "empty SGX" => seq(&[]),
            "bad NULL" => seq(&[der(5, &[0])]),
            "bad nested DER" => vec![48, 3, 48, 1, 255],
            "duplicate SGX entry" => seq(&[entry.clone(), entry]),
            _ => seq(&[entry]),
        };
        fields.push(ext(&id, false, &value));
    }
    if case == "CA" {
        fields.push(ext(&[85, 29, 19], true, &seq(&[der(1, &[255])])));
    }
    if case == "duplicate" {
        fields.push(fields[0].clone());
    }
    if case == "critical" {
        fields.push(ext(&[85, 29, 99], true, &int(1)));
    }
    fields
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
    fn quote(&self, key: &[u8], pem: &[u8], case: &str) -> Bytes {
        let mut q = vec![0; 1229];
        q[..8].copy_from_slice(&[4, 0, 2, 0, 129, 0, 0, 0]);
        q[48..64].fill(3);
        for (i, off) in [64, 232, 280, 328, 376, 424, 472, 520]
            .into_iter()
            .enumerate()
        {
            q[off] = 4 + u8::try_from(i).unwrap();
        }
        q[169] = 1;
        q[176] = 3;
        q[184..232].fill(9);
        q[568..632].fill(8);
        q[700..764].copy_from_slice(&key[key.len() - 64..]);
        q[764] = 6;
        q[898..930].fill(7);
        q[1026] = 2;
        q[1028] = 6;
        q[1218] = 3;
        q[1220..1223].copy_from_slice(&[17, 18, 19]);
        q[1223] = 5;
        let digest = self.openssl(
            &["dgst", "-sha256", "-binary"],
            &[&q[700..764], &q[1220..1223]].concat(),
        );
        q[1090..1122].copy_from_slice(&digest);
        // Change a single signed policy input before signing both messages.
        match case {
            "product" => q[1026] = 3,
            "debug" => q[818] = 2,
            "signer seam" => q[112] = 1,
            "seam" => q[160] = 1,
            "attributes" => q[168] = 128,
            "module" => q[49] = 4,
            "newer" => q[48] = 4,
            "lower" => q[48] = 2,
            "binding" => q[1090] ^= 1,
            "tail" => q[1153] = 1,
            "type" => q[1223] = 4,
            _ => {}
        }
        let sig = self.scalars("quote", &q[..632], 32);
        q[636..700].copy_from_slice(&sig);
        let qe = self.scalars("pck", &q[770..1154], 32);
        q[1154..1218].copy_from_slice(&qe);
        q.extend(pem);
        let n = u32::try_from(q.len()).unwrap();
        for (off, base) in [(632, 636), (766, 770), (1225, 1229)] {
            q[off..off + 4].copy_from_slice(&(n - base).to_le_bytes());
        }
        q
    }
}
fn intel(f: &Fixture) {
    let pin = f.key("root", "prime256v1");
    let platform = f.key("platform", "prime256v1");
    let pck = f.key("pck", "prime256v1");
    let key = f.key("quote", "prime256v1");
    let root = f.cert("root", "root", &pin, int(1), &ca_ext(1));
    let ca = f.cert("root", "platform", &platform, serial(2), &ca_ext(0));
    let leaf = |case: &str| f.cert("platform", "pck", &pck, serial(3), &pck_ext(case));
    let chain = |b: &[u8]| [f.pem(b), f.pem(&ca)].concat();
    // ECDSA signature lengths vary. Use a valid leaf that needs base64 padding.
    let valid = (0..64)
        .map(|_| leaf(""))
        .find(|b| !b.len().is_multiple_of(3))
        .unwrap();
    let pem = chain(&valid);
    let quote = |p: &[u8], case: &str| f.quote(&key, p, case);
    let raw = quote(&pem, "");
    let check = |case: &str, b: &[u8], crl: &[u8], ok: bool| {
        f.check(case, 0, [b, &root, crl, &[], &[]], ok);
    };
    check("PCK", &raw, &[], true);
    f.check(
        "expired PCK certificates",
        6,
        [&raw, &root, &[], &[], &[]],
        false,
    );
    for op in 1..=5 {
        f.check("TD policy", op, [&raw, &root, &[], &[], &[]], false);
    }
    check("leaf only", &quote(&f.pem(&valid), ""), &[], false);
    let mut pad = pem.clone();
    let last = pad.iter().position(|&b| b == b'=').unwrap() - 1;
    // The last sextet is a multiple of 4, so the next symbol sets only a pad bit.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let index = alphabet.iter().position(|&b| b == pad[last]).unwrap();
    pad[last] = alphabet[index + 1];
    check("nonzero PEM pad bits", &quote(&pad, ""), &[], false);
    let bad = f.cert_signed_by("platform", "root", "pck", &pck, serial(3), &pck_ext(""));
    check("wrong PCK signer", &quote(&chain(&bad), ""), &[], false);
    let bad = f.cert_signed_by(
        "root",
        "platform",
        "platform",
        &platform,
        serial(2),
        &ca_ext(0),
    );
    let bad_chain = [f.pem(&valid), f.pem(&bad)].concat();
    check(
        "wrong Platform CA signer",
        &quote(&bad_chain, ""),
        &[],
        false,
    );
    let bad = f.crl_signed_by("platform", "root", serial(4), false, "");
    check("wrong PCK CRL signer", &raw, &bad, false);
    let three = [pem.clone(), f.pem(&root)].concat();
    for p in [
        three.clone(),
        [three, vec![0]].concat(),
        [pem.clone(), vec![0]].concat(),
    ] {
        check("PEM", &quote(&p, ""), &[], true);
    }
    for case in [
        "missing SGX",
        "empty SGX",
        "missing usage",
        "no signing",
        "cert sign",
        "CA",
        "duplicate",
        "critical",
        "critical DP",
        "bad nested DER",
        "bad NULL",
        "duplicate SGX entry",
    ] {
        let cert = leaf(case);
        let crl = if case == "critical DP" {
            f.crl("platform", serial(4), false, "")
        } else {
            vec![]
        };
        check(case, &quote(&chain(&cert), ""), &crl, false);
    }
    for case in [
        "product",
        "debug",
        "signer seam",
        "seam",
        "attributes",
        "module",
        "newer",
        "lower",
        "binding",
        "tail",
        "type",
    ] {
        check(case, &quote(&pem, case), &[], case == "newer");
    }
    for off in [636, 1154, 1220] {
        let mut bad = raw.clone();
        bad[off] ^= 1;
        check("signature or auth", &bad, &[], false);
    }
    let other = f.cert("root", "root", &pin, int(9), &ca_ext(1));
    let mut wrap = pem.clone();
    wrap.insert(28 + 60, 10);
    let mut blank = pem.clone();
    blank.insert(pem.len() - f.pem(&ca).len(), 10);
    let text = String::from_utf8(pem.clone()).unwrap();
    for p in [
        [pem.clone(), f.pem(&other)].concat(),
        text.replace('\n', "\r\n").into_bytes(),
        wrap,
        blank,
        [pem.clone(), vec![0, 0]].concat(),
        [pem.clone(), vec![1]].concat(),
    ] {
        check("bad PEM", &quote(&p, ""), &[], false);
    }
    for case in [
        "good", "revoked", "expired", "delta", "scoped", "redirect", "critical",
    ] {
        let crl = f.crl(
            "platform",
            serial(if case == "revoked" { 3 } else { 4 }),
            false,
            case,
        );
        check(case, &raw, &crl, case == "good");
    }
    for mut number in [vec![0; 21], vec![128; 20], vec![1; 21]] {
        number[19] = 1;
        let bad = f.cert("platform", "pck", &pck, der(2, &number), &pck_ext(""));
        check("invalid serial", &quote(&chain(&bad), ""), &[], false);
    }
    let mut bad = leaf("");
    bad.push(0);
    check("trailing DER", &quote(&chain(&bad), ""), &[], false);
}
