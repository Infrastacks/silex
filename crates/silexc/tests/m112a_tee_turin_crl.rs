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
                "m112a-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn build(&self, mode: &str, src: &str, limit: usize) {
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
        assert!(out.status.success(), "{mode} {msg}");
        if exe {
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
#[test]
fn stack() {
    let f = Fixture::new();
    for mode in MODES {
        for (name, args, limit) in [
            (
                "verify_sev_snp_report_with_chain_ex",
                "b[..],b[..],b[..],b[..],b[..],1800000000u64,1u8,b[..],b[..48],0u64",
                65536,
            ),
            (
                "verify_tdx_quote_v4_with_crls",
                "b[..],b[..],b[..],b[..],1800000000u64,b[..],b[..48],b[..32],6u16,b[..16]",
                73728,
            ),
        ] {
            let src = format!(
                "module m\nimport std.tee {{{name}}}\nfn main(sink root:RootCap)->i32{{let b=[0u8;64]; match {name}({args}){{Option::None=>0i32,Option::Some(id)=>1i32}}}}"
            );
            f.build(mode, &src, limit);
        }
    }
}
const PROBE: &str = r#"module m
import std.tee {verify_sev_snp_report_with_chain_ex,SEV_SNP_GEN_MILAN_GENOA,SEV_SNP_GEN_TURIN,verified_snp_chip_id,verified_snp_guest_svn,verified_snp_policy,verified_snp_version,verified_snp_report_data,verified_snp_measurement,verified_snp_reported_tcb,
 verify_tdx_quote_v4_with_crls, verified_tdx_qe_mrsigner,verified_tdx_qe_isvsvn,verified_tdx_mrtd,
 verified_tdx_report_data,verified_tdx_tee_tcb_svn,verified_tdx_mrseam,verified_tdx_mrsignerseam,
 verified_tdx_td_attributes,verified_tdx_seam_attributes,verified_tdx_xfam,verified_tdx_mrconfigid,
 verified_tdx_mrowner,verified_tdx_mrownerconfig,verified_tdx_rtmr0,verified_tdx_rtmr1,verified_tdx_rtmr2,verified_tdx_rtmr3}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let leaf:Slice[u8],let ca:Slice[u8])->u32 {
 var data=[8u8;64];
 var measurement=[9u8;48];
 if op==6u32 {data[0]=0u8;}
 if op==7u32 {measurement[0]=0u8;}
 if leaf.len>0usize {
  var generation=SEV_SNP_GEN_TURIN;
  var floor=0x8100000003020104u64;
  if op==0u32 || op==4u32 || op==5u32 || op>=20u32 {generation=SEV_SNP_GEN_MILAN_GENOA;floor=0x8103000000000201u64;}
  if op==2u32 || op==4u32 {generation=2u8;}
  if op==3u32 || op==5u32 {generation=255u8;}
  if op>=10u32 {floor=floor+(1u64<<((op%10u32) as u64 * 8u64));}
  return match verify_sev_snp_report_with_chain_ex(raw,leaf,ca,root,crl,1800000000u64,generation,data[..],measurement[..],floor){
   Option::None=>0u32,Option::Some(id)=>{
   let chip=verified_snp_chip_id(id);
   let r=verified_snp_report_data(id);
   let m=verified_snp_measurement(id);
   if verified_snp_reported_tcb(id)==floor && verified_snp_version(id)==(raw[0] as u32) && verified_snp_guest_svn(id)==5u32 && verified_snp_policy(id)==1u64 && ct_eq_bytes(chip[..],raw[416..480])==1u8 && ct_eq_bytes(r[..],data[..])==1u8 && ct_eq_bytes(m[..],measurement[..])==1u8 {1u32}else{2u32}
   }
  };
 }
 var signer=[7u8;32];
 let tcb=[3u8;16];
 var min_svn=6u16;
 var signer_len=32usize;
 if op==1u32 {signer[0]=0u8;}
 if op==2u32 {min_svn=7u16;}
 if op==3u32 {signer_len=31usize;}
 match verify_tdx_quote_v4_with_crls(raw,root,crl,ca,1800000000u64,data[..],measurement[..],signer[..signer_len],min_svn,tcb[..]){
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
        let mut entry = vec![number, date.clone()];
        match case {
            "indirect" => entry.push(seq(&[ext(
                &[85, 29, 29],
                false,
                &seq(&[der(164, &dn("other"))]),
            )])),
            "entry" => entry.push(seq(&[ext(&[85, 29, 99], true, &int(1))])),
            "good entry" => entry.push(seq(&[ext(&[85, 29, 99], false, &int(1))])),
            _ => {}
        }
        let tbs = seq(&[
            int(1),
            alg.clone(),
            dn(issuer),
            if case == "future" {
                der(23, b"280101000000Z")
            } else {
                date
            },
            next,
            seq(&[seq(&entry)]),
            der(160, &seq(&exts)),
        ]);
        self.signed(signer, tbs, alg)
    }
    // Pad an unknown noncritical extension, then select a 71-byte ECDSA
    // signature so the signed list lands exactly on the requested boundary.
    fn sized_crl(&self, issuer: &str, size: usize) -> Bytes {
        let alg = algo(false, false);
        let build = |padding| {
            seq(&[
                int(1),
                alg.clone(),
                dn(issuer),
                der(23, b"250101000000Z"),
                der(23, b"320101000000Z"),
                der(
                    160,
                    &seq(&[ext(&[85, 29, 99], false, &der(4, &vec![0; padding]))]),
                ),
            ])
        };
        let base = 64000;
        let overhead = 4 + build(base).len() + alg.len() + der(3, &[0; 72]).len() - base;
        let tbs = build(size - overhead);
        (0..64)
            .map(|_| self.signed(issuer, tbs.clone(), alg.clone()))
            .find(|list| list.len() == size)
            .expect("71-byte P-256 signature")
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
fn serial(n: u8) -> Bytes {
    let mut v = [0x80; 21];
    v[0] = 0;
    v[20] = n;
    der(2, &v)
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
            "QE signer" => q[898] ^= 1,
            "QE SVN" => q[1028] = 5,
            "report data" => q[568] ^= 1,
            "MRTD" => q[184] ^= 1,
            "product" => q[1026] = 3,
            "debug" => q[818] = 2,
            "last signer seam" => q[159] = 1,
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
const BAD_CRLS: [&str; 8] = [
    "delta", "scoped", "redirect", "critical", "indirect", "entry", "expired", "future",
];
fn no_crl_sign(path: u8) -> Vec<Bytes> {
    let mut fields = ca_ext(path);
    fields[1] = ext(&[85, 29, 15], true, &der(3, &[2, 4]));
    fields
}
fn amd(f: &Fixture) {
    let ark = f.key("ark", "4096");
    let ask = f.key("ask", "4096");
    let vcek = f.key("amd-leaf", "secp384r1");
    let root = f.cert("ark", "ark", &ark, int(1), &ca_ext(1));
    let ca = f.cert("ark", "ask", &ask, int(2), &no_crl_sign(0));
    let crl = f.crl("ark", int(9), true, "good entry");
    let cert = |fields: &[Bytes]| f.cert("ask", "vcek", &vcek, int(0), fields);
    let field = |suffix: &[u8], v: Bytes| {
        ext(
            &[&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat(),
            false,
            &v,
        )
    };
    let sign = |mut b: Bytes| {
        let mut s = f.scalars("amd-leaf", &b[..672], 48);
        s[..48].reverse();
        s[48..].reverse();
        b[672..720].copy_from_slice(&s[..48]);
        b[744..792].copy_from_slice(&s[48..]);
        b
    };
    for generation in [1, 0] {
        let turin = generation == 1;
        let mut b = vec![0; 1184];
        b[0] = 3;
        b[4] = 5;
        b[8] = 1;
        b[52] = 1;
        b[80..144].fill(8);
        b[144..192].fill(9);
        b[392] = if turin { 26 } else { 25 };
        b[393] = 1;
        let chip = vec![6; if turin { 8 } else { 64 }];
        b[416..416 + chip.len()].copy_from_slice(&chip);
        let mut fields = vec![field(&[1], int(generation)), field(&[4], chip.clone())];
        let mut components = vec![(1, 1), (2, 2), (3, 3), (8, 129)];
        if turin {
            components.push((9, 4));
            b[384..392].copy_from_slice(&[4, 1, 2, 3, 0, 0, 0, 129]);
        } else {
            b[384..392].copy_from_slice(&[1, 2, 0, 0, 0, 0, 3, 129]);
        }
        for &(id, n) in &components {
            fields.push(field(&[3, id], int(n)));
        }
        let leaf = cert(&fields);
        let raw = sign(b.clone());
        let check = |label: &str, op, report: &[u8], v: &[u8], list: &[u8], ok| {
            f.check(label, op, [report, &root, list, v, &ca], ok);
        };
        check("valid", generation, &raw, &leaf, &crl, true);
        check("optional", generation, &raw, &leaf, &[], true);
        for (op, tag) in [(2, 2), (3, 255)] {
            check(
                &format!("generation {tag}"),
                if turin { op } else { op + 2 },
                &raw,
                &leaf,
                &crl,
                false,
            );
        }
        let change = |off: usize, n: u8, ok| {
            let mut x = b.clone();
            x[off] = n;
            check(
                &format!("byte {off}={n}"),
                generation,
                &sign(x),
                &leaf,
                &crl,
                ok,
            );
        };
        change(0, 2, !turin);
        change(0, 4, false);
        change(0, 6, false);
        change(392, if turin { 25 } else { 26 }, false);
        change(393, 32, false);
        change(72, 4, false);
        let bad = |label: &str, x: &[Bytes]| check(label, generation, &raw, &cert(x), &crl, false);
        let mut x = fields.clone();
        x[0] = field(&[1], int(1 - generation));
        bad("version", &x);
        let mut x = fields.clone();
        x[1] = field(&[4], der(4, &chip));
        bad("nested", &x);
        let mut x = fields.clone();
        let mut wrong = chip.clone();
        wrong[7] ^= 1;
        x[1] = field(&[4], wrong);
        bad("chip", &x);
        for (i, &(id, n)) in components.iter().enumerate() {
            let mut x = fields.clone();
            x[i + 2] = field(&[3, id], int(n + 1));
            bad(&format!("SPL {id}"), &x);
        }
        let mut x = fields.clone();
        x.last_mut().unwrap().clone_from(&fields[2]);
        bad("duplicate replacing required SPL", &x);
        // Increase exactly one minimum byte. Keep the signed report and VCEK valid.
        for byte in 0..8 {
            check(
                "minimum",
                (if turin { 10 } else { 20 }) + byte,
                &raw,
                &leaf,
                &crl,
                false,
            );
        }
        change(393, 31, true);
        if !turin {
            change(393, 160, true);
            change(393, 175, true);
            change(393, 176, false);
            change(393, 161, true);
            change(386, 1, false);
            fields.push(field(&[3, 9], int(0)));
            bad("extra FMC", &fields);
            continue;
        }

        for off in 388..391 {
            change(off, 1, false);
        }
        change(479, 1, false);
        change(393, 0xA0, false);
        change(80, 0, false);
        change(144, 0, false);
        check("wrong report data", 6, &raw, &leaf, &crl, false);
        check("wrong measurement", 7, &raw, &leaf, &crl, false);
        let mut corrupt = raw.clone();
        corrupt[672] ^= 1;
        check("report signature", generation, &corrupt, &leaf, &crl, false);
        bad("missing FMC", &fields[..6]);
        let mut x = fields.clone();
        x[1] = field(&[4], b[416..480].to_vec());
        bad("long chip", &x);
        for case in BAD_CRLS {
            check(
                case,
                generation,
                &raw,
                &leaf,
                &f.crl("ark", int(9), true, case),
                false,
            );
        }
        check(
            "revoked ASK",
            generation,
            &raw,
            &leaf,
            &f.crl("ark", int(2), true, ""),
            false,
        );
    }
}
fn intel(f: &Fixture) {
    let pin = f.key("root", "prime256v1");
    let platform = f.key("platform", "prime256v1");
    let pck = f.key("pck", "prime256v1");
    let key = f.key("quote", "prime256v1");
    let root = f.cert("root", "root", &pin, int(1), &ca_ext(1));
    let id = [42, 134, 72, 134, 248, 77, 1, 13, 1];
    let sgx = seq(&[seq(&[oid(&[&id[..], &[1]].concat()), der(4, &[1; 16])])]);
    let leaf = f.cert(
        "platform",
        "pck",
        &pck,
        serial(3),
        &[
            dp(false),
            ext(&[85, 29, 15], true, &der(3, &[7, 128])),
            ext(&id, false, &sgx),
        ],
    );
    let chain = |fields: &[Bytes]| {
        [
            f.pem(&leaf),
            f.pem(&f.cert("root", "platform", &platform, serial(2), fields)),
        ]
        .concat()
    };
    let pem = chain(&ca_ext(0));
    let raw = f.quote(&key, &pem, "");
    let pck_crl = f.crl("platform", serial(9), false, "good entry");
    let ca_crl = f.crl("root", serial(9), false, "good entry");
    let check =
        |case: &str, q: &[u8], a: &[u8], b: &[u8], ok| f.check(case, 0, [q, &root, a, &[], b], ok);
    check("valid", &raw, &pck_crl, &ca_crl, true);
    for (op, label) in [
        (1, "wrong QE signer"),
        (2, "minimum QE SVN above signed SVN"),
        (3, "short QE signer"),
        (6, "wrong report data"),
        (7, "wrong MRTD"),
    ] {
        f.check(label, op, [&raw, &root, &pck_crl, &[], &ca_crl], false);
    }
    let mut corrupt = raw.clone();
    corrupt[636] ^= 1;
    check("quote signature", &corrupt, &pck_crl, &ca_crl, false);
    // The expected signer seam is now fixed at zero. Check both ends.
    check(
        "seam mismatch",
        &f.quote(&key, &pem, "last signer seam"),
        &pck_crl,
        &ca_crl,
        false,
    );
    check(
        "nonzero signer seam",
        &f.quote(&key, &pem, "signer seam"),
        &pck_crl,
        &ca_crl,
        false,
    );
    check("swap", &raw, &ca_crl, &pck_crl, false);
    for case in [
        "QE signer",
        "QE SVN",
        "report data",
        "MRTD",
        "product",
        "debug",
        "seam",
        "attributes",
        "module",
        "lower",
        "binding",
        "tail",
        "type",
        "newer",
    ] {
        check(
            case,
            &f.quote(&key, &pem, case),
            &pck_crl,
            &ca_crl,
            case == "newer",
        );
    }
    for (issuer, target, other) in [("platform", 3, &ca_crl), ("root", 2, &pck_crl)] {
        let reject = |case: &str, list: &[u8]| {
            let (a, b) = if target == 3 {
                (list, &ca_crl[..])
            } else {
                (&pck_crl[..], list)
            };
            check(&format!("{issuer} {case}"), &raw, a, b, false);
        };
        reject("empty", &[]);
        let full = f.sized_crl(issuer, 65536);
        if target == 3 {
            check("maximum PCK", &raw, &full, &ca_crl, true);
        } else {
            check("maximum CA", &raw, &pck_crl, &full, true);
        }
        reject("large", &f.sized_crl(issuer, 65537));
        reject("duplicate", other);
        reject("revoked", &f.crl(issuer, serial(target), false, ""));
        reject(
            "wrong signer",
            &f.crl_signed_by(issuer, "quote", serial(9), false, ""),
        );
        for case in BAD_CRLS {
            reject(case, &f.crl(issuer, serial(9), false, case));
        }
    }
    check(
        "CA usage",
        &f.quote(&key, &chain(&no_crl_sign(0)), ""),
        &pck_crl,
        &ca_crl,
        false,
    );
    let bad = f.cert("root", "root", &pin, int(1), &no_crl_sign(1));
    f.check("root usage", 0, [&raw, &bad, &pck_crl, &[], &ca_crl], false);
}
