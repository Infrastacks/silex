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
                "m117-{}-{:?}",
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
#[test]
fn pcs_identity_is_sealed() {
    let f = Fixture::new();
    let forge = "module m import std.tee {VerifiedTdxPcsIdentity}; fn forge()->VerifiedTdxPcsIdentity{VerifiedTdxPcsIdentity{seal:0u8}}";
    for mode in MODES {
        let (success, msg) = f.compile(mode, forge, 0);
        assert!(
            !success && msg.contains("E0308_PRIVATE_FIELD"),
            "{mode} {msg}"
        );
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
                "verify_tdx_quote_v4_with_pcs",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48]",
                98304,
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
import std.json {json_object_get_range}
import std.tls {TlsWireBuf}
import std.tee {verified_snp_launch_mit_vector,verified_snp_current_mit_vector,verified_tdx_pcs_tcb_eval_data_number,verified_tdx_pcs_qe_eval_data_number,verify_sev_snp_report_with_chain_ex,SEV_SNP_GEN_MILAN_GENOA,SEV_SNP_GEN_TURIN,verified_snp_chip_id,verified_snp_guest_svn,verified_snp_policy,verified_snp_version,verified_snp_report_data,verified_snp_measurement,verified_snp_reported_tcb,
 verify_tdx_quote_v4_with_pcs, verified_tdx_pcs_qe_mrsigner,verified_tdx_pcs_qe_isvsvn,verified_tdx_pcs_mrtd,
 verified_tdx_pcs_report_data,verified_tdx_pcs_tee_tcb_svn,verified_tdx_pcs_mrseam,verified_tdx_pcs_mrsignerseam,
 verified_tdx_pcs_td_attributes,verified_tdx_pcs_seam_attributes,verified_tdx_pcs_xfam,verified_tdx_pcs_mrconfigid,
 verified_tdx_pcs_mrowner,verified_tdx_pcs_mrownerconfig,verified_tdx_pcs_rtmr0,verified_tdx_pcs_rtmr1,verified_tdx_pcs_rtmr2,verified_tdx_pcs_rtmr3}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let leaf:Slice[u8],let ca:Slice[u8],let tcb:Slice[u8],let qe:Slice[u8])->u32 {
 if size_of[TlsWireBuf]() != 108680usize {return 3u32;}
 if op==99u32 {
  let key=b"key";
  return match json_object_get_range(raw,key[..]){
   Option::None=>0u32,Option::Some(r)=>if ct_eq_bytes(raw[r.start..r.start+r.len],root)==1u8 {1u32}else{2u32}
  };
 }
 var data=[8u8;64];
 var measurement=[9u8;48];
 if op==10u32 || op==11u32 {
  var generation=SEV_SNP_GEN_TURIN;
  var floor=0x8100000003020104u64;
  if op==10u32 {generation=SEV_SNP_GEN_MILAN_GENOA;floor=0x8103000000000201u64;}
  return match verify_sev_snp_report_with_chain_ex(raw,leaf,ca,root,crl,1800000000u64,generation,data[..],measurement[..],floor){
   Option::None=>0u32,Option::Some(id)=>{
   let launch=match verified_snp_launch_mit_vector(id){Option::None=>raw[0]!=5u8,Option::Some(v)=>raw[0]==5u8 && v==0x123456789abcdef0u64};
   let current=match verified_snp_current_mit_vector(id){Option::None=>raw[0]!=5u8,Option::Some(v)=>raw[0]==5u8 && v==0xfedcba9876543210u64};
   if !launch || !current {return 2u32;}
   let chip=verified_snp_chip_id(id);
   let r=verified_snp_report_data(id);
   let m=verified_snp_measurement(id);
   if verified_snp_reported_tcb(id)==floor && verified_snp_version(id)==(raw[0] as u32) && verified_snp_guest_svn(id)==5u32 && verified_snp_policy(id)==1u64 && ct_eq_bytes(chip[..],raw[416..480])==1u8 && ct_eq_bytes(r[..],data[..])==1u8 && ct_eq_bytes(m[..],measurement[..])==1u8 {1u32}else{2u32}
   }
  };
 }
 let signer=[7u8;32];
 var dl=64usize;
 var ml=48usize;
 if op==1u32 {data[0]=9u8;}
 if op==2u32 {measurement[0]=8u8;}
 if op==3u32 {dl=63usize;}
 if op==4u32 {ml=47usize;}
 match verify_tdx_quote_v4_with_pcs(raw,root,crl,ca,leaf,tcb,qe,1800000000u64,10u32,data[..dl],measurement[..ml]){
  Option::None=>0u32,
  Option::Some(id)=>{
   let s=verified_tdx_pcs_qe_mrsigner(id);
   let m=verified_tdx_pcs_mrtd(id);
   let r=verified_tdx_pcs_report_data(id);
   let t=verified_tdx_pcs_tee_tcb_svn(id);
   let a=verified_tdx_pcs_mrseam(id);
   let b=verified_tdx_pcs_mrsignerseam(id);
   let c=verified_tdx_pcs_mrconfigid(id);
   let d=verified_tdx_pcs_mrowner(id);
   let e=verified_tdx_pcs_mrownerconfig(id);
   let f=verified_tdx_pcs_rtmr0(id);
   let g=verified_tdx_pcs_rtmr1(id);
   let h=verified_tdx_pcs_rtmr2(id);
   let j=verified_tdx_pcs_rtmr3(id);
   if verified_tdx_pcs_tcb_eval_data_number(id)==12u32 && verified_tdx_pcs_qe_eval_data_number(id)==11u32 && verified_tdx_pcs_qe_isvsvn(id)==6u16 && ct_eq_bytes(s[..],signer[..])==1u8 && ct_eq_bytes(m[..],measurement[..])==1u8 && ct_eq_bytes(r[..],data[..])==1u8 && ct_eq_bytes(t[..],raw[48..64])==1u8 && ct_eq_bytes(a[..],raw[64..112])==1u8 &&
   ct_eq_bytes(b[..],raw[112..160])==1u8 &&
   ct_eq_bytes(c[..],raw[232..280])==1u8 &&
   ct_eq_bytes(d[..],raw[280..328])==1u8 &&
   ct_eq_bytes(e[..],raw[328..376])==1u8 &&
   ct_eq_bytes(f[..],raw[376..424])==1u8 &&
   ct_eq_bytes(g[..],raw[424..472])==1u8 &&
   ct_eq_bytes(h[..],raw[472..520])==1u8 &&
   ct_eq_bytes(j[..],raw[520..568])==1u8 && verified_tdx_pcs_td_attributes(id)==256u64 && verified_tdx_pcs_seam_attributes(id)==0u64 && verified_tdx_pcs_xfam(id)==3u64 {1u32}else{2u32}
  }
 }
}"#;
const DRIVER: &str = r"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
extern uint32_t probe(uint32_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
int main(int argc,char **argv){
 static uint8_t data[7][65537];
 size_t n[7];
 if(argc!=9)return 3;
 for(int i=0;i<7;i++){
  n[i]=atoi(argv[i+2]);
  if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
 }
 return probe(atoi(argv[1]),data[0],n[0],data[1],n[1],data[2],n[2],data[3],n[3],data[4],n[4],data[5],n[5],data[6],n[6]);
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
    fn check(&self, label: &str, op: u8, parts: [&[u8]; 7], ok: bool) {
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
        let tbs = Self::cert_tbs(
            issuer,
            dn(subject),
            key,
            number,
            extensions,
            b"340101000000Z",
        );
        self.signed(issuer, tbs, algo(issuer.starts_with('a'), true))
    }
    fn cert_tbs(
        issuer: &str,
        subject: Bytes,
        key: &[u8],
        number: Bytes,
        extensions: &[Bytes],
        until: &[u8],
    ) -> Bytes {
        let alg = algo(issuer.starts_with('a'), true);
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
        self.signed(
            issuer,
            Self::crl_tbs(issuer, number, 0),
            algo(issuer == "ark", true),
        )
    }
    fn crl_tbs(issuer: &str, number: Bytes, padding: usize) -> Bytes {
        let mut extensions = vec![ext(&[85, 29, 20], false, &int(5))];
        if padding > 0 {
            extensions.push(ext(&[42, 3, 4], false, &der(4, &vec![0; padding])));
        }
        let date = der(23, b"250101000000Z");
        seq(&[
            int(1),
            algo(issuer == "ark", true),
            dn(issuer),
            date.clone(),
            der(23, b"320101000000Z"),
            seq(&[seq(&[number, date])]),
            der(160, &seq(&extensions)),
        ])
    }
    fn sized_crl(&self, issuer: &str, size: usize) -> Bytes {
        // Account for DER headers and a 71-byte P-256 signature.
        let alg = algo(false, true);
        let sample = Self::crl_tbs(issuer, int(9), 1024);
        let overhead = seq(&[sample, alg.clone(), der(3, &[0; 72])]).len() - 1024;
        let tbs = Self::crl_tbs(issuer, int(9), size - overhead);
        // ECDSA integers vary in length. Keep the signed bytes intact.
        for _ in 0..64 {
            let crl = self.signed(issuer, tbs.clone(), alg.clone());
            if crl.len() == size {
                return crl;
            }
        }
        panic!("could not generate {size}-byte CRL")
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
    fn quote(&self, key: &[u8], pem: &[u8], version: u8, case: &str) -> Bytes {
        let mut q = vec![0; 1229];
        q[..8].copy_from_slice(&[4, 0, 2, 0, 129, 0, 0, 0]);
        q[48..64].fill(3);
        q[49] = version;
        q[112..160].fill(12);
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
            "miscselect" => q[786] = 1,
            "QE attributes" => q[818] = 1,
            "QE signer" => q[898] ^= 1,
            "QE SVN" => q[1028] = 5,
            "report data" => q[568] ^= 1,
            "MRTD" => q[184] ^= 1,
            "product" => q[1026] = 3,
            "QE debug" => q[818] = 2,
            "debug" => q[168] = 1,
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
            "" => {}
            _ => panic!("unknown quote mutation {case}"),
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
    let crl = f.crl("ark", int(9));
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
        b[0x160..0x180].fill(0x37);
        b[0x1f0..0x1f8].fill(0x55);
        b[0x1f8..0x200].copy_from_slice(&0x1234_5678_9abc_def0_u64.to_le_bytes());
        b[0x200..0x208].copy_from_slice(&0xfedc_ba98_7654_3210_u64.to_le_bytes());
        for version in [0, 1, 2, 3, 4, 5, 6] {
            let mut report = b.clone();
            report[0] = version;
            if version < 4 {
                report[0x208..0x2a0].fill(0x77);
            }
            if version == 2 {
                report[0x188] = 0;
            }
            let check = |label: &str, op, raw: Bytes, ok| {
                f.check(
                    label,
                    op + 10,
                    [&sign(raw), &root, &crl, &leaf, &ca, &[], &[]],
                    ok,
                );
            };
            check(
                &format!("SNP v{version}"),
                generation,
                report.clone(),
                matches!(version, 3 | 5) || version == 2 && !turin,
            );
            if version == 5 {
                check("generation mismatch", 1 - generation, report.clone(), false);
                for model in [31, 32, 159, 160, 175, 176] {
                    let mut probe = report.clone();
                    probe[393] = model;
                    check(
                        "v5 CPUID model",
                        generation,
                        probe,
                        model == 31 || !turin && (160..=175).contains(&model),
                    );
                }
                for off in [0x208, 0x29f] {
                    let mut bad = report.clone();
                    bad[off] = 1;
                    check("reserved", generation, bad, false);
                }
            }
        }
    }
}

#[test]
fn signed_evidence() {
    let f = Fixture::new();
    f.probes();
    amd(&f);
    intel(&f);
}

#[test]
fn json_ranges() {
    let f = Fixture::new();
    f.probes();
    let check = |doc: &[u8], value: &[u8], ok| {
        f.check("range", 99, [doc, value, &[], &[], &[], &[], &[]], ok);
    };
    for value in [
        r#"{"x":[1,{}],"s":"}"}"#,
        r#""text""#,
        r#"[1, [2], "a"]"#,
        "true",
        "null",
        "12.25",
        "{}",
        "[]",
    ] {
        check(
            format!(r#"{{"before":1, "key" :  {value}  ,"after":2}}"#).as_bytes(),
            value.as_bytes(),
            true,
        );
        check(
            format!(r#"{{"key":{value}}}"#).as_bytes(),
            value.as_bytes(),
            true,
        );
    }
    for doc in [
        r#"{"key":1,"key":2}"#,
        r#"{"key":1,"x":{"a":1,"a":2}}"#,
        r#"{"key":1}x"#,
        r#"{"key":1} "#,
        r#"{"key":[1,]}"#,
        r#"{"other":1}"#,
        r#"{"k\u0065y":1}"#,
    ] {
        check(doc.as_bytes(), &[], false);
    }
    for depth in [31, 32] {
        let value = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        check(
            format!(r#"{{"key":{value}}}"#).as_bytes(),
            value.as_bytes(),
            depth == 31,
        );
    }
    for len in [65536, 65537] {
        let doc = format!(r#"{{"key":{}1}}"#, " ".repeat(len - 9));
        assert_eq!(doc.len(), len);
        check(doc.as_bytes(), b"1", len == 65536);
    }
    check(b"\xef\xbb\xbf{\"key\":1}", &[], false);
    check(b"{\"key\":1,\"x\":\"\xff\"}", &[], false);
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
        r#"[{{"tcb":{{"isvsvn":{svn}}},"tcbStatus":"UpToDate"}},{{"tcb":{{"isvsvn":0}},"tcbStatus":"UpToDate"}}]"#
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

fn intel(f: &Fixture) {
    let pin = f.key("root", "prime256v1");
    let ca = f.key("platform", "prime256v1");
    let pck = f.key("pck", "prime256v1");
    let key = f.key("quote", "prime256v1");
    let signer = f.key("signer", "prime256v1");
    let root = f.cert("root", "root", &pin, int(1), &ca_ext(1));
    let intermediate = f.cert("root", "platform", &ca, int(2), &ca_ext(0));
    let usage = ext(&[85, 29, 15], true, &der(3, &[7, 128]));
    let name = "Intel SGX TCB Signing";
    let basic = ext(&[85, 29, 19], true, &seq(&[]));
    let normal = [basic.clone(), usage.clone()];
    let valid = b"340101000000Z";
    let expired = b"260101000000Z";
    let chain =
        |subject, serial, extensions: &[Bytes], until: &[u8], issuer_key: &str, anchor: &[u8]| {
            let tbs = Fixture::cert_tbs("root", subject, &signer, int(serial), extensions, until);
            [
                f.pem(&f.signed(issuer_key, tbs, algo(false, true))),
                f.pem(anchor),
            ]
            .concat()
        };
    let signing = chain(dn(name), 4, &normal, valid, "root", &root);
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
    let envelope = |field: &str, body: &str| {
        let sig = hex(&f.scalars("signer", body.as_bytes(), 32));
        format!(r#"{{"{field}" : {body} , "signature":"{sig}"}}"#)
    };
    let dates = r#""issueDate":"2025-01-01T00:00:00Z","nextUpdate":"2030-01-01T00:00:00Z""#;
    let qe_body = format!(
        r#"{{"id":"TD_QE","version":2,{dates},"tcbEvaluationDataNumber":11,"mrsigner":"{}","isvprodid":2,"attributes":"{}","attributesMask":"{}","miscselect":"00000000","miscselectMask":"ffffffff","tcbLevels":{}}}"#,
        "07".repeat(32),
        "00".repeat(16),
        "ff".repeat(16),
        levels(6)
    );
    let qe = envelope("enclaveIdentity", &qe_body);
    let identity = format!(
        r#"{{"id":"TDX_01",{},"tcbLevels":{}}}"#,
        module(),
        levels(3)
    );
    let body = |v| {
        format!(
            r#"{{"id":"TDX", "version":3,{dates},"tcbEvaluationDataNumber":12,"tcbType":0,"fmspc":"010203040506","pceId":"0001","tdxModule":{{{}}},"tcbLevels":{},"tdxModuleIdentities":[{identity}]}}"#,
            module(),
            platform(v)
        )
    };
    let raw = f.quote(&key, &certs, 0, "");
    let versioned = f.quote(&key, &certs, 1, "");
    let base = body(0);
    let v1 = body(1);
    let info = envelope("tcbInfo", &base);
    let info1 = envelope("tcbInfo", &v1);
    let check = |label: &str, q: &[u8], t: &str, e: &str, ok| {
        f.check(
            label,
            0,
            [
                q,
                &root,
                &pck_crl,
                &signing,
                &crl,
                t.as_bytes(),
                e.as_bytes(),
            ],
            ok,
        );
    };
    check("base", &raw, &info, &qe, true);
    check("version 1", &versioned, &info1, &qe, true);

    let misc = f.quote(&key, &certs, 0, "miscselect");
    check("MISCSELECT bit 0", &misc, &info, &qe, false);
    let qe_policy = |from: &str, to: &str| {
        let changed = qe_body.replacen(from, to, 1);
        assert_ne!(changed, qe_body);
        envelope("enclaveIdentity", &changed)
    };
    check(
        "masked MISCSELECT bit 0",
        &misc,
        &info,
        &qe_policy(
            r#""miscselectMask":"ffffffff""#,
            r#""miscselectMask":"FEFFFFFF""#,
        ),
        true,
    );
    check(
        "required MISCSELECT bit 0",
        &misc,
        &info,
        &qe_policy(r#""miscselect":"00000000""#, r#""miscselect":"01000000""#),
        true,
    );
    check(
        "reversed MISCSELECT mask rejected",
        &misc,
        &info,
        &qe_policy(
            r#""miscselectMask":"ffffffff""#,
            r#""miscselectMask":"FFFFFFFE""#,
        ),
        false,
    );
    check(
        "reversed MISCSELECT value rejected",
        &misc,
        &info,
        &qe_policy(r#""miscselect":"00000000""#, r#""miscselect":"00000001""#),
        false,
    );
    let inputs: [&[u8]; 7] = [
        &raw,
        &root,
        &pck_crl,
        &signing,
        &crl,
        info.as_bytes(),
        qe.as_bytes(),
    ];
    for op in 1..=4 {
        f.check("caller binding", op, inputs, false);
    }
    let reject = |label: &str, index: usize, value: &[u8]| {
        assert_ne!(value, inputs[index], "{label}");
        let mut args = inputs;
        args[index] = value;
        f.check(label, 0, args, false);
    };
    for case in [
        "QE signer",
        "report data",
        "MRTD",
        "product",
        "last signer seam",
        "signer seam",
        "attributes",
        "binding",
        "tail",
        "type",
        "module",
        "lower",
    ] {
        reject(case, 0, &f.quote(&key, &certs, 0, case));
    }
    let quote = |case| f.quote(&key, &certs, 0, case);
    check("newer", &quote("newer"), &info, &qe, true);
    // The default policy has a fallback for SVN 0. Raise it for this case.
    let floor = qe_policy(r#""isvsvn":0"#, r#""isvsvn":6"#);
    check("QE SVN floor", &raw, &info, &floor, true);
    check("QE SVN", &quote("QE SVN"), &info, &floor, false);
    let permissive_qe = qe_policy(&"ff".repeat(16), &"00".repeat(16));
    let permissive_info = envelope("tcbInfo", &base.replace(&"ff".repeat(8), &"00".repeat(8)));
    check("zero masks", &raw, &permissive_info, &permissive_qe, true);
    for case in ["debug", "QE debug", "seam"] {
        check(case, &quote(case), &permissive_info, &permissive_qe, false);
    }
    let attrs = quote("QE attributes");
    check("unmasked QE attributes", &attrs, &info, &qe, false);
    check(
        "masked QE attributes",
        &attrs,
        &info,
        &qe_policy("ff", "fe"),
        true,
    );
    let skip = |levels: String| levels.replacen("UpToDate", "Revoked", 1);
    check(
        "skip higher QE SVN",
        &raw,
        &info,
        &qe_policy(&levels(6), &skip(levels(7))),
        true,
    );
    let higher = skip(platform(0).replacen(r#""svn":5"#, r#""svn":6"#, 1));
    check(
        "skip higher platform component",
        &raw,
        &envelope("tcbInfo", &base.replace(&platform(0), &higher)),
        &qe,
        true,
    );
    check(
        "skip higher module SVN",
        &versioned,
        &envelope("tcbInfo", &v1.replace(&levels(3), &skip(levels(4)))),
        &qe,
        true,
    );
    for offset in [636, 1154] {
        let mut q = raw.clone();
        q[offset] ^= 1;
        reject("quote or QE signature", 0, &q);
    }
    let bad_leaf =
        |label: &str, subject, serial, extensions: &[Bytes], until: &[u8], issuer_key: &str| {
            reject(
                label,
                3,
                &chain(subject, serial, extensions, until, issuer_key, &root),
            );
        };
    let cn = seq(&[oid(&[85, 4, 3]), der(12, name.as_bytes())]);
    let ou = seq(&[oid(&[85, 4, 11]), der(12, b"x")]);
    // DER SET OF sorts the shorter OU before the CN.
    let combined = seq(&[der(49, &[ou.clone(), cn.clone()].concat())]);
    bad_leaf(
        "multi-attribute signing RDN",
        combined,
        4,
        &normal,
        valid,
        "root",
    );
    let separate = chain(
        seq(&[der(49, &ou), der(49, &cn)]),
        4,
        &normal,
        valid,
        "root",
        &root,
    );
    let mut separate_args = inputs;
    separate_args[3] = &separate;
    f.check("OU and CN in separate RDNs", 0, separate_args, true);
    let rdn = der(49, &cn);
    bad_leaf(
        "two signing CNs",
        seq(&[rdn.clone(), rdn]),
        4,
        &normal,
        valid,
        "root",
    );
    bad_leaf(
        "wrong signing CN",
        dn("Intel SGX PCK Processor CA"),
        4,
        &normal,
        valid,
        "root",
    );
    bad_leaf(
        "CA signer",
        dn(name),
        4,
        &[
            ext(&[85, 29, 19], true, &seq(&[der(1, &[255])])),
            usage.clone(),
        ],
        valid,
        "root",
    );
    bad_leaf(
        "missing signer usage",
        dn(name),
        4,
        std::slice::from_ref(&basic),
        valid,
        "root",
    );
    bad_leaf(
        "signer keyCertSign",
        dn(name),
        4,
        &[basic.clone(), ext(&[85, 29, 15], true, &der(3, &[2, 132]))],
        valid,
        "root",
    );
    bad_leaf("zero signer serial", dn(name), 0, &normal, valid, "root");
    bad_leaf("expired signer", dn(name), 4, &normal, expired, "root");
    bad_leaf("wrong signing key", dn(name), 4, &normal, valid, "platform");
    let mut critical = normal.to_vec();
    critical.push(ext(&[42, 3, 4], true, &der(5, &[])));
    bad_leaf(
        "unknown critical signer extension",
        dn(name),
        4,
        &critical,
        valid,
        "root",
    );
    let old_root = f.signed(
        "root",
        Fixture::cert_tbs("root", dn("root"), &pin, int(1), &ca_ext(1), expired),
        algo(false, true),
    );
    let old_chain = chain(dn(name), 4, &normal, valid, "root", &old_root);
    let mut old = inputs;
    old[1] = &old_root;
    old[3] = &old_chain;
    f.check("expired pinned root", 0, old, false);
    reject("revoked signer", 4, &f.crl("root", int(4)));
    reject("revoked intermediate", 4, &f.crl("root", int(2)));
    reject("revoked PCK", 2, &f.crl("platform", int(3)));
    reject("signer trailing", 3, &[&signing[..], b"x"].concat());
    reject(
        "signer extra cert",
        3,
        &[signing.clone(), f.pem(&root)].concat(),
    );
    reject(
        "missing pin",
        3,
        &signing[..signing.len() - f.pem(&root).len()],
    );
    for (i, max) in [(2, 65536), (3, 8192), (4, 65536), (5, 65536), (6, 32768)] {
        reject("empty", i, &[]);
        for size in [max, max + 1] {
            let padded = match i {
                2 => f.sized_crl("platform", size),
                4 => f.sized_crl("root", size),
                3 => {
                    let mut pem = signing.clone();
                    pem.resize(size, b' ');
                    pem
                }
                _ => {
                    // Whitespace inside the envelope leaves the signed range intact.
                    let mut json = vec![b'{'];
                    json.resize(1 + size - inputs[i].len(), b' ');
                    json.extend_from_slice(&inputs[i][1..]);
                    json
                }
            };
            assert_eq!(padded.len(), size);
            let mut args = inputs;
            args[i] = &padded;
            f.check(&format!("input {i} size {size}"), 0, args, size == max);
        }
    }

    for (i, field, doc, original) in [
        (5, "tcbInfo", &info, &base),
        (6, "enclaveIdentity", &qe, &qe_body),
    ] {
        let invalid = |label: &str, body: String| {
            assert_ne!(&body, original);
            reject(label, i, envelope(field, &body).as_bytes());
        };
        invalid("expired", original.replace("2030-", "2026-"));
        invalid("future", original.replace("2025-", "2028-"));
        invalid("bad day", original.replace("2025-01-01", "2025-02-29"));
        invalid("bad time", original.replace("00:00:00Z", "00:00:60Z"));
        invalid(
            "old evaluation",
            original.replace(
                if i == 5 { "Number\":12" } else { "Number\":11" },
                "Number\":9",
            ),
        );
        invalid(
            "duplicate signed key",
            original.replacen('{', r#"{"x":1,"x":2,"#, 1),
        );
        invalid(
            "nested escaped key",
            original.replacen('{', r#"{"metadata":{"x\u0041":1},"#, 1),
        );
        invalid("wrong id", original.replacen(r#""id":""#, r#""id":"X"#, 1));
        invalid(
            "wrong version",
            original.replacen(r#""version":"#, r#""version":9"#, 1),
        );
        let mut sig = doc.as_bytes().to_vec();
        let at = doc.find(r#""signature":""#).unwrap() + 13;
        sig[at] = if sig[at] == b'0' { b'1' } else { b'0' };
        reject("signature", i, &sig);
        reject(
            "signed whitespace changed",
            i,
            doc.replacen(r#"{"id""#, r#"{ "id""#, 1).as_bytes(),
        );
        reject(
            "escaped key",
            i,
            doc.replacen(
                field,
                if i == 5 {
                    r"tcb\u0049nfo"
                } else {
                    r"enclave\u0049dentity"
                },
                1,
            )
            .as_bytes(),
        );
        reject(
            "duplicate key",
            i,
            format!(
                "{},{}",
                &doc[..doc.len() - 1],
                doc.rsplit_once(", ").unwrap().1
            )
            .as_bytes(),
        );
        reject(
            "extra key",
            i,
            doc.replacen('{', r#"{"x":0,"#, 1).as_bytes(),
        );
        reject("BOM", i, format!("\u{feff}{doc}").as_bytes());
        reject("trailing", i, format!("{doc}x").as_bytes());
        reject("trailing space", i, format!("{doc} ").as_bytes());
    }
    let bad_qe = |label: &str, from: &str, to: &str| {
        let b = qe_body.replacen(from, to, 1);
        assert_ne!(b, qe_body);
        reject(label, 6, envelope("enclaveIdentity", &b).as_bytes());
    };
    for status in ["Revoked", "OutOfDate"] {
        bad_qe(status, "UpToDate", status);
    }
    bad_qe("QE signer", "0707", "0706");
    bad_qe("product", "prodid\":2", "prodid\":3");
    bad_qe("attributes", "attributes\":\"00", "attributes\":\"01");
    bad_qe("miscselect", "miscselect\":\"00", "miscselect\":\"01");
    bad_qe("empty levels", &levels(6), "[]");
    bad_qe(
        "no eligible QE level",
        &levels(6),
        r#"[{"tcb":{"isvsvn":7},"tcbStatus":"UpToDate"}]"#,
    );
    let repeat =
        |items: &str, n: usize| format!("[{}]", vec![&items[1..items.len() - 1]; n].join(","));
    bad_qe("too many QE levels", &levels(6), &repeat(&levels(6), 17));
    let bad_tcb = |label: &str, version: bool, b: String| {
        assert_ne!(&b, if version { &v1 } else { &base });
        check(
            label,
            if version { &versioned } else { &raw },
            &envelope("tcbInfo", &b),
            &qe,
            false,
        );
    };
    for (label, from, to) in [
        ("base signer", "0c0c", "0d0c"),
        ("base attributes", "attributes\":\"00", "attributes\":\"01"),
        ("platform first match", "UpToDate", "OutOfDate"),
        ("fmspc", "010203040506", "010203040507"),
        ("pceId", "0001\"", "0002\""),
        ("type", "tcbType\":0", "tcbType\":1"),
    ] {
        bad_tcb(label, false, base.replacen(from, to, 1));
    }
    bad_tcb(
        "no platform match",
        false,
        base.replace("pcesvn\":", "pcesvn\":9"),
    );
    bad_tcb("SGX component", false, base.replace("svn\":5", "svn\":6"));
    bad_tcb("TDX component", true, v1.replace("\"svn\":3", "\"svn\":4"));
    bad_tcb("missing module", true, v1.replace("TDX_01", "TDX_02"));
    bad_tcb(
        "duplicate module",
        true,
        v1.replace(&identity, &format!("{identity},{identity}")),
    );
    bad_tcb(
        "platform first match index 2",
        true,
        v1.replacen("UpToDate", "OutOfDate", 1),
    );
    for (label, from, to) in [
        ("module signer", "0c0c", "0d0c"),
        (
            "module attributes",
            "attributes\":\"00",
            "attributes\":\"01",
        ),
        ("module first match", "UpToDate", "OutOfDate"),
    ] {
        bad_tcb(
            label,
            true,
            v1.replace(&identity, &identity.replacen(from, to, 1)),
        );
    }
    bad_tcb(
        "too many module levels",
        true,
        v1.replace(&levels(3), &repeat(&levels(3), 17)),
    );
    bad_tcb(
        "too many identities",
        true,
        v1.replace(
            &identity,
            &format!(
                "{identity},{}",
                vec![identity.replace("TDX_01", "TDX_02"); 32].join(",")
            ),
        ),
    );
    let compact = platform(0).replace(r#",{"svn":3}"#, "");
    bad_tcb(
        "short component vector",
        false,
        base.replace(&platform(0), &compact),
    );
    bad_tcb(
        "too many platform levels",
        false,
        base.replace(&platform(0), &repeat(&platform(0), 33)),
    );
    let sgx = ext(&id, false, &seq(&fields));
    for (label, extensions) in [
        ("missing SGX extension", vec![usage.clone()]),
        (
            "duplicate SGX extension",
            vec![usage.clone(), sgx.clone(), sgx],
        ),
    ] {
        reject(label, 0, &f.quote(&key, &pck_chain(&extensions), 0, ""));
    }
    for (label, index, suffix, bytes) in [
        ("short PCEID", 2, 3, &[0][..]),
        ("long PCEID", 2, 3, &[0, 1, 0][..]),
        ("short FMSPC", 3, 4, &[1, 2, 3, 4, 5][..]),
        ("long FMSPC", 3, 4, &[1, 2, 3, 4, 5, 6, 0][..]),
    ] {
        let mut bad = fields.clone();
        bad[index] = pair(&[suffix], der(4, bytes));
        reject(label, 0, &f.quote(&key, &pem(&bad), 0, ""));
    }
    for index in 1..4 {
        let mut bad = fields.clone();
        bad.remove(index);
        reject("missing SGX field", 0, &f.quote(&key, &pem(&bad), 0, ""));
        let mut bad = fields.clone();
        bad.push(fields[index].clone());
        reject("duplicate SGX field", 0, &f.quote(&key, &pem(&bad), 0, ""));
    }
    for case in ["missing", "duplicate", "overflow", "pcesvn", "trailing"] {
        let mut bad = fields.clone();
        let mut t = parts.clone();
        match case {
            "missing" => {
                t.remove(0);
            }
            "duplicate" => t[0].clone_from(&parts[1]),
            "overflow" => t[0] = pair(&[2, 1], der(2, &[1, 0])),
            "pcesvn" => t[16] = pair(&[2, 17], der(2, &[1, 0, 0])),
            _ => t.push(int(1)),
        }
        bad[1] = pair(&[2], seq(&t));
        reject(case, 0, &f.quote(&key, &pem(&bad), 0, ""));
    }
}
