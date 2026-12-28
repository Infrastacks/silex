#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};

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
                "m115-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

#[test]
fn delegation_diagnostic() {
    let f = Fixture::new();
    let p = &f.0;
    fs::create_dir_all(p.join("vendor/lib")).unwrap();
    let grants = r#"capabilities=["Declassify"]"#;
    fs::write(
        p.join("vendor/lib/silex.toml"),
        format!("[policy]\n{grants}"),
    )
    .unwrap();
    fs::write(
        p.join("silex.toml"),
        format!("[policy]\ncapabilities=[]\n[dependencies]\nlib={{path=\"vendor/lib\",{grants}}}"),
    )
    .unwrap();
    // A second, eligible service lets the graph check pass so the same
    // denial is also tested on concrete calls in the soundness checker.
    for sibling in ["", "pub fn eligible(let root:RootCap){}"] {
        for (extra, arg, specialized) in [
            ("let other:Slice[u8]", "other", true),
            ("inout second:MutSlice[u8]", "inout second", true),
            ("let other:RootCap", "root", false),
            ("", "", false),
            ("nested", "", true),
            ("associated", "", true),
        ] {
            let import = if extra == "associated" {
                "Service"
            } else {
                "call"
            };
            let (service, caller) = if matches!(extra, "nested" | "associated") {
                let service = "pub fn call(let root:RootCap,inout dst:MutSlice[u8])->u8{let d=cap_declassify(root);1u8}";
                let (decl, owner) = if extra == "associated" {
                    (
                        format!("pub struct Service {{ value:u8 }} impl Service {{ {service} }}"),
                        "Service::",
                    )
                } else {
                    (service.to_owned(), "")
                };
                (
                    decl,
                    format!(
                        "fn f(let root:RootCap,inout dst:MutSlice[u8]){{let values=[{owner}call(root,inout dst)];}}"
                    ),
                )
            } else if extra.is_empty() {
                (
                    "pub fn call(let root:RootCap){let d=cap_declassify(root);}".to_owned(),
                    "fn f(let root:RootCap){let d=cap_declassify(root);}".to_owned(),
                )
            } else {
                (
                    format!(
                        "pub fn call(let root:RootCap,inout dst:MutSlice[u8],{extra}){{let d=cap_declassify(root);}}"
                    ),
                    format!(
                        "fn f(let root:RootCap,inout dst:MutSlice[u8],{extra}){{call(root,inout dst,{arg});}}"
                    ),
                )
            };
            fs::write(
                p.join("vendor/lib/lib.sx"),
                format!("module lib.service {service} {sibling}"),
            )
            .unwrap();
            fs::write(
                p.join("main.sx"),
                format!("module app import lib.service {{{import}}}; {caller}"),
            )
            .unwrap();
            let cli = |args: &[&str]| {
                Command::new(env!("CARGO_BIN_EXE_silexc"))
                    .current_dir(p)
                    .env("SILEX_CACHE_DIR", "")
                    .args(args)
                    .output()
                    .unwrap()
            };
            let lock = cli(&["lock", "."]);
            assert!(lock.status.success(), "{lock:?}");
            let out = cli(&["check", ".", "--locked", "--diag=json", "--no-cache"]);
            let msg = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !out.status.success() && msg.contains("E0503_MANIFEST_CAP_DENIED"),
                "{msg}"
            );
            let generic = "Check the capability grant in the package manifest.";
            if specialized {
                assert!(
                    msg.contains("'dst'") && !msg.contains("'other'") && msg.contains("inout"),
                    "{msg}"
                );
                assert_eq!(msg.contains("'second'"), arg.contains("second"));
                assert!(
                    msg.contains(r#""suggested_fix":"Avoid inout"#)
                        && msg.contains("local buffer")
                        && msg.contains("return")
                        && !msg.contains(generic),
                    "{msg}"
                );
            } else {
                assert!(
                    msg.contains(&format!(r#""suggested_fix":"{generic}""#)),
                    "{msg}"
                );
            }
        }
    }
}
const MODES: [&str; 2] = ["--dev", "--release"];
const DRIVER: &str = r"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
extern uint32_t probe(const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,
 const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
int main(int argc,char **argv){
 static uint8_t data[8][65537];
 size_t n[8];
 if(argc!=9)return 3;
 for(int i=0;i<8;i++){
  n[i]=atoi(argv[i+1]);
  if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
 }
 return probe(data[0],n[0],data[1],n[1],data[2],n[2],data[3],n[3],data[4],n[4],
              data[5],n[5],data[6],n[6],data[7],n[7]);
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
    fn build(&self, mode: &str, src: &str, exe: bool, private: bool) {
        fs::write(self.0.join("m.sx"), src).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "")
            .args([
                "build",
                "m.sx",
                mode,
                "--diag=json",
                "--no-cache",
                "--max-stack-bytes=73728",
                if exe { "--emit=exe" } else { "--emit=obj" },
            ])
            .output()
            .unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        if private {
            assert!(
                !o.status.success() && msg.contains("E0308_PRIVATE_FIELD"),
                "{msg}"
            );
            return;
        }
        assert!(o.status.success(), "{mode} {msg}");
        if exe {
            // The compiler propagates an unknown frame or unresolved edge to
            // the entry total as "unbounded". Require numeric values for both.
            assert!(msg.contains("\"host_stack\":[{\"entry\":\"main\""));
            assert!(!msg.contains("unbounded") && !msg.contains("\"frame_bytes\":null"));
            let stack = msg
                .split_once("\"max_call_chain_bytes\":")
                .unwrap()
                .1
                .split([',', '}'])
                .next()
                .unwrap()
                .parse::<usize>()
                .expect("all frames and edges must be known");
            eprintln!("{mode} stack {stack}");
            assert!(stack > 0 && stack <= 73728, "{msg}");
        }
    }
    fn probes(&self) {
        fs::write(self.0.join("driver.c"), DRIVER).unwrap();
        for mode in MODES {
            self.build(mode, STACK, true, false);
            self.build(mode,"module m import std.tee {VerifiedBlackwellGpuIdentity}; fn forge()->VerifiedBlackwellGpuIdentity{VerifiedBlackwellGpuIdentity{seal:0u8}}",false,true);
            self.build(mode, PROBE, false, false);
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
    fn check(&self, label: &str, parts: [&[u8]; 5], ok: bool) {
        let [raw, root, a, b, want] = parts;
        self.check_slices(
            label,
            [
                raw,
                root,
                a,
                b,
                &want[..161],
                &want[161..193],
                &want[193..],
                &want[..48],
            ],
            ok,
        );
    }
    fn check_slices(&self, label: &str, parts: [&[u8]; 8], ok: bool) {
        for mode in MODES {
            let mut cmd = Command::new(self.0.join(format!("probe{mode}")));
            cmd.args(parts.map(|p| p.len().to_string()));
            let o = run(cmd, &parts.concat());
            assert_eq!(
                o.status.code(),
                Some(i32::from(ok)),
                "{mode} {label} {} {}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
}

const STACK: &str = r"module m
import std.tee {verify_blackwell_gpu_evidence_v1}
fn main(sink root:RootCap)->i32{
 let b=[0u8;48];
 match verify_blackwell_gpu_evidence_v1(b[..],b[..],b[..],b[..],1800000000u64,b[..32],b[..],b[..]){
 Option::None=>0i32,Option::Some(id)=>1i32}
}";
const PROBE: &str = r#"module m
import std.tee {verify_blackwell_gpu_evidence_v1,VerifiedBlackwellGpuIdentity}
export "C" fn probe(let raw:Slice[u8],let root:Slice[u8],let a:Slice[u8],let b:Slice[u8],let want:Slice[u8],
 let expected_nonce:Slice[u8],let expected_fwid:Slice[u8],let expected_record:Slice[u8])->u32 {
 let nonce=[7u8;32];
 match verify_blackwell_gpu_evidence_v1(raw,root,a,b,1800000000u64,expected_nonce,expected_fwid,expected_record){
 Option::None=>0u32,
 Option::Some(id)=>{
 let n=id.nonce();
 let r=id.responder_nonce();
 let m=id.measurement_record_sha384();
 let o=id.opaque_data_sha384();
 let f=id.fwid();
 let h=id.leaf_cert_sha256();
 let env=id.envelope_sha256();
 let responder=[8u8;32];
 let fw=[9u8;48];
 if ct_eq_bytes(env[..],want[129..161])==1u8 && id.unverified_device_ordinal()==3u32 && id.measurement_block_count()==want[128] && ct_eq_bytes(n[..],nonce[..])==1u8 && ct_eq_bytes(r[..],responder[..])==1u8 && ct_eq_bytes(m[..],want[..48])==1u8 && ct_eq_bytes(o[..],want[48..96])==1u8 && ct_eq_bytes(f[..],fw[..])==1u8 && ct_eq_bytes(h[..],want[96..128])==1u8 {1u32}else{2u32}
 }}
}"#;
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
    fn cert(
        &self,
        name: &str,
        parent: &str,
        spki: &[u8],
        serial: u8,
        extensions: &[Bytes],
        case: &str,
    ) -> Bytes {
        let strong = case != "sha256 cert";
        let tbs = seq(&[
            der(160, &int(2)),
            int(serial),
            algo(strong),
            dn(if case == "wrong issuer" {
                "other"
            } else {
                parent
            }),
            seq(&[
                der(
                    23,
                    if case == "future" {
                        b"280101000000Z"
                    } else {
                        b"240101000000Z"
                    },
                ),
                der(
                    23,
                    if case == "expired" {
                        b"260101000000Z"
                    } else {
                        b"350101000000Z"
                    },
                ),
            ]),
            dn(name),
            spki.to_vec(),
            der(163, &seq(extensions)),
        ]);
        self.signed(
            if case == "other signer" {
                "other"
            } else {
                parent
            },
            tbs,
            strong,
        )
    }
    fn certificate(&self, index: usize, key: &[u8], case: &str) -> Bytes {
        let names = ["leaf", "brom", "device", "intermediate", "root"];
        let constraints = if case == "leaf ca" {
            seq(&[der(1, &[255])])
        } else if index == 0 || case == "ca false" {
            seq(&[])
        } else {
            let path = if case == "path" { index - 2 } else { index - 1 };
            seq(&[der(1, &[255]), int(u8::try_from(path).unwrap())])
        };
        let mut extensions = vec![];
        if case != "missing constraints" {
            extensions.push(ext(
                &[85, 29, 19],
                case != "noncritical constraints",
                &constraints,
            ));
        }
        let bits = match case {
            "no sign" => [1, 2],
            "no crl" => [2, 4],
            "leaf ca usage" => [2, 132],
            "no digital" => [5, 32],
            _ if index == 0 => [7, 128],
            _ if index < 3 => [2, 4],
            _ => [1, 6],
        };
        if case != "missing usage" {
            extensions.push(ext(&[85, 29, 15], true, &der(3, &bits)));
        }
        let dice = ext(
            &[103, 129, 5, 5, 4, 1, 1],
            !matches!(case, "noncritical" | "dice ca"),
            &dice(case),
        );
        if index == 0 && case != "missing" {
            extensions.push(dice.clone());
        }
        match case {
            "duplicate" | "dice ca" => extensions.push(dice),
            "unknown" => extensions.push(ext(&[42, 3, 5], true, &int(1))),
            "hopper" | "multi" => extensions.push(ext(
                &[103, 129, 5, 5, 4, if case == "hopper" { 1 } else { 5 }],
                false,
                &seq(&[]),
            )),
            "large" => extensions.push(ext(&[42, 3, 6], false, &der(4, &[0; 1600]))),
            _ => (),
        }
        self.cert(
            names[index],
            match case {
                "three certs" => "intermediate",
                "four certs" => "device",
                _ => names[(index + 1).min(4)],
            },
            key,
            if case == "zero serial" {
                0
            } else {
                5 - u8::try_from(index).unwrap()
            },
            &extensions,
            case,
        )
    }
    fn crl(&self, issuer: &str, case: &str) -> Bytes {
        let strong = case == "sha384";
        let mut fields = vec![int(1), algo(strong), dn(issuer), der(23, b"260101000000Z")];
        if case != "no next" {
            fields.push(der(
                23,
                match case {
                    "expired" => b"260201000000Z",
                    "equal" => b"270115080000Z",
                    _ => b"300101000000Z",
                },
            ));
        }
        let mut entry = vec![
            int(if case == "revoked" {
                if issuer == "root" { 2 } else { 3 }
            } else {
                99
            }),
            der(23, b"260101000000Z"),
        ];
        if matches!(case, "indirect" | "entry critical") {
            entry.push(seq(&[ext(
                &[85, 29, if case == "indirect" { 29 } else { 100 }],
                case == "entry critical",
                &seq(&[der(164, &dn("other"))]),
            )]));
        }
        fields.push(seq(&[seq(&entry)]));
        let mut extensions = vec![ext(&[85, 29, 20], false, &int(1))];
        match case {
            "delta" => extensions.push(ext(&[85, 29, 27], false, &int(1))),
            "idp" => extensions.push(ext(&[85, 29, 28], false, &seq(&[der(132, &[255])]))),
            "critical" => extensions.push(ext(&[42, 3, 6], true, &int(1))),
            _ => (),
        }
        if matches!(case, "at limit" | "over limit") {
            // Adjust a non-critical extension for the variable DER signature length.
            let target = if case == "at limit" { 65536 } else { 65537 };
            let mut padding = 65000;
            for _ in 0..64 {
                extensions.push(ext(&[42, 3, 7], false, &der(4, &vec![0; padding])));
                fields.push(der(160, &seq(&extensions)));
                let crl = self.signed(issuer, seq(&fields), strong);
                if crl.len() == target {
                    return crl;
                }
                padding = padding + target - crl.len();
                fields.pop();
                extensions.pop();
            }
            panic!("could not construct {target}-byte signed CRL");
        }
        fields.push(der(160, &seq(&extensions)));
        self.signed(
            if case == "wrong signer" {
                "leaf"
            } else {
                issuer
            },
            seq(&fields),
            strong,
        )
    }
    fn report(&self, record: &[u8], opaque: &[u8], count: u8, changes: &[(usize, u8)]) -> Bytes {
        let mut r = vec![17, 224, 1, 255];
        r.extend([7; 32]);
        r.extend([3, 17, 96, 0, 3, count]);
        r.extend(&record.len().to_le_bytes()[..3]);
        r.extend(record);
        r.extend([8; 32]);
        r.extend(u16::try_from(opaque.len()).unwrap().to_le_bytes());
        r.extend(opaque);
        for &(i, v) in changes {
            r[i] = v;
        }
        let sig = self.openssl(&["dgst", "-sha384", "-sign", "leaf"], &r);
        let mut p = 2;
        for _ in 0..2 {
            assert_eq!(sig[p], 2);
            let end = p + 2 + usize::from(sig[p + 1]);
            let scalar = &sig[(p + 2).max(end.saturating_sub(48))..end];
            r.resize(r.len() + 48 - scalar.len(), 0);
            r.extend(scalar);
            p = end;
        }
        assert_eq!(p, sig.len());
        r
    }
    fn expected(&self, record: &[u8], opaque: &[u8], leaf: &[u8], count: u8) -> Bytes {
        [
            self.openssl(&["dgst", "-sha384", "-binary"], record),
            self.openssl(&["dgst", "-sha384", "-binary"], opaque),
            self.openssl(&["dgst", "-sha256", "-binary"], leaf),
            vec![count],
        ]
        .concat()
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
fn envelope(report: &[u8], pem: &[u8]) -> Bytes {
    let mut raw = b"SXGA".to_vec();
    raw.extend(1u32.to_le_bytes());
    raw.extend(3u32.to_le_bytes());
    raw.extend([7; 32]);
    for part in [report, pem] {
        raw.extend(u32::try_from(part.len()).unwrap().to_le_bytes());
    }
    raw.extend(report);
    raw.extend(pem);
    raw
}
fn dice(case: &str) -> Bytes {
    let alg = |wrong| oid(&[96, 134, 72, 1, 101, 3, 4, 2, if wrong { 1 } else { 2 }]);
    let digest = match case {
        "leaf fwid mismatch" => der(4, &[8; 48]),
        "short digest" => der(4, &[9; 47]),
        "long digest" => der(4, &[9; 49]),
        _ => der(4, &[9; 48]),
    };
    let mut entry = vec![alg(case == "first oid"), digest];
    if case == "entry trailing" {
        entry.push(der(5, &[]));
    }
    let first = seq(&entry);
    let mut second = [0; 48];
    if case == "nonzero" {
        second[47] = 1;
    }
    let spare = seq(&[alg(case == "second oid"), der(4, &second)]);
    let list = match case {
        "empty" => vec![],
        "three" => [first, spare.clone(), spare].concat(),
        "one" => first,
        _ => [first, spare].concat(),
    };
    let mut fields = vec![
        der(128, b"NVIDIA"),
        der(129, b"GB100"),
        der(130, b"GSP"),
        der(131, &[1]),
    ];
    if case == "nonminimal length" {
        fields[0].insert(1, 0x81);
    }
    if case != "no list" {
        fields.push(der(166, &list));
    }
    if case == "repeat" {
        fields.push(der(166, &list));
    }
    let flags = match case {
        "notSecure" => [0, 192],
        "recovery" => [0, 160],
        "debug" => [0, 144],
        "padding" => [1, 129],
        "unused" => [8, 128],
        _ => [0, 128],
    };
    match case {
        "absent flags" => (),
        "empty flags" => fields.push(der(135, &[0])),
        "missing unused count" => fields.push(der(135, &[])),
        _ => fields.push(der(135, &flags)),
    }
    match case {
        "order" => fields.push(der(132, &[1])),
        "unknown tag" => fields.push(der(139, &[1])),
        "duplicate flags" => fields.push(der(135, &flags)),
        _ => (),
    }
    let mut value = seq(&fields);
    if case == "trailing" {
        value.push(0);
    }
    value
}

#[test]
fn blackwell() {
    let f = Fixture::new();
    f.probes();
    let keys = ["leaf", "brom", "device", "intermediate", "root"].map(|name| f.key(name));
    f.key("other");
    let certs = [0, 1, 2, 3, 4].map(|i| f.certificate(i, &keys[i], ""));
    let chain = certs.each_ref().map(|c| f.pem(c));
    let pem = chain.concat();
    let root = &certs[4];
    let a = f.crl("root", "");
    let b = f.crl("intermediate", "");
    let record: Bytes = (1..=64)
        .flat_map(|i| [i, 1, 5, 0, 1, 2, 0, 11, 12])
        .collect();
    let opaque = [&[20, 0, 48, 0][..], &[9; 48]].concat();
    let report = f.report(&record, &opaque, 64, &[]);
    let raw = envelope(&report, &pem);
    let expected = |raw: &[u8], leaf: &[u8]| {
        let mut want = f.expected(&record, &opaque, leaf, 64);
        want.extend(f.openssl(&["dgst", "-sha256", "-binary"], raw));
        want.extend([7; 32]);
        want.extend([9; 48]);
        want
    };
    let want = expected(&raw, &certs[0]);
    f.check("GB100", [&raw, root, &a, &b, &want], true);
    for (label, index, value) in [
        ("nonce", 5, &want[161..193]),
        ("fwid", 6, &want[193..]),
        ("measurement record", 7, &want[..48]),
    ] {
        let mut longer = value.to_vec();
        longer.push(0);
        for bad in [&value[..value.len() - 1], &longer[..]] {
            let mut inputs: [&[u8]; 8] = [
                &raw,
                root,
                &a,
                &b,
                &want[..161],
                &want[161..193],
                &want[193..],
                &want[..48],
            ];
            inputs[index] = bad;
            f.check_slices(&format!("{label} length {}", bad.len()), inputs, false);
        }
    }
    for i in 0..5 {
        let mut cases = vec![
            "expired",
            "future",
            "sha256 cert",
            "other signer",
            "missing usage",
            "unknown",
            "zero serial",
            "wrong issuer",
        ];
        if i > 0 {
            cases.extend([
                "hopper",
                "multi",
                "no sign",
                "dice ca",
                "missing constraints",
                "noncritical constraints",
                "ca false",
            ]);
        }
        if i >= 2 {
            cases.push("path");
        }
        if i >= 3 {
            cases.push("no crl");
        }
        if i == 0 {
            cases.extend([
                "leaf ca",
                "leaf ca usage",
                "no digital",
                "notSecure",
                "recovery",
                "debug",
                "padding",
                "unused",
                "nonzero",
                "empty",
                "three",
                "repeat",
                "no list",
                "first oid",
                "second oid",
                "leaf fwid mismatch",
                "short digest",
                "long digest",
                "entry trailing",
                "nonminimal length",
                "absent flags",
                "empty flags",
                "missing unused count",
                "order",
                "unknown tag",
                "duplicate flags",
                "trailing",
                "hopper",
                "multi",
                "missing",
                "duplicate",
                "one",
                "noncritical",
                "large",
            ]);
        }
        for case in cases {
            let changed = f.certificate(i, &keys[i], case);
            let mut parts = chain.clone();
            parts[i] = f.pem(&changed);
            let bytes = parts.concat();
            if case == "large" {
                assert!(bytes.len() > 5120);
            }
            let ev = envelope(&report, &bytes);
            if case == "large" {
                for offset in [0, 4, 12, 44, 48] {
                    let mut invalid = ev.clone();
                    invalid[offset] ^= 1;
                    f.check(
                        "large envelope framing or nonce",
                        [&invalid, root, &a, &b, &want],
                        false,
                    );
                }
            }
            let pin = if i == 4 { &changed } else { root };
            let ok = matches!(
                case,
                "one" | "noncritical" | "large" | "absent flags" | "empty flags"
            );
            let expected = if ok {
                expected(&ev, &changed)
            } else {
                want.clone()
            };
            f.check(
                &format!("cert {i} {case}"),
                [&ev, pin, &a, &b, &expected],
                ok,
            );
        }
    }
    for (case, start) in [("three certs", 3), ("four certs", 2)] {
        let leaf = f.certificate(0, &keys[0], case);
        let short = [f.pem(&leaf), chain[start..].concat()].concat();
        f.check(
            case,
            [&envelope(&report, &short), root, &a, &b, &want],
            false,
        );
    }
    let mut garbage = pem.clone();
    garbage.extend(b"garbage");
    f.check(
        "trailing PEM garbage",
        [&envelope(&report, &garbage), root, &a, &b, &want],
        false,
    );
    for marker in ["-----BEGIN", "-----END"] {
        let mut malformed = pem.clone();
        let pos = pem
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
            .unwrap();
        malformed[pos + 5] = b'X';
        f.check(
            marker,
            [&envelope(&report, &malformed), root, &a, &b, &want],
            false,
        );
    }
    for parts in [
        &chain[..4],
        &chain[2..],
        &chain[1..],
        &[chain.to_vec(), vec![chain[4].clone()]].concat()[..],
    ] {
        f.check(
            "chain length",
            [&envelope(&report, &parts.concat()), root, &a, &b, &want],
            false,
        );
    }
    for (case, ok) in [("at limit", true), ("over limit", false)] {
        f.check(case, [&raw, root, &f.crl("root", case), &b, &want], ok);
        f.check(
            case,
            [&raw, root, &a, &f.crl("intermediate", case), &want],
            ok,
        );
    }
    for case in [
        "revoked",
        "expired",
        "equal",
        "delta",
        "idp",
        "indirect",
        "entry critical",
        "critical",
        "wrong signer",
        "no next",
        "empty",
    ] {
        let crl = |name| {
            if case == "empty" {
                vec![]
            } else {
                f.crl(name, case)
            }
        };
        f.check(case, [&raw, root, &crl("root"), &b, &want], false);
        f.check(case, [&raw, root, &a, &crl("intermediate"), &want], false);
    }
    f.check(
        "SHA384 CRLs",
        [
            &raw,
            root,
            &f.crl("root", "sha384"),
            &f.crl("intermediate", "sha384"),
            &want,
        ],
        true,
    );
    f.check("wrong pin", [&raw, &certs[3], &a, &b, &want], false);
    f.check("duplicate CRL", [&raw, root, &a, &a, &want], false);
    let mut damaged = report.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for bad in [
        damaged,
        f.report(&record, &opaque, 64, &[(0, 18)]),
        f.report(&record, &opaque, 64, &[(37, 18)]),
        f.report(&record, &[&b"NVDAOD"[..], &opaque].concat(), 64, &[]),
        f.report(&record, &opaque, 64, &[(4, 6)]),
        f.report(&record, &opaque, 64, &[(45 + record.len() + 34 + 4, 8)]),
    ] {
        f.check(
            "report",
            [&envelope(&bad, &pem), root, &a, &b, &want],
            false,
        );
    }
    for i in [0, 161, 193] {
        let mut bad = want.clone();
        bad[i] ^= 1;
        f.check("expected value", [&raw, root, &a, &b, &bad], false);
    }
}
