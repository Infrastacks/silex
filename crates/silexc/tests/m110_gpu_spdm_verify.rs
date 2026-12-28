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
                "m110-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
const DRIVER: &str = r"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
extern uint32_t probe(const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
int main(int argc,char **argv){
 static uint8_t data[5][65537];
 size_t n[5];
 if(argc!=6)return 3;
 for(int i=0;i<5;i++){
  n[i]=atoi(argv[i+1]);
  if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
 }
 return probe(data[0],n[0],data[1],n[1],data[2],n[2],data[3],n[3],data[4],n[4]);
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
        fs::write(
            self.0.join("free.sx"),
            r#"module free
import core.tee {parse_spdm_measurement_report_v1}
export "C" fn parse(let raw:Slice[u8])->u32 {
 match parse_spdm_measurement_report_v1(raw){
 Option::None=>0u32,Option::Some(s)=>s.measurement_block_count as u32}
}"#,
        )
        .unwrap();
        assert!(
            Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&self.0)
                .env("SILEX_CACHE_DIR", "")
                .args([
                    "build",
                    "free.sx",
                    "--emit=obj",
                    "--freestanding",
                    "--target=x86_64-unknown-none-elf",
                    "--release",
                    "--no-cache"
                ])
                .status()
                .unwrap()
                .success()
        );
        for mode in MODES {
            self.build(mode, STACK, true, false);
            self.build(mode,"module m import std.tee {VerifiedGpuIdentity}; fn forge()->VerifiedGpuIdentity{VerifiedGpuIdentity{seal:0u8}}",false,true);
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
import std.tee {verify_gpu_evidence_v1}
fn main(sink root:RootCap)->i32{
 let b=[0u8;48];
 match verify_gpu_evidence_v1(b[..],b[..],b[..],b[..],1800000000u64,b[..32],b[..]){
 Option::None=>0i32,Option::Some(id)=>1i32}
}";
const PROBE: &str = r#"module m
import std.tee {verify_gpu_evidence_v1,VerifiedGpuIdentity}
export "C" fn probe(let raw:Slice[u8],let root:Slice[u8],let a:Slice[u8],let b:Slice[u8],let want:Slice[u8])->u32 {
 let nonce=[7u8;32];
 match verify_gpu_evidence_v1(raw,root,a,b,1800000000u64,nonce[..],want[..48]){
 Option::None=>0u32,
 Option::Some(id)=>{
 let n=id.nonce();
 let r=id.responder_nonce();
 let m=id.measurement_record_sha384();
 let o=id.opaque_data_sha384();
 let f=id.fwid();
 let h=id.leaf_cert_sha256();
 let responder=[8u8;32];
 let fw=[9u8;48];
 if id.unverified_device_ordinal()==3u32 && id.measurement_block_count()==want[128] && ct_eq_bytes(n[..],nonce[..])==1u8 && ct_eq_bytes(r[..],responder[..])==1u8 && ct_eq_bytes(m[..],want[..48])==1u8 && ct_eq_bytes(o[..],want[48..96])==1u8 && ct_eq_bytes(f[..],fw[..])==1u8 && ct_eq_bytes(h[..],want[96..128])==1u8 {1u32}else{2u32}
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
                der(23, b"240101000000Z"),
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
    fn ca(&self, name: &str, parent: &str, spki: &[u8], serial: u8, case: &str) -> Bytes {
        let path_len = match case {
            "path" => 0,
            "path 1" => 1,
            "path 2" => 2,
            _ => 4,
        };
        // DER omits the DEFAULT FALSE cA field. A non-CA has no pathLen.
        let constraints = if case == "not CA" {
            seq(&[])
        } else {
            seq(&[der(1, &[255]), int(path_len)])
        };
        let bc = ext(&[85, 29, 19], case != "noncritical", &constraints);
        let usage = ext(
            &[85, 29, 15],
            true,
            &der(
                3,
                match case {
                    "no crl" => &[2, 4],
                    "no sign" => &[1, 2],
                    _ => &[1, 6],
                },
            ),
        );
        let extensions = [bc, usage];
        let start = usize::from(case == "missing constraints");
        self.cert(name, parent, spki, serial, &extensions[start..], case)
    }
    fn leaf(&self, key: &[u8], parent: &str, issuer_key: &[u8], case: &str) -> Bytes {
        let mut hash = [96, 134, 72, 1, 101, 3, 4, 2, 2];
        if case == "oid" {
            hash[8] = 1;
        }
        let mut fw = seq(&[
            int(if case == "version" { 2 } else { 1 }),
            if case == "spki" { key } else { issuer_key }.to_vec(),
            seq(&[oid(&hash), der(4, &[9; 48])]),
        ]);
        if case == "trailing" {
            fw.push(0);
        }
        let binding = ext(&[103, 129, 5, 5, 4, 1], false, &fw);
        let other = if case == "bad otherName" {
            der(160, &oid(&[42, 3, 4]))
        } else {
            der(
                160,
                &[oid(&[42, 3, 4]), der(160, &der(12, b"Hopper"))].concat(),
            )
        };
        let mut extensions = vec![
            ext(&[85, 29, 17], case == "critical SAN", &seq(&[other])),
            ext(
                &[85, 29, 15],
                true,
                &der(3, if case == "usage" { &[5, 32] } else { &[7, 128] }),
            ),
        ];
        if case != "missing" {
            extensions.push(binding.clone());
        }
        match case {
            "duplicate" => extensions.push(binding),
            "critical" => extensions.push(ext(&[42, 3, 5], true, &int(1))),
            "ca" => extensions.push(ext(&[85, 29, 19], true, &seq(&[der(1, &[255])]))),
            _ => (),
        }
        self.cert("leaf", parent, key, 5, &extensions, case)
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
#[test]
fn hopper() {
    let f = Fixture::new();
    f.probes();
    let [rk, k1, k2, k3, lk, other] =
        ["root", "l1", "l2", "l3", "leaf", "other"].map(|name| f.key(name));
    let root = f.ca("root", "root", &rk, 1, "");
    let l1 = f.ca("l1", "root", &k1, 2, "");
    let l2 = f.ca("l2", "l1", &k2, 3, "");
    let l3 = f.ca("l3", "l2", &k3, 4, "");
    let leaf = f.leaf(&lk, "l3", &k3, "");
    let a = f.crl("root", "");
    let b = f.crl("l1", "");
    let [pl, p3, p2, p1, mut pr] = [&leaf, &l3, &l2, &l1, &root].map(|c| f.pem(c));
    assert_eq!(pr.pop(), Some(b'\n'));
    let cas = [&p3[..], &p2, &p1, &pr].concat();
    let pem = [&pl[..], &cas].concat();
    let record = [1, 1, 5, 0, 1, 2, 0, 11, 12, 254, 1, 3, 0, 128, 0, 0];
    let fw = [&[20, 0, 48, 0][..], &[9; 48]].concat();
    let opaque = [&[7, 0, 1, 0, 12][..], &fw].concat();
    let report = f.report(&record, &opaque, 2, &[]);
    let raw = envelope(&report, &pem);
    let want = f.expected(&record, &opaque, &leaf, 2);
    f.check("five certificates", [&raw, &root, &a, &b, &want], true);
    let untrusted = f.ca("other", "other", &other, 1, "");
    f.check("untrusted", [&raw, &untrusted, &a, &b, &want], false);
    let check = |label: &str, report: &[u8], chain: &[u8], ok: bool| {
        f.check(label, [&envelope(report, chain), &root, &a, &b, &want], ok);
    };
    let min_record = [1, 1, 3, 0, 1, 0, 0];
    let min = f.report(&min_record, &fw, 1, &[]);
    assert_eq!(min.len(), 234);
    let min_want = f.expected(&min_record, &fw, &leaf, 1);
    for n in [234, 233] {
        f.check(
            "minimum",
            [&envelope(&min[..n], &pem), &root, &a, &b, &min_want],
            n == 234,
        );
    }
    for (i, v) in [
        (0, 18),
        (1, 225),
        (2, 0),
        (3, 0),
        (4, 1),
        (36, 8),
        (36, 19),
        (37, 16),
        (38, 0),
        (39, 1),
        (40, 2),
        (40, 19),
        (41, 0),
        (41, 1),
        (41, 3),
        (41, 65),
        (42, 15),
        (44, 255),
        (45, 0),
        (45, 255),
        (46, 2),
        (47, 2),
        (48, 255),
        (50, 1),
        (93, 56),
        (94, 255),
    ] {
        check(
            &format!("signed header or block {i}={v}"),
            &f.report(&record, &opaque, 2, &[(i, v)]),
            &pem,
            false,
        );
    }
    // Sign the same invalid slot in both halves so the equality check passes.
    for slot in [8, 19] {
        let signed = f.report(&record, &opaque, 2, &[(36, slot), (40, slot)]);
        check(&format!("matched slot {slot}"), &signed, &pem, false);
    }
    let check_record = |label: &str, blocks: &[u8], count: u8, ok: bool| {
        let signed = f.report(blocks, &opaque, count, &[]);
        let expected = f.expected(blocks, &opaque, &leaf, count);
        f.check(
            label,
            [&envelope(&signed, &pem), &root, &a, &b, &expected],
            ok,
        );
    };
    for (offset, value) in [(0, 0), (0, 255), (1, 2), (2, 2), (3, 255), (5, 1)] {
        let mut changed = record;
        changed[offset] = value;
        check_record(
            &format!("matching digest for record[{offset}]={value}"),
            &changed,
            2,
            false,
        );
    }
    for count in [64, 65] {
        let blocks: Bytes = (1..=count)
            .flat_map(|index| [index, 1, 5, 0, 1, 2, 0, 11, 12])
            .collect();
        check_record(
            &format!("{count} complete blocks"),
            &blocks,
            count,
            count == 64,
        );
    }
    for i in [52, 99, report.len() - 1] {
        let mut bad = report.clone();
        bad[i] ^= 1;
        check("tamper", &bad, &pem, false);
    }
    for i in [report.len() - 96, report.len() - 48] {
        let mut bad = report.clone();
        bad[i..i + 48].fill(0);
        check("zero scalar", &bad, &pem, false);
    }
    let mut wrong = raw.clone();
    wrong[12] ^= 1;
    f.check("SXGA nonce", [&wrong, &root, &a, &b, &want], false);
    let mut digest = want.clone();
    digest[0] ^= 1;
    f.check("wrong record digest", [&raw, &root, &a, &b, &digest], false);
    let mut mismatched = fw.clone();
    mismatched[4] ^= 1;
    for (case, data) in [
        ("missing", vec![1, 0, 0, 0]),
        ("wrong size", [&[20, 0, 47, 0][..], &[9; 47]].concat()),
        ("duplicate", fw.repeat(2)),
        ("mismatch", mismatched),
        ("trailing", [&fw[..], &[1]].concat()),
        ("overrun", [&fw[..], &[1, 0, 1, 0]].concat()),
        ("entries", [fw.clone(), [1, 0, 0, 0].repeat(64)].concat()),
        ("oversize", [&fw[..], &[1, 0, 201, 3], &[0; 969]].concat()),
    ] {
        check(case, &f.report(&record, &data, 2, &[]), &pem, false);
    }
    for case in [
        "bad otherName",
        "critical SAN",
        "spki",
        "version",
        "oid",
        "trailing",
        "missing",
        "duplicate",
        "ca",
        "expired",
        "usage",
        "critical",
        "sha256 cert",
    ] {
        let bad = f.leaf(&lk, "l3", &k3, case);
        check(case, &report, &[f.pem(&bad), cas.clone()].concat(), false);
    }
    for case in [
        "missing constraints",
        "not CA",
        "no crl",
        "noncritical",
        "no sign",
        "path",
        "expired",
        "sha256 cert",
    ] {
        let bad = f.ca("l1", "root", &k1, 2, case);
        check(
            case,
            &report,
            &[&pl[..], &p3, &p2, &f.pem(&bad), &pr].concat(),
            false,
        );
    }
    // Replace exactly one certificate. Keep the leaf fingerprint current
    // and omit optional CRLs so only the chain can cause rejection.
    for (label, index, cert, ok) in [
        (
            "leaf signature",
            0,
            f.leaf(&lk, "l3", &k3, "other signer"),
            false,
        ),
        (
            "L3 signature",
            1,
            f.ca("l3", "l2", &k3, 4, "other signer"),
            false,
        ),
        (
            "L2 signature",
            2,
            f.ca("l2", "l1", &k2, 3, "other signer"),
            false,
        ),
        (
            "L1 signature",
            3,
            f.ca("l1", "root", &k1, 2, "other signer"),
            false,
        ),
        (
            "wrong issuer signed by L3",
            0,
            f.leaf(&lk, "l3", &k3, "wrong issuer"),
            false,
        ),
        (
            "L1 pathLen 2",
            3,
            f.ca("l1", "root", &k1, 2, "path 2"),
            true,
        ),
        (
            "L1 pathLen 1",
            3,
            f.ca("l1", "root", &k1, 2, "path 1"),
            false,
        ),
        ("L3 pathLen 0", 1, f.ca("l3", "l2", &k3, 4, "path"), true),
        ("L2 pathLen 0", 2, f.ca("l2", "l1", &k2, 3, "path"), false),
    ] {
        let replacement = f.pem(&cert);
        let mut chain = [&pl[..], &p3, &p2, &p1, &pr];
        chain[index] = &replacement;
        let expected = f.expected(&record, &opaque, if index == 0 { &cert } else { &leaf }, 2);
        f.check(
            label,
            [
                &envelope(&report, &chain.concat()),
                &root,
                &[],
                &[],
                &expected,
            ],
            ok,
        );
    }
    let mut bad_root = root.clone();
    *bad_root.last_mut().unwrap() ^= 1;
    let omitted = [&pl[..], &p3, &p2, &p1].concat();
    check("root omitted", &report, &omitted, true);
    let alternate = f.ca("root", "root", &other, 1, "other signer");
    f.check(
        "same root DN, different key",
        [&envelope(&report, &omitted), &alternate, &[], &[], &want],
        false,
    );
    f.check(
        "bad root signature",
        [&envelope(&report, &omitted), &bad_root, &a, &b, &want],
        false,
    );
    for case in [
        "expired",
        "noncritical",
        "no sign",
        "path",
        "no crl",
        "sha256 cert",
    ] {
        let anchor = f.ca("root", "root", &rk, 1, case);
        f.check(
            case,
            [&envelope(&report, &omitted), &anchor, &a, &b, &want],
            false,
        );
    }
    for c in [b'=', b'!', b' '] {
        let mut bad = pem.clone();
        bad[33] = c;
        check("base64 alphabet or padding", &report, &bad, false);
    }
    check(
        "joined markers",
        &report,
        &[&pl[..pl.len() - 1], &cas].concat(),
        false,
    );
    let crlf = String::from_utf8(pem.clone())
        .unwrap()
        .replace('\n', "\r\n");
    check("CRLF", &report, crlf.as_bytes(), true);
    check(
        "whitespace",
        &report,
        &[&pl[..], b" \t\r\n", &cas].concat(),
        true,
    );
    check(
        "illegal whitespace",
        &report,
        &[&pl[..], b"\x0b", &cas].concat(),
        false,
    );
    check(
        "DER garbage",
        &report,
        &[f.pem(&[&leaf[..], &[0]].concat()), cas.clone()].concat(),
        false,
    );
    let extra = f.ca("other", "l2", &other, 6, "");
    let new_l3 = f.ca("l3", "other", &k3, 4, "");
    let six = [&pl[..], &f.pem(&new_l3), &f.pem(&extra), &p2, &p1, &pr].concat();
    assert!(six.len() <= 5120);
    check("six certificates", &report, &six, false);
    let mut padded = pem.clone();
    // Find a padded block, regenerating the leaf if all five lengths divide by three.
    for _ in 0..64 {
        if padded.contains(&b'=') {
            break;
        }
        padded = [f.pem(&f.leaf(&lk, "l3", &k3, "")), cas.clone()].concat();
    }
    let pad = padded.iter().position(|&c| c == b'=').unwrap();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let index = alphabet.iter().position(|&c| c == padded[pad - 1]).unwrap();
    padded[pad - 1] = alphabet[index | 1];
    check("pad bits", &report, &padded, false);
    for (case, c1, c2, ok) in [
        ("optional", &[][..], &[][..], true),
        ("swapped", &b, &a, false),
        ("duplicate", &a, &a, false),
        ("revoked L2", &a, &f.crl("l1", "revoked"), false),
        (
            "SHA384",
            &f.crl("root", "sha384"),
            &f.crl("l1", "sha384"),
            true,
        ),
    ] {
        f.check(case, [&raw, &root, c1, c2, &want], ok);
    }
    for case in [
        "revoked",
        "delta",
        "idp",
        "indirect",
        "critical",
        "entry critical",
        "wrong signer",
        "expired",
        "equal",
        "no next",
    ] {
        f.check(case, [&raw, &root, &f.crl("root", case), &b, &want], false);
    }
    for case in ["expired", "delta", "idp"] {
        f.check(
            &format!("identity CRL {case}"),
            [&raw, &root, &a, &f.crl("l1", case), &want],
            false,
        );
    }
    for (parent, key, tail) in [("root", &rk, &[][..]), ("l1", &k1, &p1[..])] {
        let direct = f.leaf(&lk, parent, key, "");
        let sxga = envelope(&report, &[&f.pem(&direct)[..], tail].concat());
        let expected = f.expected(&record, &opaque, &direct, 2);
        f.check("short chain", [&sxga, &root, &[], &[], &expected], true);
        f.check(
            "missing L1",
            [&sxga, &root, &a, &[], &expected],
            parent == "l1",
        );
        f.check("missing L2", [&sxga, &root, &[], &b, &expected], false);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let emitted = f.nvml(&report, &pem);
        assert_eq!(emitted, raw);
        f.check("NVML", [&emitted, &root, &a, &b, &want], true);
    }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Fixture {
    fn nvml(&self, report: &[u8], pem: &[u8]) -> Bytes {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        fs::write(self.0.join("cuda.c"), CUDA).unwrap();
        fs::write(self.0.join("report"), report).unwrap();
        fs::write(self.0.join("chain"), pem).unwrap();
        fs::write(self.0.join("nvml.c"),r#"
#include <assert.h>
#include <string.h>
#include <stdio.h>
int nvmlInit_v2(void){return 0;}
int nvmlShutdown(void){return 0;}
int nvmlSystemGetConfComputeState(unsigned *s){s[0]=2;s[1]=1;s[2]=0;return 0;}
int nvmlDeviceGetHandleByPciBusId_v2(const char *id,void **d){
 static int dev; assert(!strcmp(id,"0000:66:00.0")); *d=&dev; return 0;
}
int nvmlDeviceGetMigMode(void *d,unsigned *cur,unsigned *pending){*cur=*pending=0;return 0;}
static int load(const char *path,unsigned char *p,int offset,size_t max){
 FILE *f=fopen(path,"rb"); assert(f);
 unsigned n=fread(p+offset,1,max,f);assert(n && fgetc(f)==EOF);fclose(f);
 memcpy(p+4,&n,4);return 0;
}
int nvmlDeviceGetConfComputeGpuAttestationReport(void *d,unsigned char *r){
 for(int i=0;i<32;i++)assert(r[12+i]==7);
 return load("report",r,44,8192);
}
int nvmlDeviceGetConfComputeGpuCertificate(void *d,unsigned char *c){return load("chain",c,4104,5120);}
"#).unwrap();
        fs::write(
            self.0.join("bridge.c"),
            r#"
#include "silex_gpu_rt.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void){
 silex_gpu_session_t s={0};
 unsigned char nonce[32],out[13364];uint64_t len=0;
 memset(nonce,7,sizeof nonce);
 assert(!silex_gpu_rt_init(2));
 assert(!silex_gpu_session_open(SILEX_GPU_MODE_REAL,SILEX_GPU_PROT_CONFIDENTIAL,3,&s));
 assert(!silex_gpu_attest(s,nonce,32,out,sizeof out,&len));
 assert(!silex_gpu_session_close(s));silex_gpu_rt_shutdown();
 return fwrite(out,1,len,stdout)!=len;
}"#,
        )
        .unwrap();
        let shared = if cfg!(target_os = "macos") {
            "-dynamiclib"
        } else {
            "-shared"
        };
        for name in ["cuda", "nvml"] {
            assert!(
                Command::new("cc")
                    .current_dir(&self.0)
                    .args([
                        shared,
                        "-fPIC",
                        &format!("{name}.c"),
                        "-o",
                        &format!("{name}.so")
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        assert!(
            Command::new("cc")
                .current_dir(&self.0)
                .args(["-std=c11", "-pthread", "-I"])
                .arg(root.join("include"))
                .arg(format!(
                    r#"-DSILEX_CUDA_DRIVER_PATH="{}/cuda.so""#,
                    self.0.display()
                ))
                .arg(format!(
                    r#"-DSILEX_NVML_PATH="{}/nvml.so""#,
                    self.0.display()
                ))
                .arg(root.join("runtime/silex_gpu_rt_cuda.c"))
                .args(["bridge.c", "-ldl", "-o", "bridge"])
                .status()
                .unwrap()
                .success()
        );
        let output = Command::new(self.0.join("bridge"))
            .current_dir(&self.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
}

// Frozen OpenSSL Hopper fixture in leaf-first order. KAT_ROOT is the last
// certificate in DER. PROBE also checks ordinal 3, requester/responder
// nonces [7; 32] and [8; 32], and FWID [9; 48] at Unix time 1800000000.
const KAT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----
MIICRDCCAcmgAwIBAgIBBTAKBggqhkjOPQQDAzANMQswCQYDVQQDDAJsMzAeFw0y
NDAxMDEwMDAwMDBaFw0zNTAxMDEwMDAwMDBaMA8xDTALBgNVBAMMBGxlYWYwdjAQ
BgcqhkjOPQIBBgUrgQQAIgNiAAT6vAtjaf9sHWF+yWRBfgvDwz+Fhn8lxu7vqNgv
45MDgcO3mYDmPf+wDQ5AmQgzTtX3SVsZ/Uch6w+3QDmN3lfiXeB+N/fww/ohHH40
nuW21eSrgIbnJoADmpZBos0tu7qjgfowgfcwGgYDVR0RBBMwEaAPBgMqAwSgCAwG
SG9wcGVyMA4GA1UdDwEB/wQEAwIHgDCByAYGZ4EFBQQBBIG9MIG6AgEBMHYwEAYH
KoZIzj0CAQYFK4EEACIDYgAE273oftWHK0q81QH78alwW1goUo4HmCjSt+vJ8Slf
9RE99h5eDFTLnom9Z3QOKojKHKeBmcl3aqx23qYbsz5v23DtyFZ+ZEs9+s5Rg6NC
BqqI9B4My2WBDNlN4n82yGj2MD0GCWCGSAFlAwQCAgQwCQkJCQkJCQkJCQkJCQkJ
CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJMAoGCCqGSM49BAMDA2kA
MGYCMQCXVLNLziq1pHIvPhjGZWpw5i/XCxjbWIl8Cp900A5Z9cgj7JLyqZYWoWdN
9CJwUikCMQDRZ8a0ABQe5awMrtk4PxOdObEwqUWv7CUpBzZkxGYsxRMi/jWdzpo2
0aBsu1TR4OA=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBazCB8qADAgECAgEEMAoGCCqGSM49BAMDMA0xCzAJBgNVBAMMAmwyMB4XDTI0
MDEwMTAwMDAwMFoXDTM1MDEwMTAwMDAwMFowDTELMAkGA1UEAwwCbDMwdjAQBgcq
hkjOPQIBBgUrgQQAIgNiAATbveh+1YcrSrzVAfvxqXBbWChSjgeYKNK368nxKV/1
ET32Hl4MVMueib1ndA4qiMocp4GZyXdqrHbephuzPm/bcO3IVn5kSz36zlGDo0IG
qoj0HgzLZYEM2U3ifzbIaPajJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQQwDgYDVR0P
AQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMDMo2Hs1s9TAf/QmEphekVYZTtQI
1cStSul3DHv+Ate9lqK9iG88ZoJwZQEin8p2rAIxAPH0RLlbdv/UYU4vH2tHGhzv
zpsaz1oGQqjdc5KSkVA70HatXUPxcxmavsJ+DrW/Wg==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBbDCB8qADAgECAgEDMAoGCCqGSM49BAMDMA0xCzAJBgNVBAMMAmwxMB4XDTI0
MDEwMTAwMDAwMFoXDTM1MDEwMTAwMDAwMFowDTELMAkGA1UEAwwCbDIwdjAQBgcq
hkjOPQIBBgUrgQQAIgNiAARl6DjaVclq4fO4Q2XVeGyhNja4TD05VuUDgqI3gWmV
xdRzEbdisqHixVHW3LoaPuRMxfMkaTjRY00CKTPXlkEfH3FUgkts30qAhY66Z6Ad
tu/mXpRD/KbYwP0nqpA9Z5SjJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQQwDgYDVR0P
AQH/BAQDAgEGMAoGCCqGSM49BAMDA2kAMGYCMQDxTt/pL79HUI4PdNMN3kgvozL3
jMc+uz/WgtZ7Tc5dbU+h1CxUNHwqzqJgV2AvAw8CMQD0RUKPhTvYot3SbDRCCYls
1RUdASNIpEjw9Goy87i7kHXTbpP3VcYPElnFDRd95Lg=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBbjCB9KADAgECAgECMAoGCCqGSM49BAMDMA8xDTALBgNVBAMMBHJvb3QwHhcN
MjQwMTAxMDAwMDAwWhcNMzUwMTAxMDAwMDAwWjANMQswCQYDVQQDDAJsMTB2MBAG
ByqGSM49AgEGBSuBBAAiA2IABJeMw51mdHkFnultJadAbt6JVuDZnfng4mMRx5sc
NvKh3xAKTNgr7Kqjj3Tf8JTNhe4VBGkCKA6VEdk1u4nH/2bkNtvD6gu71p/h7/HL
o36b6NfmcGqRO88X600Huu254KMmMCQwEgYDVR0TAQH/BAgwBgEB/wIBBDAOBgNV
HQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwMDaQAwZgIxAINicud9aaIv8VLl+8o9SHQ0
amMT/ACx9bPro3tyvhK9YZ+lITrbXlZnjiWfuNMk/QIxAKP2XNB5hBBS3gUCvL9a
6tZ+m/zob5Cxxqr/DhU4r3Ko74Ee2NVk9pET9kWfnHn+wA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBbzCB9qADAgECAgEBMAoGCCqGSM49BAMDMA8xDTALBgNVBAMMBHJvb3QwHhcN
MjQwMTAxMDAwMDAwWhcNMzUwMTAxMDAwMDAwWjAPMQ0wCwYDVQQDDARyb290MHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAECuI+bsOd8ypdlrt5Gwn7BXarMPpDQdTiyVJq
HFOD5mymE2AA/COFs7M9GaONNRet7wDbKmWFmcY9T94vn84vwTSLwDgttxO2CUTU
Icd1nb8xGhmoHKvlynWM4AkNcJa1oyYwJDASBgNVHRMBAf8ECDAGAQH/AgEEMA4G
A1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAwNoADBlAjEAvlNWnRurA3S7XKOgid+0
Vrf7CrEZui+FmFLyySsXRmQETezlbY+l94B2ow8VGDTZAjBSp94b6bsOHcheEQ97
sKOyMsbZje3gaGkaqqE8TiXddiPfXijw+AQbUiSSUelPhhM=
-----END CERTIFICATE-----";
const KAT_ROOT: &[u8] = &[
    0x30, 0x82, 0x01, 0x6f, 0x30, 0x81, 0xf6, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03, 0x30, 0x0f, 0x31, 0x0d, 0x30,
    0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x72, 0x6f, 0x6f, 0x74, 0x30, 0x1e, 0x17, 0x0d,
    0x32, 0x34, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x33,
    0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x0f, 0x31, 0x0d,
    0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x72, 0x6f, 0x6f, 0x74, 0x30, 0x76, 0x30,
    0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00,
    0x22, 0x03, 0x62, 0x00, 0x04, 0x0a, 0xe2, 0x3e, 0x6e, 0xc3, 0x9d, 0xf3, 0x2a, 0x5d, 0x96, 0xbb,
    0x79, 0x1b, 0x09, 0xfb, 0x05, 0x76, 0xab, 0x30, 0xfa, 0x43, 0x41, 0xd4, 0xe2, 0xc9, 0x52, 0x6a,
    0x1c, 0x53, 0x83, 0xe6, 0x6c, 0xa6, 0x13, 0x60, 0x00, 0xfc, 0x23, 0x85, 0xb3, 0xb3, 0x3d, 0x19,
    0xa3, 0x8d, 0x35, 0x17, 0xad, 0xef, 0x00, 0xdb, 0x2a, 0x65, 0x85, 0x99, 0xc6, 0x3d, 0x4f, 0xde,
    0x2f, 0x9f, 0xce, 0x2f, 0xc1, 0x34, 0x8b, 0xc0, 0x38, 0x2d, 0xb7, 0x13, 0xb6, 0x09, 0x44, 0xd4,
    0x21, 0xc7, 0x75, 0x9d, 0xbf, 0x31, 0x1a, 0x19, 0xa8, 0x1c, 0xab, 0xe5, 0xca, 0x75, 0x8c, 0xe0,
    0x09, 0x0d, 0x70, 0x96, 0xb5, 0xa3, 0x26, 0x30, 0x24, 0x30, 0x12, 0x06, 0x03, 0x55, 0x1d, 0x13,
    0x01, 0x01, 0xff, 0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x04, 0x30, 0x0e, 0x06,
    0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03, 0x03, 0x68, 0x00, 0x30, 0x65, 0x02, 0x31,
    0x00, 0xbe, 0x53, 0x56, 0x9d, 0x1b, 0xab, 0x03, 0x74, 0xbb, 0x5c, 0xa3, 0xa0, 0x89, 0xdf, 0xb4,
    0x56, 0xb7, 0xfb, 0x0a, 0xb1, 0x19, 0xba, 0x2f, 0x85, 0x98, 0x52, 0xf2, 0xc9, 0x2b, 0x17, 0x46,
    0x64, 0x04, 0x4d, 0xec, 0xe5, 0x6d, 0x8f, 0xa5, 0xf7, 0x80, 0x76, 0xa3, 0x0f, 0x15, 0x18, 0x34,
    0xd9, 0x02, 0x30, 0x52, 0xa7, 0xde, 0x1b, 0xe9, 0xbb, 0x0e, 0x1d, 0xc8, 0x5e, 0x11, 0x0f, 0x7b,
    0xb0, 0xa3, 0xb2, 0x32, 0xc6, 0xd9, 0x8d, 0xed, 0xe0, 0x68, 0x69, 0x1a, 0xaa, 0xa1, 0x3c, 0x4e,
    0x25, 0xdd, 0x76, 0x23, 0xdf, 0x5e, 0x28, 0xf0, 0xf8, 0x04, 0x1b, 0x52, 0x24, 0x92, 0x51, 0xe9,
    0x4f, 0x86, 0x13,
];
const KAT_REPORT: &[u8] = &[
    0x11, 0xe0, 0x01, 0xff, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x03, 0x11, 0x60, 0x00, 0x03, 0x02, 0x10, 0x00, 0x00, 0x01, 0x01, 0x05,
    0x00, 0x01, 0x02, 0x00, 0x0b, 0x0c, 0xfe, 0x01, 0x03, 0x00, 0x80, 0x00, 0x00, 0x08, 0x08, 0x08,
    0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
    0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x39, 0x00, 0x07,
    0x00, 0x01, 0x00, 0x0c, 0x14, 0x00, 0x30, 0x00, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x92, 0x55, 0x50, 0x08, 0xd6, 0x4e, 0x8f, 0xd6,
    0xf9, 0xff, 0x24, 0xa4, 0x9c, 0x70, 0xad, 0x25, 0xd2, 0x29, 0xf7, 0xdd, 0xd1, 0xba, 0xd5, 0x62,
    0x2b, 0xce, 0x3c, 0x6e, 0xed, 0x53, 0x5f, 0xf4, 0x86, 0x0f, 0x16, 0xf5, 0xf6, 0x35, 0xbb, 0xc0,
    0x9b, 0xb6, 0x38, 0xfd, 0xc9, 0xbf, 0x1a, 0x33, 0x00, 0x10, 0x6f, 0x05, 0x80, 0x2a, 0xbf, 0x89,
    0xb4, 0x43, 0xf6, 0xa8, 0xa2, 0x55, 0x29, 0x44, 0x20, 0x9e, 0x48, 0xbc, 0xe4, 0x38, 0x13, 0x42,
    0x75, 0x88, 0x44, 0xd8, 0x7b, 0x95, 0x33, 0x6d, 0x40, 0xb5, 0x72, 0xaa, 0x6f, 0xb3, 0x45, 0x81,
    0xb9, 0x66, 0x58, 0x48, 0x8a, 0x41, 0x60, 0x7b,
];
// Record SHA-384, opaque SHA-384, leaf DER SHA-256, then block count.
const KAT_EXPECTED: &[u8] = &[
    0xc4, 0x9a, 0x37, 0x29, 0xb8, 0x9f, 0x32, 0x0b, 0x64, 0x40, 0x5b, 0x91, 0x5e, 0x4a, 0x73, 0xe6,
    0x58, 0x8c, 0xaf, 0xe4, 0xa0, 0x1b, 0xba, 0x30, 0x20, 0xd2, 0x6d, 0x17, 0xc9, 0x3b, 0x79, 0xd2,
    0x9f, 0x6e, 0x43, 0xe7, 0x70, 0xe1, 0x2d, 0x45, 0x23, 0x6a, 0xf8, 0xff, 0x0c, 0x21, 0x4b, 0x5e,
    0xc9, 0x97, 0x52, 0x5a, 0xdb, 0xbb, 0x5d, 0x81, 0x2a, 0xd6, 0xce, 0x14, 0xce, 0x7a, 0xe7, 0x9a,
    0x39, 0xad, 0xf5, 0x3d, 0x6a, 0xf5, 0x02, 0xf5, 0x3c, 0x0b, 0xf8, 0xc9, 0xfc, 0x3f, 0xb7, 0x51,
    0x06, 0xc6, 0x45, 0xdc, 0x0e, 0x0a, 0xd2, 0xf2, 0xca, 0x44, 0xde, 0x30, 0xdf, 0x36, 0x03, 0x09,
    0x95, 0xd0, 0x65, 0x40, 0xb9, 0x4f, 0xd8, 0x36, 0x47, 0xbe, 0xef, 0x39, 0xb6, 0xd3, 0x94, 0x3b,
    0xfc, 0x24, 0xb7, 0x2a, 0x3f, 0x7f, 0xc3, 0x59, 0xa0, 0x76, 0x09, 0x3e, 0xe4, 0xfa, 0xc1, 0x03,
    0x02,
];

#[test]
fn hopper_known_answer() {
    let signature = &KAT_REPORT[KAT_REPORT.len() - 96..];
    assert!(signature[0] >= 0x80); // DER must prepend a sign byte to r.
    assert_eq!(&signature[48..50], &[0, 0x10]); // DER must strip the zero from s.
    let f = Fixture::new();
    f.probes();
    f.check(
        "static Hopper",
        [
            &envelope(KAT_REPORT, KAT_PEM),
            KAT_ROOT,
            &[],
            &[],
            KAT_EXPECTED,
        ],
        true,
    );
}
