#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

use std::{fmt::Write, process::Command};

fn bytes(b: &[u8]) -> String {
    format!(
        "[{}]",
        b.iter()
            .map(|x| format!("{x}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn openssl_bin() -> &'static str {
    let path = "/opt/homebrew/opt/openssl@3.5/bin/openssl";
    if std::path::Path::new(path).is_file() {
        path
    } else {
        "openssl"
    }
}
fn openssl(d: &wasi::Temp, args: &str) -> Vec<u8> {
    let o = Command::new(openssl_bin())
        .current_dir(&d.0)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o.stdout
}
// Construct DER directly so even invalid profiles have a real OpenSSL signature.
fn der(tag: u8, body: impl AsRef<[u8]>) -> Vec<u8> {
    let b = body.as_ref();
    let mut out = vec![tag];
    match b.len() {
        0..=127 => out.push(u8::try_from(b.len()).unwrap()),
        128..=255 => out.extend([129, u8::try_from(b.len()).unwrap()]),
        n => {
            out.push(130);
            out.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    out.extend(b);
    out
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(48, parts.concat())
}
fn ext(id: u8, flag: Option<u8>, value: &[u8]) -> Vec<u8> {
    seq(&[
        der(6, [85, 29, id]),
        flag.map(|v| der(1, [v])).unwrap_or_default(),
        der(4, value),
    ])
}
fn entry(serial: &[u8], extensions: Vec<u8>) -> Vec<u8> {
    seq(&[der(2, serial), der(23, FUTURE), extensions])
}
const PAST: &[u8] = b"691231235959Z";
const FUTURE: &[u8] = b"490101000000Z";
const ED: &[u8] = &[48, 5, 6, 3, 43, 101, 112];
const EC: &[u8] = &[48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2];

const PROBE: &str = r"
import std.crypto.x509 {X509CrlMetadata,X509CrlCheck,X509Error,X509RevocationStatus,
 X509_MAX_CRL_NUMBER_BYTES,x509_crl_number_cmp,x509_verify_crl_issuer,x509_verify_crl_with_meta,x509_verify_crl};

fn matches_meta(let m:X509CrlMetadata, copy count:usize, let number:[u8;20], copy n:usize)->bool{
 if m.this_update_utc != -1i64 || m.next_update_utc != 2493072000i64 ||
    m.entry_count != count || m.has_crl_number != (n != 0usize) || m.crl_number_len != n {return false;}
 for i in 0..20 {if m.crl_number[i]!=number[i]{return false;}}
 true
}
fn valid(let leaf:Slice[u8],let ca:Slice[u8],let crl:Slice[u8],copy count:usize,
         let number:[u8;20],copy n:usize,copy revoked:bool)->bool{
 match x509_verify_crl_issuer(ca,crl,1700000000u64){
  Ok(m)=>{if !matches_meta(m,count,number,n){return false;}},_=>return false
 }
 match x509_verify_crl_with_meta(leaf,ca,crl,1700000000u64){
  Ok(c)=>{if !matches_meta(c.meta,count,number,n){return false;}
   match c.status{X509RevocationStatus::Revoked=>return revoked,_=>return !revoked}
  },_=>return false
 }
 false
}
fn main(sink root:RootCap)->i32{
 var a=[0u8;20];var b=[0u8;20];a[19]=255u8;b[18]=1u8;
 if X509_MAX_CRL_NUMBER_BYTES!=20usize || x509_crl_number_cmp(a,b)!= -1i32 ||
    x509_crl_number_cmp(b,a)!=1i32 || x509_crl_number_cmp(b,b)!=0i32{return 250i32;}
 a[0]=128u8;if x509_crl_number_cmp(a,b)!=1i32{return 251i32;}
";

#[test]
fn authenticated_crl_metadata() {
    let d = wasi::temp();
    d.grant("");
    let mut src = PROBE.to_owned();
    cases(&d, &mut src);
    writeln!(src, "0i32}}").unwrap();
    d.source(&src);
    for mode in ["--dev", "--release"] {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("TMPDIR", &d.0)
            .env("SILEX_CACHE_DIR", "")
            .args([
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--out",
                "out",
                "--no-cache",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{mode} {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}

fn dn(name: &str) -> Vec<u8> {
    seq(&[der(49, seq(&[der(6, [85, 4, 3]), der(12, name)]))])
}

struct Signer<'a> {
    d: &'a wasi::Temp,
    key: &'a str,
    alg: &'static [u8],
    spki: Vec<u8>,
}
impl<'a> Signer<'a> {
    fn new(d: &'a wasi::Temp, key: &'a str) -> Self {
        let (alg, params) = if key == "ec" {
            (EC, "EC -pkeyopt ec_paramgen_curve:P-256")
        } else {
            (ED, "ED25519")
        };
        openssl(d, &format!("genpkey -algorithm {params} -out {key}.key"));
        let spki = openssl(d, &format!("pkey -in {key}.key -pubout -outform DER"));
        Self { d, key, alg, spki }
    }
    fn sign(&self, tbs: Vec<u8>) -> Vec<u8> {
        std::fs::write(self.d.0.join("tbs"), &tbs).unwrap();
        let digest = if self.alg == EC { "-digest sha256" } else { "" };
        let sig = openssl(
            self.d,
            &format!(
                "pkeyutl -sign -rawin {digest} -inkey {}.key -in tbs",
                self.key
            ),
        );
        seq(&[tbs, self.alg.to_vec(), der(3, [vec![0], sig].concat())])
    }
    fn cert(&self, subject: &str, extensions: &[Vec<u8>]) -> Vec<u8> {
        let (version, wrap) = if extensions.is_empty() {
            (vec![], vec![])
        } else {
            (der(160, der(2, [2])), der(163, seq(extensions)))
        };
        self.sign(seq(&[
            version,
            der(2, [42]),
            self.alg.to_vec(),
            dn("ca"),
            seq(&[der(23, PAST), der(23, FUTURE)]),
            dn(subject),
            self.spki.clone(),
            wrap,
        ]))
    }
    fn crl(&self, entries: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
        let list = if entries.is_empty() {
            vec![]
        } else {
            der(48, entries)
        };
        let wrap = if extensions.is_empty() {
            vec![]
        } else {
            der(160, seq(extensions))
        };
        self.sign(seq(&[
            der(2, [1]),
            self.alg.to_vec(),
            dn("ca"),
            der(23, PAST),
            der(23, FUTURE),
            list,
            wrap,
        ]))
    }
}

fn number(content: &[u8]) -> Vec<u8> {
    ext(20, None, &der(2, content))
}

// Keep large repeated lists out of the compiler's array literal parser.
fn fixture(src: &mut String, id: usize, crl: &[u8], count: usize) {
    if count < 1024 {
        writeln!(src, "let c{id}={};", bytes(crl)).unwrap();
        return;
    }
    let item = entry(&[7], vec![]);
    let off = crl.windows(item.len()).position(|w| w == item).unwrap();
    let end = off + count * item.len();
    assert_eq!(&crl[off..end], item.repeat(count));
    writeln!(
        src,
        r"let head{id}={};let item{id}={};let tail{id}={};var c{id}=[0u8;{}];
 for i in 0..{off}{{c{id}[i]=head{id}[i];}}
 for i in {off}..{end}{{c{id}[i]=item{id}[(i-{off}usize)%item{id}.len];}}
 for i in {end}..c{id}.len{{c{id}[i]=tail{id}[i-{end}usize];}}",
        bytes(&crl[..off]),
        bytes(&item),
        bytes(&crl[end..]),
        crl.len()
    )
    .unwrap();
}

fn cases(d: &wasi::Temp, src: &mut String) {
    let ed = Signer::new(d, "ed");
    let ec = Signer::new(d, "ec");
    let wrong = Signer::new(d, "wrong");
    let basic = ext(19, Some(255), &seq(&[der(1, [255])]));
    let usage = |bits: u8| {
        ext(
            15,
            Some(255),
            &der(3, [u8::try_from(bits.trailing_zeros()).unwrap(), bits]),
        )
    };
    let ca = [basic.clone(), usage(6)];
    let client = usage(128);
    for (name, cert) in [
        ("ed", ed.cert("ca", &ca)),
        ("ec", ec.cert("ca", &ca)),
        ("edleaf", ed.cert("leaf", std::slice::from_ref(&client))),
        ("ecleaf", ec.cert("leaf", std::slice::from_ref(&client))),
        ("mismatch", ed.cert("other", &ca)),
        ("vone", ed.cert("ca", &[])),
        ("noku", ed.cert("ca", std::slice::from_ref(&basic))),
        (
            "nonca",
            ed.cert("ca", &[ext(19, None, &seq(&[])), usage(6)]),
        ),
        ("nocert", ed.cert("ca", &[basic.clone(), usage(2)])),
        ("nocrl", ed.cert("ca", &[basic.clone(), usage(4)])),
        ("badusage", ed.cert("other", &[basic, usage(4)])),
        ("dp", ed.cert("leaf", &[client, ext(31, None, &seq(&[]))])),
    ] {
        writeln!(src, "let {name}={};", bytes(&cert)).unwrap();
    }
    let other = entry(&[7], vec![]);
    let hit = entry(&[42], vec![]);
    let mut id = 0;
    let mut accept = |signer: &Signer,
                      entries: &[u8],
                      count: usize,
                      revoked: bool,
                      content: &[u8]| {
        id += 1;
        let mut expected = [0; 20];
        let mut magnitude = content;
        if content.len() > 1 && content[0] == 0 {
            magnitude = &content[1..];
        }
        expected[20 - magnitude.len()..].copy_from_slice(magnitude);
        let extensions = if content.is_empty() {
            vec![]
        } else {
            vec![number(content)]
        };
        fixture(src, id, &signer.crl(entries, &extensions), count);
        let key = signer.key;
        writeln!(src,"if !valid({key}leaf[..],{key}[..],c{id}[..],{count}usize,{},{}usize,{revoked}){{return {id}i32;}}",bytes(&expected),magnitude.len()).unwrap();
        eprintln!("case {id}: {key} count={count} number={content:?} revoked={revoked}");
    };
    for signer in [&ed, &ec] {
        for value in [&[][..], &[1][..]] {
            accept(signer, &[], 0, false, value);
            accept(signer, &hit, 1, true, value);
            accept(
                signer,
                &[hit.clone(), other.clone()].concat(),
                2,
                true,
                value,
            );
            accept(signer, &other.repeat(1024), 1024, false, value);
        }
    }
    for value in [
        vec![0],
        vec![0, 128],
        vec![0, 255],
        vec![1, 0],
        [vec![0], vec![128; 19]].concat(),
        [vec![0], vec![128; 20]].concat(),
        [vec![0], vec![255; 20]].concat(),
    ] {
        accept(&ed, &[], 0, false, &value);
    }
    let entry_number = entry(&[42], seq(&[number(&[99])]));
    accept(&ed, &entry_number, 1, true, &[]);
    accept(&ed, &entry_number, 1, true, &[3]);

    let mut reject = |crl: Vec<u8>, error: &str| {
        id += 1;
        fixture(src, id, &crl, 0);
        errors(
            src,
            id,
            "edleaf",
            "ed",
            &format!("c{id}"),
            "1700000000u64",
            error,
        );
    };
    for value in [
        der(2, [128]),
        der(2, []),
        der(2, [0, 1]),
        vec![2, 1, 1, 0],
        der(4, [1]),
        der(2, [1; 21]),
        der(2, [vec![0], vec![128; 21]].concat()),
    ] {
        reject(ed.crl(&[], &[ext(20, None, &value)]), "Der");
    }
    reject(ed.crl(&[], &[number(&[1]), number(&[2])]), "Duplicate");
    reject(
        ed.crl(&[], &[ext(20, Some(255), &der(2, [1]))]),
        "Unsupported",
    );
    for oid in [27, 28] {
        reject(ed.crl(&[], &[ext(oid, None, &[5, 0])]), "Unsupported");
    }
    reject(
        ed.crl(
            &[],
            &(40..57)
                .map(|oid| ext(oid, None, &[5, 0]))
                .collect::<Vec<_>>(),
        ),
        "Bounds",
    );
    for (late, error) in [
        (entry(&[0], vec![]), "Der"),
        (entry(&[7], seq(&[ext(29, None, &[5, 0])])), "Unsupported"),
    ] {
        reject(ed.crl(&[hit.clone(), late].concat(), &[]), error);
    }
    for (start, end) in [(PAST, PAST), (FUTURE, FUTURE), (FUTURE, PAST)] {
        reject(
            ed.sign(seq(&[
                der(2, [1]),
                ED.to_vec(),
                dn("ca"),
                der(23, start),
                der(23, end),
            ])),
            "Time",
        );
    }
    let mut changed = ed.crl(&hit, &[number(&[1])]);
    let pos = changed
        .windows(5)
        .position(|w| w == [4, 3, 2, 1, 1])
        .unwrap();
    changed[pos + 4] = 2;
    reject(changed, "Signature");
    reject(wrong.crl(&[], &[]), "Signature");

    id += 1;
    fixture(src, id, &ed.crl(&other.repeat(1025), &[]), 1025);
    errors(
        src,
        id,
        "edleaf",
        "ed",
        &format!("c{id}"),
        "1700000000u64",
        "Bounds",
    );

    writeln!(src,"let good={};var huge=[0u8;65537];let malformed=[0u8];var bad=edleaf;bad[bad.len-1]=bad[bad.len-1]^1u8;",bytes(&ed.crl(&[],&[]))).unwrap();
    for (crl, now, error) in [
        ("huge", "18446744073709551615u64", "Bounds"),
        ("good", "253402300800u64", "Time"),
        ("good", "18446744073709551615u64", "Time"),
    ] {
        id += 1;
        errors(src, id, "edleaf", "ed", crl, now, error);
    }
    for issuer in ["vone", "noku", "nonca", "nocert", "nocrl"] {
        id += 1;
        writeln!(src,"match x509_verify_crl_issuer({issuer}[..],good[..],1700000000u64){{Err(X509Error::Usage)=>{{}},_=>return {id}i32}}").unwrap();
    }
    for issuer in ["vone", "noku"] {
        for api in ["x509_verify_crl", "x509_verify_crl_with_meta"] {
            id += 1;
            writeln!(src,"match {api}(edleaf[..],{issuer}[..],good[..],1700000000u64){{Ok(_)=>{{}},_=>return {id}i32}}").unwrap();
        }
    }
    for (leaf, issuer, error) in [
        ("dp", "malformed", "Unsupported"),
        ("edleaf", "badusage", "Usage"),
        ("edleaf", "mismatch", "Issuer"),
        ("bad", "ed", "Signature"),
    ] {
        id += 1;
        leaf_errors(src, id, leaf, issuer, "malformed", "1700000000u64", error);
    }
}

fn errors(
    src: &mut String,
    id: usize,
    leaf: &str,
    issuer: &str,
    crl: &str,
    now: &str,
    error: &str,
) {
    writeln!(src,"match x509_verify_crl_issuer({issuer}[..],{crl}[..],{now}){{Err(X509Error::{error})=>{{}},_=>return {id}i32}}").unwrap();
    leaf_errors(src, id, leaf, issuer, crl, now, error);
}
fn leaf_errors(
    src: &mut String,
    id: usize,
    leaf: &str,
    issuer: &str,
    crl: &str,
    now: &str,
    error: &str,
) {
    eprintln!("case {id}: {leaf} {issuer} {crl} {now} {error}");
    for api in ["x509_verify_crl", "x509_verify_crl_with_meta"] {
        writeln!(src,"match {api}({leaf}[..],{issuer}[..],{crl}[..],{now}){{Err(X509Error::{error})=>{{}},_=>return {id}i32}}").unwrap();
    }
}
