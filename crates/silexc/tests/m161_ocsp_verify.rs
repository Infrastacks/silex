#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write, fs, process::Command};

const IMPORTS: &str = r"
import std.crypto.x509 {
 X509ChainVerifier, X509Error, X509Step, X509RevocationStatus,
 X509_MAX_OCSP_BYTES, X509_MAX_OCSP_RESPONSES, X509_MAX_OCSP_EXTENSIONS,
 x509_verify_ocsp, x509_verify_ocsp_with_meta, x509_verify_crl,
 x509_verified_pin_index, x509_verified_chain_depth, x509_verify_init, x509_verify_step
};
";

#[test]
fn no_capabilities() {
    let d = wasi::temp();
    d.grant("");
    d.source(&format!(
        r#"{IMPORTS}
fn main(sink root:RootCap)->i32{{
 let v=x509_verify_init();
 let b=b"x";
 let _=x509_verify_ocsp(b[..],b[..],b[..],0u64);
 let _=x509_verify_ocsp_with_meta(b[..],b[..],b[..],0u64);
 (x509_verified_pin_index(v)+x509_verified_chain_depth(v)) as i32
}}"#
    ));
    d.run(&["check", "m.sx"], "", None);
    for mode in ["--dev", "--release"] {
        let report = d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--max-stack-bytes=65536",
            ],
            "",
            None,
        );
        let bytes = report
            .split_once(r#""max_call_chain_bytes":"#)
            .unwrap()
            .1
            .split([',', '}'])
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        eprintln!("OCSP probe {mode} call chain {bytes} B");
        assert!((1..=65_536).contains(&bytes));
    }
    d.run(
        &[
            "build",
            "m.sx",
            "--freestanding",
            "--release",
            "--emit=exe",
            "--max-stack-bytes=65536",
            "--boot-format=pvh",
            "--out",
            "out",
            "--no-cache",
        ],
        "x86_64-unknown-none-elf",
        None,
    );
}

type Bytes = Vec<u8>;

fn ssl(d: &wasi::Temp, args: &str) -> Bytes {
    static OPENSSL: std::sync::OnceLock<&str> = std::sync::OnceLock::new();
    let bin = OPENSSL.get_or_init(|| {
        let path = [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        ]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .unwrap_or("openssl");
        let version = Command::new(path).arg("version").output().unwrap();
        assert!(
            version.status.success() && version.stdout.starts_with(b"OpenSSL 3.5."),
            "{path}: {version:?}"
        );
        path
    });
    let out = Command::new(bin)
        .current_dir(&d.0)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}
fn literal(bytes: &[u8]) -> String {
    let mut s = String::from("b\"");
    for byte in bytes {
        write!(s, "\\x{byte:02x}").unwrap();
    }
    s.push('"');
    s
}

const CA: &str =
    "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign,cRLSign";
const LEAF: &str = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nsubjectAltName=DNS:example.org\ncrlDistributionPoints=URI:http://example.org/crl";
const RESP: &str = "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=OCSPSigning\nnoCheck=ignored";

fn issue(d: &wasi::Temp, name: &str, issuer: &str, extensions: &str, options: &str) -> Bytes {
    let serial = match name {
        "leaf" => "0x12",
        "res" => "0x13",
        _ => "0x14",
    };
    fs::write(d.0.join("ext"), extensions).unwrap();
    ssl(
        d,
        &format!(
            "x509 -req -in {name}.csr -CA {issuer}.pem -CAkey {issuer}.key -set_serial {serial} -extfile ext {options} -out {name}.pem"
        ),
    );
    ssl(d, &format!("x509 -in {name}.pem -outform DER"))
}
fn fixtures(d: &wasi::Temp, algorithm: &str, md: &str) -> (Bytes, Bytes, Bytes) {
    ssl(
        d,
        "req -new -x509 -newkey ed25519 -nodes -subj /CN=root -keyout root.key -out root.pem -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign",
    );
    for (name, key) in [("ca", algorithm), ("leaf", "ed25519"), ("res", algorithm)] {
        ssl(
            d,
            &format!(
                "req -new -newkey {key} -nodes -subj /CN={name} -keyout {name}.key -out {name}.csr"
            ),
        );
    }
    let ca = issue(d, "ca", "root", CA, "-days 3650");
    let leaf = issue(d, "leaf", "ca", LEAF, &format!("-days 3650 {md}"));
    let res = issue(d, "res", "ca", RESP, &format!("-days 3650 {md}"));
    (leaf, ca, res)
}

fn response(d: &wasi::Temp, signer: &str, request: &str, options: &str, status: &str) -> Bytes {
    let row = match status {
        "good" => "V\t490101000000Z\t\t12\tunknown\t/CN=leaf\n",
        "revoked" => "R\t490101000000Z\t240101000000Z\t12\tunknown\t/CN=leaf\n",
        "reason" => "R\t490101000000Z\t240101000000Z,keyCompromise\t12\tunknown\t/CN=leaf\n",
        "unknown" => "V\t490101000000Z\t\t13\tunknown\t/CN=other\n",
        _ => panic!(),
    };
    fs::write(d.0.join("index"), row).unwrap();
    ssl(
        d,
        &format!(
            "ocsp -no_nonce -issuer ca.pem {request} -index index -CA ca.pem -rsigner {signer}.pem -rkey {signer}.key {options} -respout reply"
        ),
    );
    fs::read(d.0.join("reply")).unwrap()
}

fn run(d: &wasi::Temp, src: &str) {
    d.grant("");
    d.source(&format!("{IMPORTS}\n{src}"));
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--out",
                "out",
                "--no-cache",
            ],
            "",
            None,
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}

// Read the UTC stamps from the OpenSSL fixture independently of Silex.
fn epochs(b: &[u8]) -> Vec<u64> {
    b.windows(17)
        .filter(|s| s[..2] == [24, 15] && s[16] == b'Z' && s[2..16].iter().all(u8::is_ascii_digit))
        .map(|s| {
            let digits = |start, end| {
                std::str::from_utf8(&s[start..end])
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            };
            let y = digits(2, 6);
            let m = digits(6, 8);
            let leap = |year| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let mut days = digits(8, 10) - 1;
            for year in 1970..y {
                days += 365 + u64::from(leap(year));
            }
            for month in 1..m {
                days += match month {
                    2 => 28 + u64::from(leap(y)),
                    4 | 6 | 9 | 11 => 30,
                    _ => 31,
                };
            }
            days * 86400 + digits(10, 12) * 3600 + digits(12, 14) * 60 + digits(14, 16)
        })
        .collect()
}

const PROBE: &str = r"
fn valid(let leaf:Slice[u8],let ca:Slice[u8],let b:Slice[u8],copy produced:i64,
 copy current:i64,copy next:i64,copy delegated:bool,copy revoked:bool)->bool{
 let now=produced as u64;
 match x509_verify_ocsp_with_meta(leaf,ca,b,now){
  Ok(c)=>{
   if c.meta.produced_at_utc!=produced || c.meta.this_update_utc!=current ||
      c.meta.next_update_utc!=next || c.meta.delegated_responder!=delegated{return false;}
   match c.status{X509RevocationStatus::Revoked=>{if !revoked{return false;}},_=>{if revoked{return false;}}}
  },_=>return false
 }
 match x509_verify_ocsp(leaf,ca,b,now){
  Ok(X509RevocationStatus::Revoked)=>revoked,Ok(X509RevocationStatus::Good)=>!revoked,_=>false
 }
}
fn main(sink root:RootCap)->i32{
 if size_of[X509ChainVerifier]()!=360usize || align_of[X509ChainVerifier]()!=8usize{return 250i32;}
 if X509_MAX_OCSP_BYTES!=4096usize || X509_MAX_OCSP_RESPONSES!=16usize || X509_MAX_OCSP_EXTENSIONS!=16usize{return 251i32;}
";

#[test]
fn openssl_responses() {
    let d = wasi::temp();
    let mut src = PROBE.to_owned();
    let mut case = 0;
    for (key, md, sign) in [
        ("ed25519", "", ""),
        (
            "ec -pkeyopt ec_paramgen_curve:P-256",
            "-sha256",
            "-rmd sha256",
        ),
        (
            "ec -pkeyopt ec_paramgen_curve:P-384",
            "-sha384",
            "-rmd sha384",
        ),
        ("rsa:2048", "-sha256", "-rmd sha256"),
        ("rsa:2048", "-sha384", "-rmd sha384"),
        (
            "rsa:2048",
            "-sha256",
            "-rmd sha256 -rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:digest",
        ),
        (
            "rsa:2048",
            "-sha384",
            "-rmd sha384 -rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:digest",
        ),
    ] {
        let (leaf, ca, _) = fixtures(&d, key, md);
        let n = case;
        writeln!(
            src,
            "let leaf{n}={};let ca{n}={};",
            literal(&leaf),
            literal(&ca)
        )
        .unwrap();
        for (signer, req, opts, status) in [
            ("ca", "-sha256 -cert leaf.pem", "-resp_no_certs", "good"),
            ("res", "-sha384 -cert leaf.pem", "", "good"),
            ("ca", "-sha384 -cert leaf.pem", "", "good"),
            (
                "res",
                "-sha256 -serial 1 -serial 2 -cert leaf.pem",
                "",
                "good",
            ),
            ("ca", "-sha256 -cert leaf.pem", "", "revoked"),
            ("res", "-sha384 -cert leaf.pem", "", "reason"),
            ("ca", "-sha256 -cert leaf.pem", "", "unknown"),
        ] {
            case += 1;
            let b = response(&d, signer, req, &format!("-ndays 1 {sign} {opts}"), status);
            let times = epochs(&b);
            let now = times[0];
            writeln!(src, "let b{case}={};", literal(&b)).unwrap();
            if status == "unknown" {
                writeln!(src,"match x509_verify_ocsp(leaf{n}[..],ca{n}[..],b{case}[..],{now}u64){{Err(X509Error::Untrusted)=>{{}},_=>return {case}i32}}").unwrap();
            } else {
                let end = times.len();
                writeln!(src,"if !valid(leaf{n}[..],ca{n}[..],b{case}[..],{now}i64,{}i64,{}i64,{},{}){{return {case}i32;}}",times[end-2],times[end-1],signer=="res",status!="good").unwrap();
            }
        }
    }
    src.push_str("0i32}");
    run(&d, &src);
}

const CHAIN: &str = r#"
fn chain_test(let chain:Slice[u8],let lengths:Slice[usize],let pins:Slice[u8],let sizes:Slice[usize],
 copy now:u64,copy depth:usize,copy pin:usize)->bool{
 let host=b"example.org";
 var v=x509_verify_init();
 for i in 0..10 {
  if x509_verified_chain_depth(v)!=0usize || x509_verified_pin_index(v)!=0usize{return false;}
  match x509_verify_step(inout v,chain,lengths,pins,sizes,host[..],false,now){
   X509Step::Continue=>{},
   X509Step::Err(_)=>return pin==0usize && x509_verified_chain_depth(v)==0usize && x509_verified_pin_index(v)==0usize,
   X509Step::Verified(_)=>{
    if pin==0usize || x509_verified_chain_depth(v)!=depth || x509_verified_pin_index(v)!=pin{return false;}
    match x509_verify_step(inout v,chain,lengths,pins,sizes,host[..],false,now){
     X509Step::Err(_)=>return x509_verified_chain_depth(v)==0usize && x509_verified_pin_index(v)==0usize,
     _=>return false
    }
   }
  }
 }
 false
}
fn main(sink root:RootCap)->i32{
"#;

#[test]
fn provenance() {
    let d = wasi::temp();
    let (leaf, ca, res) = fixtures(&d, "ed25519", "");
    // Same subject as the issuer, different key. The first pin must leave a
    // nonzero search cursor but no authenticated provenance on Continue.
    ssl(
        &d,
        "req -new -newkey ed25519 -nodes -subj /CN=ca -keyout other.key -out other.csr",
    );
    let wrong = issue(&d, "other", "root", CA, "-days 365");
    let root = ssl(&d, "x509 -in root.pem -outform DER");
    let upper = issue(&d, "res", "root", CA, "-days 365");
    let lower = issue(&d, "ca", "res", CA, "-days 365");
    let now = epochs(&response(
        &d,
        "ca",
        "-sha256 -cert leaf.pem",
        "-ndays 1",
        "good",
    ))[0];
    let mut src = CHAIN.to_owned();
    let chain = [leaf.as_slice(), &ca].concat();
    writeln!(
        src,
        "let chain={};let lengths=[{}usize,{}usize];",
        literal(&chain),
        leaf.len(),
        ca.len()
    )
    .unwrap();
    for (case, (count, pin, target)) in [
        (1usize, 1usize, &leaf),
        (1, 2, &ca),
        (2, 3, &root),
        (2, 4, &root),
        (2, 5, &root),
        (2, 0, &res),
    ]
    .iter()
    .enumerate()
    {
        let mut pins = wrong.repeat(pin.saturating_sub(1usize));
        pins.extend(*target);
        let mut sizes = format!("{}usize,", wrong.len()).repeat(pin.saturating_sub(1));
        write!(sizes, "{}usize", target.len()).unwrap();
        let n = if *count == 1 { leaf.len() } else { chain.len() };
        writeln!(src,"let p{case}={};let s{case}=[{sizes}];if !chain_test(chain[..{n}],lengths[..{count}],p{case}[..],s{case}[..],{now}u64,{}usize,{pin}usize){{return {}i32;}}",literal(&pins),count-1,case+1).unwrap();
    }
    let deep = [leaf.as_slice(), &lower, &upper].concat();
    writeln!(src, "let deep={};let lens=[{}usize,{}usize,{}usize];let anchor={};let size=[{}usize];if !chain_test(deep[..],lens[..],anchor[..],size[..],{now}u64,2usize,1usize){{return 7i32;}}",
        literal(&deep), leaf.len(), lower.len(), upper.len(), literal(&root), root.len()).unwrap();
    src.push_str("0i32}");
    run(&d, &src);
}

fn der(tag: u8, data: impl AsRef<[u8]>) -> Bytes {
    let data = data.as_ref();
    let mut out = vec![tag];
    match data.len() {
        0..=127 => out.push(u8::try_from(data.len()).unwrap()),
        128..=255 => out.extend([129, u8::try_from(data.len()).unwrap()]),
        n => {
            out.push(130);
            out.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    out.extend(data);
    out
}
fn seq(fields: &[Bytes]) -> Bytes {
    der(48, fields.concat())
}

// Split a known-good fixture. Preserve encoded tags and lengths on each field.
fn children(input: &[u8]) -> Vec<Bytes> {
    fn header(b: &[u8]) -> (usize, usize) {
        match b[1] {
            129 => (3, usize::from(b[2])),
            130 => (4, usize::from(u16::from_be_bytes([b[2], b[3]]))),
            n => (2, usize::from(n)),
        }
    }
    let mut b = &input[header(input).0..];
    let mut fields = vec![];
    while !b.is_empty() {
        let (offset, len) = header(b);
        let (item, rest) = b.split_at(offset + len);
        fields.push(item.to_vec());
        b = rest;
    }
    fields
}

fn signed(d: &wasi::Temp, tbs: Bytes, signer: &str, extra: &[u8]) -> Bytes {
    fs::write(d.0.join("tbs"), &tbs).unwrap();
    let sig = ssl(
        d,
        &format!("pkeyutl -sign -rawin -inkey {signer}.key -in tbs"),
    );
    seq(&[
        tbs,
        seq(&[der(6, [43, 101, 112])]),
        der(3, [vec![0], sig].concat()),
        extra.to_vec(),
    ])
}
fn envelope(basic: Bytes) -> Bytes {
    let bytes = seq(&[der(6, [43, 6, 1, 5, 5, 7, 48, 1, 1]), der(4, basic)]);
    seq(&[der(10, [0]), der(160, bytes)])
}
fn certs(certs: &[Bytes]) -> Bytes {
    der(160, seq(certs))
}
fn ext(id: u8, critical: bool) -> Bytes {
    seq(&[
        der(6, [42, 3, id]),
        if critical { der(1, [255]) } else { vec![] },
        der(4, [5, 0]),
    ])
}
fn extensions(list: &[Bytes]) -> Bytes {
    der(161, seq(list))
}

// Generate one assertion per case. A nonzero process exit identifies the exact input.
struct Cases {
    src: String,
    count: usize,
    now: u64,
}
impl Cases {
    fn new(leaf: &[u8], ca: &[u8], now: u64) -> Self {
        let src = format!(
            "{PROBE}let leaf={};let ca={};\n",
            literal(leaf),
            literal(ca)
        );
        Self { src, count: 0, now }
    }
    #[track_caller]
    fn check(&mut self, leaf: &str, ca: &str, b: &[u8], now: u64, expected: &str) {
        self.count += 1;
        let n = self.count;
        eprintln!("case {n}: {} {expected}", std::panic::Location::caller());
        let pattern = if expected == "Good" {
            "Ok(X509RevocationStatus::Good)".to_owned()
        } else {
            format!("Err(X509Error::{expected})")
        };
        writeln!(self.src,"let b{n}={};match x509_verify_ocsp({leaf}[..],{ca}[..],b{n}[..],{now}u64){{{pattern}=>{{}},_=>return {n}i32}}",literal(b)).unwrap();
    }
    #[track_caller]
    fn expect(&mut self, b: &[u8], expected: &str) {
        self.check("leaf", "ca", b, self.now, expected);
    }
    fn finish(mut self, d: &wasi::Temp) {
        self.src.push_str("0i32}");
        run(d, &self.src);
    }
}

fn basic_fields(response: &[u8]) -> Vec<Bytes> {
    let bytes = children(&children(&children(response)[1])[0]);
    children(&children(&bytes[1])[0])
}

#[test]
fn signature_algorithm() {
    let d = wasi::temp();
    let (leaf, ca, _) = fixtures(&d, "rsa:2048", "-sha256");
    let original = response(
        &d,
        "ca",
        "-sha256 -cert leaf.pem",
        "-ndays 1 -resp_no_certs -rmd sha256",
        "good",
    );
    let mut cases = Cases::new(&leaf, &ca, epochs(&original)[0]);
    cases.expect(&original, "Good");
    let mut basic = basic_fields(&original);
    for (algorithm, error) in [
        (seq(&[der(6, [43, 101, 112])]), "Signature"), // Ed25519
        (
            seq(&[der(6, [42, 134, 72, 134, 247, 13, 1, 1, 12]), der(5, [])]),
            "Signature",
        ), // SHA-384 with RSA
        (seq(&[der(6, [42, 3, 4])]), "Algorithm"),
    ] {
        basic[1] = algorithm;
        cases.expect(&envelope(seq(&basic)), error);
    }
    cases.finish(&d);
}

#[test]
fn strict_der() {
    let d = wasi::temp();
    let (leaf, ca, _) = fixtures(&d, "ed25519", "");
    let original = response(
        &d,
        "ca",
        "-sha256 -cert leaf.pem",
        "-ndays 1 -resp_no_certs",
        "good",
    );
    let now = epochs(&original)[0];
    let mut cases = Cases::new(&leaf, &ca, now);
    let bytes = children(&children(&children(&original)[1])[0]);
    let basic = children(&children(&bytes[1])[0]);
    let data = children(&basic[0]);
    let entry = children(&children(&data[2])[0]);
    let make = |fields: &[Bytes]| envelope(signed(&d, seq(fields), "ca", &[]));
    let entries = |rows: &[Bytes]| make(&[data[0].clone(), data[1].clone(), seq(rows)]);
    let one = |fields: &[Bytes]| entries(&[seq(fields)]);
    cases.expect(&original, "Good");
    cases.expect(&one(&entry), "Good");
    let mut trailing = bytes.clone();
    trailing.push(der(5, []));
    cases.expect(&seq(&[der(10, [0]), der(160, seq(&trailing))]), "Der");
    let mut trailing = data.clone();
    trailing.push(der(5, []));
    cases.expect(&make(&trailing), "Der");
    let mut fields = entry.clone();
    let mut id = children(&entry[0]);
    id.push(der(5, []));
    fields[0] = seq(&id);
    cases.expect(&one(&fields), "Der");
    let mut fields = entry.clone();
    fields[3] = der(160, [children(&entry[3])[0].clone(), der(5, [])].concat());
    cases.expect(&one(&fields), "Der");
    let mut fields = entry.clone();
    let reason = der(160, [der(10, [1]), der(5, [])].concat());
    fields[1] = der(161, [entry[2].clone(), reason].concat());
    cases.expect(&one(&fields), "Der");
    // SHA-512 and SHA-512/256. Keep the SHA-256 hashes to catch fallback.
    for suffix in [3, 6] {
        let mut id = children(&entry[0]);
        id[0] = seq(&[der(6, [96, 134, 72, 1, 101, 3, 4, 2, suffix]), der(5, [])]);
        let mut fields = entry.clone();
        fields[0] = seq(&id);
        cases.expect(&one(&fields), "Unsupported");
    }
    let sha384 = response(&d, "ca", "-sha384 -cert leaf.pem", "-ndays 1", "good");
    let basic384 = basic_fields(&sha384);
    let data384 = children(&basic384[0]);
    let mut second = entry.clone();
    second[0] = children(&children(&data384[2])[0])[0].clone();
    cases.expect(&one(&second), "Good");
    cases.expect(&entries(&[seq(&entry), seq(&second)]), "Der");
    let mut wrong_type = bytes.clone();
    *wrong_type[0].last_mut().unwrap() = 2;
    cases.expect(
        &seq(&[der(10, [0]), der(160, seq(&wrong_type))]),
        "Unsupported",
    );
    let mut bad_id = data.clone();
    bad_id[0] = der(163, seq(&[]));
    cases.expect(&make(&bad_id), "Der");
    bad_id[0] = der(161, children(&children(&leaf)[0])[5].clone());
    cases.expect(&make(&bad_id), "Untrusted");
    let mut bad_sig = basic.clone();
    bad_sig[2] = der(3, [0]);
    cases.expect(&envelope(seq(&bad_sig)), "Der");
    let mut bad_leaf = leaf.clone();
    *bad_leaf.last_mut().unwrap() ^= 1;
    writeln!(cases.src, "let bad_leaf={};", literal(&bad_leaf)).unwrap();
    cases.check("bad_leaf", "ca", &original, now, "Signature");
    let sha1 = response(&d, "ca", "-sha1 -cert leaf.pem", "-ndays 1", "good");
    cases.check("leaf", "ca", &sha1, epochs(&sha1)[0], "Unsupported");
    cases.expect(
        &response(
            &d,
            "ca",
            "-sha256 -cert leaf.pem",
            "-ndays 1 -resp_key_id",
            "good",
        ),
        "Unsupported",
    );
    for code in [1, 2, 3, 5, 6] {
        cases.expect(&seq(&[der(10, [code])]), "Untrusted");
    }
    for code in [vec![4], vec![7], vec![0, 0], vec![]] {
        cases.expect(&seq(&[der(10, code)]), "Der");
    }
    for version in [0, 1] {
        cases.expect(
            &make(&[vec![der(160, der(2, [version]))], data.clone()].concat()),
            "Der",
        );
    }
    let mut other = children(&entry[0]);
    other[3] = der(2, [19]);
    let mut row = entry.clone();
    row[0] = seq(&other);
    cases.expect(&one(&row), "Untrusted");
    row.truncate(3);
    cases.expect(&entries(&[seq(&entry), seq(&row)]), "Good");
    row.push(der(160, der(24, b"20260229000000Z")));
    cases.expect(&entries(&[seq(&entry), seq(&row)]), "Time");
    let mut revoked = entry.clone();
    revoked[1] = der(161, &entry[2]);
    cases.expect(&entries(&[seq(&entry), seq(&revoked)]), "Der");
    for value in [vec![7], vec![11], vec![0, 1], vec![]] {
        revoked[1] = der(161, [entry[2].clone(), der(160, der(10, value))].concat());
        cases.expect(&one(&revoked), "Der");
    }
    cases.expect(&entries(&[]), "Der");
    let mut rows = vec![seq(&entry)];
    rows.extend(vec![seq(&row[..3]); 15]);
    cases.expect(&entries(&rows), "Good");
    rows.push(seq(&row[..3]));
    cases.expect(&entries(&rows), "Bounds");
    cases.expect(&one(&entry[..3]), "Der");
    let future = der(24, b"99991231235959Z");
    let past = der(24, b"19700101000000Z");
    let mut modified = data.clone();
    modified[1] = future.clone();
    cases.expect(&make(&modified), "Time");
    for (current, next, error) in [
        (future.clone(), future.clone(), "Time"),
        (past.clone(), past.clone(), "Time"),
        (future.clone(), past.clone(), "Der"),
        (past.clone(), future.clone(), "Good"),
        (der(24, b"20240229000000Z"), future.clone(), "Good"),
        (der(24, b"19691231235959Z"), future.clone(), "Time"),
        (der(24, b"20260431000000Z"), future.clone(), "Time"),
        (der(24, b"20260101000000+"), future.clone(), "Time"),
        (der(23, b"260101000000Z"), future.clone(), "Der"),
    ] {
        let mut fields = entry.clone();
        fields[2] = current;
        fields[3] = der(160, next);
        cases.expect(&one(&fields), error);
    }
    let end = epochs(&original)[2];
    cases.check("leaf", "ca", &original, end, "Good");
    cases.check("leaf", "ca", &original, end + 1, "Time");
    for (list, error) in [
        (vec![ext(1, true)], "Extension"),
        (vec![ext(1, false); 2], "Duplicate"),
        (vec![], "Extension"),
        ((1..=16).map(|i| ext(i, false)).collect(), "Good"),
        ((1..=17).map(|i| ext(i, false)).collect(), "Bounds"),
    ] {
        let mut fields = entry.clone();
        fields.push(extensions(&list));
        cases.expect(&one(&fields), error);
        let mut fields = data.clone();
        fields.push(extensions(&list));
        cases.expect(&make(&fields), error);
    }
    for serial in [vec![], vec![0], vec![0, 18], vec![128], vec![1; 21]] {
        let mut id = children(&entry[0]);
        id[3] = der(2, serial);
        let mut fields = entry.clone();
        fields[0] = seq(&id);
        cases.expect(&one(&fields), "Der");
    }
    for index in [1, 2] {
        let mut id = children(&entry[0]);
        let mut fields = entry.clone();
        id[index][2] ^= 1;
        fields[0] = seq(&id);
        cases.expect(&one(&fields), "Untrusted");
        id[index] = der(4, [0; 31]);
        fields[0] = seq(&id);
        cases.expect(&one(&fields), "Der");
    }
    let mut id = children(&entry[0]);
    let alg = children(&id[0]);
    for (param, error) in [(vec![], "Good"), (der(5, [0]), "Der")] {
        id[0] = seq(&[alg[0].clone(), param]);
        let mut fields = entry.clone();
        fields[0] = seq(&id);
        cases.expect(&one(&fields), error);
    }
    for bad in [der(128, [0]), der(130, [0]), der(129, [])] {
        let mut fields = entry.clone();
        fields[1] = bad;
        cases.expect(&one(&fields), "Der");
    }
    let mut bad = basic.clone();
    *bad[2].last_mut().unwrap() ^= 1;
    cases.expect(&envelope(seq(&bad)), "Signature");
    bad[2][2] = 1;
    cases.expect(&envelope(seq(&bad)), "Der");
    let mut bad = basic.clone();
    modified[1] = past;
    bad[0] = seq(&modified);
    cases.expect(&envelope(seq(&bad)), "Signature");
    cases.expect(&[original.clone(), vec![0]].concat(), "Der");
    cases.expect(&envelope([seq(&basic), vec![0]].concat()), "Der");
    for extra in [certs(&[]), certs(&[ca.clone(), ca.clone()])] {
        let mut fields = basic.clone();
        fields.push(extra);
        cases.expect(&envelope(seq(&fields)), "Der");
    }
    cases.expect(&[], "Bounds");
    cases.expect(&[0; 4097], "Bounds");
    cases.check("leaf", "ca", &original, 253_402_300_800, "Time");
    cases
        .src
        .push_str("let empty=[0u8;0];let large=[0u8;8193];");
    for input in ["empty", "large"] {
        cases.check(input, "ca", &original, now, "Bounds");
        cases.check("leaf", input, &original, now, "Bounds");
    }
    writeln!(cases.src,"match x509_verify_crl(leaf[..],ca[..],b1[..],{now}u64){{Err(X509Error::Unsupported)=>{{}},_=>return 240i32}}").unwrap();
    cases.finish(&d);
}

#[test]
fn authorization() {
    let d = wasi::temp();
    let (leaf, ca, res) = fixtures(&d, "ed25519", "");
    let mut profiles = vec![];
    for (from, to, error) in [
        ("\nnoCheck=ignored", "", "Untrusted"),
        (
            "noCheck=ignored",
            "1.3.6.1.5.5.7.48.1.5=DER:04:00",
            "Untrusted",
        ),
        (
            "noCheck=ignored",
            "1.3.6.1.5.5.7.48.1.5=critical,DER:05:00",
            "Unsupported",
        ),
        ("\nextendedKeyUsage=OCSPSigning", "", "Untrusted"),
        ("OCSPSigning", "serverAuth", "Untrusted"),
        ("OCSPSigning", "anyExtendedKeyUsage", "Untrusted"),
        (
            "OCSPSigning",
            "OCSPSigning,anyExtendedKeyUsage",
            "Untrusted",
        ),
        ("FALSE", "TRUE", "Untrusted"),
        (
            "digitalSignature",
            "digitalSignature,keyCertSign",
            "Untrusted",
        ),
        ("digitalSignature", "digitalSignature,cRLSign", "Untrusted"),
        ("digitalSignature", "keyEncipherment", "Untrusted"),
        ("\nkeyUsage=digitalSignature", "", "Untrusted"),
    ] {
        profiles.push((
            issue(&d, "res", "ca", &RESP.replace(from, to), "-days 365"),
            error,
        ));
    }
    ssl(&d, "req -new -key ca.key -subj /CN=cax -out renamed_ca.csr");
    fs::copy(d.0.join("ca.key"), d.0.join("renamed_ca.key")).unwrap();
    let renamed_ca = issue(&d, "renamed_ca", "root", CA, "-days 365");
    profiles.push((
        issue(&d, "res", "renamed_ca", RESP, "-days 365"),
        "Signature",
    ));
    profiles.push((issue(&d, "res", "root", RESP, "-days 365"), "Signature"));
    profiles.push((
        issue(
            &d,
            "res",
            "ca",
            RESP,
            "-not_before 200101000000Z -not_after 210101000000Z",
        ),
        "Time",
    ));
    let mut responder = children(&children(&res)[0]);
    let mut exts = children(&children(&responder[7])[0]);
    let nocheck = exts
        .iter()
        .find(|e| e.windows(9).any(|w| w == [43, 6, 1, 5, 5, 7, 48, 1, 5]))
        .unwrap()
        .clone();
    exts.push(nocheck);
    let mut duplicate = responder.clone();
    duplicate[7] = der(163, seq(&exts));
    profiles.push((signed(&d, seq(&duplicate), "ca", &[]), "Duplicate"));
    responder[5] = children(&children(&leaf)[0])[5].clone();
    profiles.push((signed(&d, seq(&responder), "ca", &[]), "Untrusted"));
    let mut bad_sig = res.clone();
    *bad_sig.last_mut().unwrap() ^= 1;
    profiles.push((bad_sig, "Signature"));
    let expired = "-not_before 200101000000Z -not_after 210101000000Z";
    let future = "-not_before 480101000000Z -not_after 490101000000Z";
    let expired_leaf = issue(&d, "leaf", "ca", LEAF, expired);
    let future_leaf = issue(&d, "leaf", "ca", LEAF, future);
    let critical_leaf = issue(
        &d,
        "leaf",
        "ca",
        &format!("{LEAF}\nnoCheck=critical,DER:05:00"),
        "-days 365",
    );
    let malformed_leaf = issue(
        &d,
        "leaf",
        "ca",
        &format!("{LEAF}\nnoCheck=DER:04:00"),
        "-days 365",
    );
    issue(&d, "leaf", "ca", LEAF, "-days 3650");
    let expired_ca = issue(&d, "ca", "root", CA, expired);
    let future_ca = issue(&d, "ca", "root", CA, future);
    let no_sign = issue(
        &d,
        "ca",
        "root",
        &CA.replace("digitalSignature,", ""),
        "-days 365",
    );
    let no_cert_sign = issue(
        &d,
        "ca",
        "root",
        &CA.replace("keyCertSign,", ""),
        "-days 365",
    );
    let not_ca = issue(&d, "ca", "root", &CA.replace("TRUE", "FALSE"), "-days 365");
    let no_usage = issue(
        &d,
        "ca",
        "root",
        "basicConstraints=critical,CA:TRUE",
        "-days 365",
    );
    ssl(
        &d,
        "req -new -newkey ed25519 -nodes -subj /CN=ca -keyout other.key -out other.csr",
    );
    let wrong = issue(&d, "other", "root", CA, "-days 365");
    issue(&d, "ca", "root", CA, "-days 3650");
    issue(&d, "res", "ca", RESP, "-days 3650");
    let direct = response(
        &d,
        "ca",
        "-sha256 -cert leaf.pem",
        "-ndays 1 -resp_no_certs",
        "good",
    );
    let delegated = response(&d, "res", "-sha256 -cert leaf.pem", "-ndays 1", "good");
    let now = epochs(&delegated)[0];
    let mut cases = Cases::new(&leaf, &ca, now);
    let mut basic = basic_fields(&delegated);
    for (cert, expected) in profiles {
        basic[3] = certs(&[cert]);
        cases.expect(&envelope(seq(&basic)), expected);
    }
    basic[3] = certs(std::slice::from_ref(&ca));
    cases.expect(&envelope(seq(&basic)), "Untrusted");
    cases.expect(&envelope(seq(&basic[..3])), "Untrusted");
    cases.expect(
        &envelope(signed(&d, basic[0].clone(), "ca", &certs(&[res]))),
        "Signature",
    );
    for (name, issuer, result) in [
        ("renamed_ca", renamed_ca, "Issuer"),
        ("expired_ca", expired_ca, "Time"),
        ("future_ca", future_ca, "Time"),
        ("no_sign", no_sign, "Untrusted"),
        ("no_cert_sign", no_cert_sign, "Usage"),
        ("not_ca", not_ca, "Usage"),
        ("wrong", wrong, "Signature"),
        ("no_usage", no_usage, "Good"),
    ] {
        writeln!(cases.src, "let {name}={};", literal(&issuer)).unwrap();
        cases.check("leaf", name, &direct, now, result);
    }
    for (name, cert, result) in [
        ("expired_leaf", expired_leaf, "Time"),
        ("future_leaf", future_leaf, "Time"),
        ("critical_leaf", critical_leaf, "Unsupported"),
        ("malformed_leaf", malformed_leaf, "Good"),
    ] {
        writeln!(cases.src, "let {name}={};", literal(&cert)).unwrap();
        cases.check(name, "ca", &direct, now, result);
    }
    cases.check("leaf", "no_sign", &delegated, now, "Good");

    // A pre-2050 GeneralizedTime is still invalid in a certificate, even
    // with a valid signature and a date inside the validity interval.
    let mut fields = children(&children(&leaf)[0]);
    fields[4] = seq(&[der(24, b"20260101000000Z"), der(23, b"490101000000Z")]);
    let invalid = signed(&d, seq(&fields), "ca", &[]);
    writeln!(cases.src, "let bad_time={};", literal(&invalid)).unwrap();
    cases.check("bad_time", "ca", &direct, now, "Time");
    cases.finish(&d);
}
