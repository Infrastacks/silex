#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::process::Command;

fn build(d: &wasi::Temp, mode: &str) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
    cmd.current_dir(&d.0)
        .env("SILEX_CACHE_DIR", "")
        .env("TMPDIR", &d.0)
        .args([
            "build",
            "m.sx",
            mode,
            "--emit=exe",
            "--out",
            "out",
            "--no-cache",
            "--diag=json",
        ]);
    cmd.args(["--max-stack-bytes", "1572863"]);
    let o = cmd.output().unwrap();
    let report = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{mode} {report} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let stack = report
        .split_once("\"max_call_chain_bytes\":")
        .expect("host_stack entry")
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .parse::<usize>()
        .expect("bounded Silex frames");
    assert!(stack < 1_572_864, "{mode} {report}");
    eprintln!("{mode} {report}");
}
fn run(src: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(src);
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
#[test]
fn close_before_drain() {
    let module = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    run(&[
        module,
        r"
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var s:TlsSecrets@enclave=tls_secrets();
 var w=tls_wire();w.phase=OPEN;w.tx_end=1usize;w.pending_key_update_reply=true;
 let _=tls_close(inout w,inout s,d);
 let bad=w.pending_key_update_reply||w.tx_end!=1usize;
 tls_secrets_drop(sink s);if bad{return 1i32;}if size_of[TlsWireBuf]()!=108648usize{return 2i32;}0i32
}
",
    ]
    .concat());
}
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
const CA: &str =
    "basicConstraints=critical,CA:true,pathlen:2\nkeyUsage=critical,keyCertSign,cRLSign";
const SERVER: &str = "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.org";
const CLIENT: &str =
    "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth";
fn cert(d: &wasi::Temp, name: &str, issuer: &str, ext: &str) -> Vec<u8> {
    let alg = if name == "ec" {
        "ec -pkeyopt ec_paramgen_curve:P-256"
    } else {
        "ed25519"
    };
    openssl(
        d,
        &format!("req -new -newkey {alg} -nodes -subj /CN={name} -keyout {name}.key -out req"),
    );
    std::fs::write(d.0.join("ext"), ext).unwrap();
    let ca = if name == issuer {
        format!("-signkey {name}.key")
    } else {
        format!("-CA {issuer}.pem -CAkey {issuer}.key")
    };
    openssl(
        d,
        &format!("x509 -req -in req {ca} -set_serial 42 -days 30 -extfile ext -out {name}.pem"),
    );
    openssl(d, &format!("x509 -in {name}.pem -outform DER"))
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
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
const PAST: &[u8] = b"200101000000Z";
const FUTURE: &[u8] = b"490101000000Z";
const ED: &[u8] = &[48, 5, 6, 3, 43, 101, 112];
const EC: &[u8] = &[48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2];

struct Crl<'a> {
    ca: &'a str,
    name: &'a str,
    version: Vec<u8>,
    inner: &'a [u8],
    outer: &'a [u8],
    dates: Vec<u8>,
}
impl Default for Crl<'_> {
    fn default() -> Self {
        Self {
            ca: "ca",
            name: "ca",
            version: der(2, [1]),
            inner: ED,
            outer: ED,
            dates: [der(23, PAST), der(23, FUTURE)].concat(),
        }
    }
}
impl Crl<'_> {
    fn sign(&self, d: &wasi::Temp, tail: Vec<u8>) -> Vec<u8> {
        let dn = seq(&[der(49, seq(&[der(6, [85, 4, 3]), der(12, self.name)]))]);
        let tbs = seq(&[
            self.version.clone(),
            self.inner.to_vec(),
            dn,
            self.dates.clone(),
            tail,
        ]);
        std::fs::write(d.0.join("tbs"), &tbs).unwrap();
        let digest = if self.ca == "ec" {
            "-digest sha256"
        } else {
            ""
        };
        let sig = openssl(
            d,
            &format!(
                "pkeyutl -sign -rawin {digest} -inkey {}.key -in tbs",
                self.ca
            ),
        );
        seq(&[tbs, self.outer.to_vec(), der(3, [vec![0], sig].concat())])
    }
}

#[test]
fn signed_crls() {
    use std::fmt::Write;
    let d = wasi::temp();
    let mut src = String::from(
        r"import std.crypto.x509 {x509_verify_crl,X509RevocationStatus,X509Error,X509_MAX_CRL_BYTES,X509_MAX_CRL_ENTRIES,X509_MAX_CRL_EXTENSIONS};
fn main(sink root:RootCap)->i32{
 if X509_MAX_CRL_BYTES!=65536usize||X509_MAX_CRL_ENTRIES!=1024usize||X509_MAX_CRL_EXTENSIONS!=16usize{return 100i32;}
 ",
    );
    for (name, issuer, profile) in [
        ("ca", "ca", CA),
        ("leaf", "ca", CLIENT),
        ("ec", "ec", CA),
        ("ecleaf", "ec", CLIENT),
        ("wrong", "wrong", CA),
        (
            "nocrl",
            "nocrl",
            "basicConstraints=critical,CA:true\nkeyUsage=keyCertSign",
        ),
        (
            "nocert",
            "nocert",
            "basicConstraints=critical,CA:true\nkeyUsage=cRLSign",
        ),
        (
            "nonca",
            "nonca",
            "basicConstraints=CA:false\nkeyUsage=cRLSign,keyCertSign",
        ),
        (
            "serverca",
            "serverca",
            &format!("{CA}\nextendedKeyUsage=serverAuth"),
        ),
        ("serverleaf", "serverca", SERVER),
        (
            "dp",
            "ca",
            &format!("{CLIENT}\ncrlDistributionPoints=URI:http://example.org/a"),
        ),
        (
            "criticaldp",
            "ca",
            &format!("{CLIENT}\ncrlDistributionPoints=critical,URI:http://example.org/a"),
        ),
    ] {
        let cert = cert(&d, name, issuer, profile);
        writeln!(src, "let {name}={};", bytes(&cert)).unwrap();
    }
    writeln!(
        src,
        "let now={}u64;var bad=leaf;bad[bad.len-1]=bad[bad.len-1]^1u8;",
        now()
    )
    .unwrap();
    let mut n = 0;
    let mut check = |leaf: &str, ca: &str, crl: Vec<u8>, expected: &str| {
        n += 1;
        let pattern = match expected {
            "Good" | "Revoked" => format!("Ok(X509RevocationStatus::{expected})"),
            _ => format!("Err(X509Error::{expected})"),
        };
        writeln!(src,"let c{n}={};match x509_verify_crl({leaf}[..],{ca}[..],c{n}[..],now){{{pattern}=>{{}},_=>return {n}i32}}",bytes(&crl)).unwrap();
        eprintln!("case {n} {leaf} {ca} {expected}");
    };
    let ed = Crl::default();
    let ec = Crl {
        ca: "ec",
        name: "ec",
        inner: EC,
        outer: EC,
        ..Crl::default()
    };
    let good = ed.sign(&d, vec![]);
    let other = entry(&[7], vec![]);
    let hit = entry(&[42], vec![]);
    let remove = entry(&[42], seq(&[ext(21, None, &[10, 1, 8])]));
    let metadata = der(
        160,
        seq(&[
            ext(20, None, &[2, 1, 1]),
            ext(35, None, &seq(&[der(128, [1; 20])])),
        ]),
    );
    for (leaf, ca, signer) in [("leaf", "ca", &ed), ("ecleaf", "ec", &ec)] {
        check(leaf, ca, signer.sign(&d, vec![]), "Good");
        check(
            leaf,
            ca,
            signer.sign(&d, seq(std::slice::from_ref(&other))),
            "Good",
        );
        check(
            leaf,
            ca,
            signer.sign(&d, seq(std::slice::from_ref(&remove))),
            "Revoked",
        );
        check(
            leaf,
            ca,
            signer.sign(
                &d,
                [
                    seq(&[hit.clone(), remove.clone(), other.clone()]),
                    metadata.clone(),
                ]
                .concat(),
            ),
            "Revoked",
        );
    }
    check(
        "serverleaf",
        "serverca",
        Crl {
            ca: "serverca",
            name: "serverca",
            ..Crl::default()
        }
        .sign(&d, vec![]),
        "Good",
    );
    check("bad", "ca", good.clone(), "Signature");
    check("leaf", "wrong", good.clone(), "Issuer");
    for ca in ["nocrl", "nocert", "nonca"] {
        check("leaf", ca, good.clone(), "Usage");
    }
    for leaf in ["dp", "criticaldp"] {
        check(leaf, "ca", good.clone(), "Unsupported");
    }
    let mut case = |crl, expected: &str| check("leaf", "ca", crl, expected);
    let mut tampered = ed.sign(&d, seq(std::slice::from_ref(&hit)));
    *tampered.last_mut().unwrap() ^= 1;
    case(tampered, "Signature");
    let mut changed = good.clone();
    let pos = changed.windows(PAST.len()).position(|b| b == PAST).unwrap();
    changed[pos + 1] = b'1';
    case(changed, "Signature");
    for dates in [
        der(23, PAST),
        [der(23, PAST), der(23, PAST)].concat(),
        [der(23, FUTURE), der(23, FUTURE)].concat(),
        vec![],
        der(4, PAST),
    ] {
        case(
            Crl {
                dates,
                ..Crl::default()
            }
            .sign(&d, vec![]),
            "Time",
        );
    }
    for version in [vec![], der(2, [0])] {
        case(
            Crl {
                version,
                ..Crl::default()
            }
            .sign(&d, vec![]),
            "Version",
        );
    }
    case(
        Crl {
            name: "wrong",
            ..Crl::default()
        }
        .sign(&d, vec![]),
        "Issuer",
    );
    case(
        Crl {
            outer: EC,
            ..Crl::default()
        }
        .sign(&d, vec![]),
        "Algorithm",
    );
    case(
        Crl {
            inner: EC,
            outer: EC,
            ..Crl::default()
        }
        .sign(&d, vec![]),
        "Signature",
    );
    for flag in [None, Some(255)] {
        for id in [27, 28] {
            case(
                ed.sign(
                    &d,
                    [
                        seq(std::slice::from_ref(&hit)),
                        der(160, seq(&[ext(id, flag, &[48, 0])])),
                    ]
                    .concat(),
                ),
                "Unsupported",
            );
        }
        case(
            ed.sign(
                &d,
                seq(&[hit.clone(), entry(&[7], seq(&[ext(29, flag, &[48, 0])]))]),
            ),
            "Unsupported",
        );
    }
    for is_entry in [false, true] {
        let wrap = |extensions| {
            if is_entry {
                seq(&[entry(&[7], extensions)])
            } else {
                der(160, extensions)
            }
        };
        let normal = ext(90, None, &[5, 0]);
        for (extensions, status) in [
            (seq(&[]), "Der"),
            (seq(&[ext(90, Some(0), &[])]), "Der"),
            (seq(&[ext(90, Some(255), &[])]), "Unsupported"),
            (seq(&[normal.clone(), normal.clone()]), "Duplicate"),
            (
                seq(&(60..77).map(|id| ext(id, None, &[])).collect::<Vec<_>>()),
                "Bounds",
            ),
            (
                seq(&(60..76).map(|id| ext(id, None, &[])).collect::<Vec<_>>()),
                "Good",
            ),
        ] {
            case(ed.sign(&d, wrap(extensions)), status);
        }
    }
    for serial in [&[][..], &[0], &[0, 1], &[128], &[1; 21]] {
        case(
            ed.sign(&d, seq(&[hit.clone(), entry(serial, vec![])])),
            "Der",
        );
    }
    case(ed.sign(&d, seq(&[])), "Der");
    case(ed.sign(&d, vec![5, 0]), "Der");
    case([good.clone(), vec![0]].concat(), "Der");
    // Rebuild repeated entries in Silex to avoid a 20,000-element literal.
    for count in [1024, 1025] {
        let signed = ed.sign(&d, der(48, other.repeat(count)));
        let off = signed
            .windows(other.len())
            .position(|s| s == other)
            .unwrap();
        let end = off + count * other.len();
        let expected = if count == 1024 {
            "Ok(X509RevocationStatus::Good)"
        } else {
            "Err(X509Error::Bounds)"
        };
        writeln!(
            src,
            r"let head{count}={};let item{count}={};let tail{count}={};var list{count}=[0u8;{}];
 for i in 0..{off}{{list{count}[i]=head{count}[i];}}
 for i in {off}..{end}{{list{count}[i]=item{count}[(i-{off}usize)%item{count}.len];}}
 for i in {end}..list{count}.len{{list{count}[i]=tail{count}[i-{end}usize];}}
 match x509_verify_crl(leaf[..],ca[..],list{count}[..],now){{{expected}=>{{}},_=>return {}i32}}",
            bytes(&signed[..off]),
            bytes(&other),
            bytes(&signed[end..]),
            signed.len(),
            count - 920
        )
        .unwrap();
    }
    src.push_str(r"let big=[0u8;65537];
 match x509_verify_crl(big[..0],ca[..],big[..1],now){Err(X509Error::Bounds)=>{},_=>return 109i32}
 match x509_verify_crl(leaf[..],big[..0],big[..1],now){Err(X509Error::Bounds)=>{},_=>return 110i32}
 match x509_verify_crl(big[..8193],ca[..],big[..1],now){Err(X509Error::Bounds)=>{},_=>return 111i32}
 match x509_verify_crl(leaf[..],big[..8193],big[..1],now){Err(X509Error::Bounds)=>{},_=>return 112i32}
 match x509_verify_crl(leaf[..],ca[..],big[..],now){Err(X509Error::Bounds)=>{},_=>return 106i32}
 match x509_verify_crl(leaf[..],ca[..],big[..0],now){Err(X509Error::Bounds)=>{},_=>return 107i32}
 match x509_verify_crl(leaf[..],ca[..],big[..1],253402300800u64){Err(X509Error::Time)=>{},_=>return 108i32}
 0i32}");
    run(&src);
}
fn key(d: &wasi::Temp, name: &str) -> String {
    let der = openssl(d, &format!("pkey -in {name}.key -outform DER"));
    bytes(&der[der.len() - 32..])
}
const UNAUTHENTICATED: &str = r#"
fn denied(let w:TlsWireBuf)->bool{
 let domain=b"prod.infrastacks.internal";var hash=[91u8;32];var n=91usize;let zero=[0u8;32];
 if tls_peer_leaf_sha256(w,inout hash)||!ct_eq(hash[..],zero[..]){return false;}
 let sentinel=[91u8;8192];var out=sentinel;
 if tls_peer_leaf_der(w,inout out[..],inout n)||n!=0usize||!ct_eq(out[..],sentinel[..]){return false;}
 n=91usize;
 match tls_peer_spiffe_id(w,domain[..],1u8,inout out[..],inout n){
 Err(X509Error::Path)=>n==0usize && ct_eq(out[..],sentinel[..]),_=>false}
}
"#;

#[test]
fn close_reuse_and_authorization() {
    let d = wasi::temp();
    let ca = cert(&d, "ca", "ca", CA);
    let other = cert(&d, "other", "other", CA);
    let server = cert(&d, "server", "ca", SERVER);
    let profile =
        format!("{CLIENT}\nsubjectAltName=URI:spiffe://prod.infrastacks.internal/ns/ai/sa/inferd");
    let client = cert(&d, "client", "ca", &profile);
    let dp = cert(
        &d,
        "dp",
        "ca",
        &format!("{profile}\ncrlDistributionPoints=URI:http://example.org/a"),
    );
    let ed = Crl::default();
    let fixture = format!(
        r"
 let first={};let second={};let roots={};let sizes=[{}usize,{}usize];
 let server={};let clients={};let lengths=[{}usize,{}usize];
 var sk:[u8;32]@enclave={};var ck:[u8;32]@enclave={};var dk:[u8;32]@enclave={};
 let good={};let revoked={};let partial={};let now={}u64;",
        bytes(&[ca.clone(), other.clone()].concat()),
        bytes(&[other.clone(), ca.clone()].concat()),
        bytes(&ca),
        ca.len(),
        other.len(),
        bytes(&server),
        bytes(&[client.clone(), dp.clone()].concat()),
        client.len(),
        dp.len(),
        key(&d, "server"),
        key(&d, "client"),
        key(&d, "dp"),
        bytes(&ed.sign(&d, vec![])),
        bytes(&ed.sign(&d, seq(&[entry(&[42], vec![])]))),
        bytes(&ed.sign(&d, der(160, seq(&[ext(28, None, &[48, 0])])))),
        now()
    );
    let module = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap()
        .replacen(
            "X509ChainVerifier,",
            "X509ChainVerifier, x509_verify_crl, X509RevocationStatus,",
            1,
        );
    let body = r#"
fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;n>0usize && tls_feed(inout b,a.tx_record[..n])==n && tls_sent(inout a,n)
}
fn rejected(let step:TlsStep)->bool{
 match step{TlsStep::Failed(TlsError::State)=>true,_=>false}
}
fn authorized(let leaf:Slice[u8],let ca:Slice[u8],let crl:Slice[u8],copy now:u64,copy ready:bool)->bool{
 if !ready||crl.len==0usize{return false;}
 match x509_verify_crl(leaf,ca,crl,now){Ok(X509RevocationStatus::Good)=>true,_=>false}
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
}
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 let kind=TlsSignKeyKind::Ed25519;let host=b"example.org";let sl=[server.len];
 var a=tls_wire();var b=tls_wire();var out=[0u8;8192];var n=0usize;
 if tls_peer_anchor_index(a)!=0u8||tls_peer_anchor_index(b)!=0u8{return 1i32;}
 for j in 0..4{
 // Reuse both CLOSED buffers. Move the trusted CA from slot two to slot one.
 var bundle=first;var pins=sizes;var start=0usize;var cl=[lengths[0]];
 if j==0usize{bundle=second;pins[0]=sizes[1];pins[1]=sizes[0];}
 if j==2usize{start=lengths[0];cl[0]=lengths[1];ck=dk;}
 let client=clients[start..start+cl[0]];
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 if j==3usize{
 let _=tls_client_init(inout a,inout x,inout e,d);
 let _=tls_server_init(inout b,inout y,inout f,d);
 }else{
 let _=tls_client_init_mtls(inout a,inout x,inout e,kind,first[..],sizes[..],host[..],false,now,d);
 let _=tls_server_init_mtls(inout b,inout y,inout f,kind,bundle[..],pins[..],now,d);
 }
 if a.closing||b.closing||tls_peer_anchor_index(a)!=0u8||tls_peer_anchor_index(b)!=0u8{return 2i32;}
 for i in 0..100{
 let cs=if j==3usize{tls_client_step(inout a,inout x,first[..],sizes[..],host[..],false,now,d)}
 else{tls_client_step_mtls(inout a,inout x,first[..],sizes[..],host[..],false,now,client,cl[..],ck[..],d)};
 match cs{TlsStep::Failed(_)=>return 3i32,TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return 4i32;}},_=>{}}
 let ss=if j==3usize{tls_server_step(inout b,inout y,server[..],sl[..],sk,d)}
 else{tls_server_step_mtls(inout b,inout y,server[..],sl[..],sk[..],bundle[..],pins[..],now,d)};
 match ss{TlsStep::Failed(_)=>return 5i32,TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 6i32;}},
 TlsStep::Connected=>{break;},_=>{}}
 }
 let indexes=[2u8,1u8,1u8,0u8];
 if a.phase!=OPEN||b.phase!=OPEN||tls_peer_anchor_index(a)!=1u8||tls_peer_anchor_index(b)!=indexes[j]{return 7i32;}
 if tls_peer_leaf_der(a,inout out[..],inout n){return 8i32;}
 if j<3usize{
 if !tls_peer_leaf_der(b,inout out[..],inout n)||!ct_eq(out[..n],client){return 9i32;}
 let leaf=out[..n];
 if authorized(leaf,roots[..],good[..],now,false)||authorized(leaf,roots[..],good[..0],now,true){return 10i32;}
 if authorized(leaf,roots[..],revoked[..],now,true)||authorized(leaf,roots[..],partial[..],now,true){return 11i32;}
 if authorized(leaf,roots[..],good[..],now,true)!=(j!=2usize){return 12i32;}
 }
 if j==1usize{
 // Reach the send limit before the peer requests another update.
 for k in 0..8{
 match tls_key_update(inout b,inout y,false,d){TlsStep::NeedOutput=>{},_=>return 40i32}
 if !transfer(inout b,inout a){return 41i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::Continue=>{},_=>return 42i32}
 }
 }
 let msg=b"queued";
 match tls_write(inout b,inout y,msg[..],d){TlsStep::Data(_)=>{},_=>return 13i32}
 let queued=b.tx_end;let saved=b.tx_record;
 if j==1usize{
 // Hold application TX so post cannot immediately send its reply.
 match tls_key_update(inout a,inout x,true,d){TlsStep::NeedOutput=>{},_=>return 14i32}
 if !transfer(inout a,inout b){return 15i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::NeedOutput=>{},_=>return 16i32}
 if !b.pending_key_update_reply{return 17i32;}
 }
 match tls_close(inout b,inout y,d){TlsStep::NeedOutput=>{},_=>return 18i32}
 if !denied(b)||tls_peer_anchor_index(b)!=0u8||b.sent_close||b.pending_key_update_reply{return 19i32;}
 if !rejected(tls_write(inout b,inout y,msg[..],d))||!rejected(tls_key_update(inout b,inout y,true,d)){return 20i32;}
 if j<3usize && !rejected(tls_server_step_mtls(inout b,inout y,server[..],sl[..],sk[..],bundle[..],pins[..],now,d)){return 21i32;}
 if j==0usize{
 let _=tls_key_update(inout a,inout x,true,d);
 if !transfer(inout a,inout b){return 22i32;}
 let _=tls_read(inout b,inout y,inout out[..],d);
 if b.pending_key_update_reply{return 23i32;}
 }
 if b.tx_start!=0usize||b.tx_end!=queued||!ct_eq(saved[..queued],b.tx_record[..queued])||!transfer(inout b,inout a){return 24i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::Data(k)=>{if !ct_eq(out[..k],msg[..]){return 25i32;}},_=>return 26i32}
 if !rejected(tls_write(inout b,inout y,msg[..],d)){return 27i32;}
 match tls_close(inout b,inout y,d){TlsStep::NeedOutput=>{},_=>return 28i32}
 if !b.sent_close||!denied(b)||!transfer(inout b,inout a){return 29i32;}
 match tls_close(inout b,inout y,d){TlsStep::NeedInput=>{},_=>return 30i32}
 // Peer application data still flows in the other direction.
 let _=tls_write(inout a,inout x,msg[..],d);
 if !transfer(inout a,inout b){return 31i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Data(k)=>{if !ct_eq(out[..k],msg[..]){return 32i32;}},_=>return 33i32}
 let _=tls_close(inout a,inout x,d);
 if tls_peer_anchor_index(a)!=0u8||!rejected(tls_client_step(inout a,inout x,first[..],sizes[..],host[..],false,now,d)){return 34i32;}
 if !transfer(inout a,inout b){return 35i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::Closed=>{},_=>return 36i32}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Closed=>{},_=>return 37i32}
 match tls_close(inout b,inout y,d){TlsStep::Closed=>{},_=>return 38i32}
 if tls_peer_anchor_index(a)!=0u8||tls_peer_anchor_index(b)!=0u8{return 39i32;}
 }
 secure_zero(inout sk[..]);secure_zero(inout ck[..]);secure_zero(inout dk[..]);0i32
}
"#;
    run(&format!(
        "{module}\n{UNAUTHENTICATED}\n{}",
        body.replace("FIXTURE", &fixture)
    ));
}
