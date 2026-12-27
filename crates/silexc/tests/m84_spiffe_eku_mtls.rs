#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::process::Command;

fn build(d: &wasi::Temp, mode: &str, native_io: bool) {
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
    // The compiler cannot bound external libc frames in the TCP relay.
    // Apply the strict budget to the pure probes.
    if !native_io {
        cmd.args(["--max-stack-bytes", "1572863"]);
    }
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
        build(&d, mode, false);
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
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
    openssl(
        d,
        &format!("req -new -newkey ed25519 -nodes -subj /CN={name} -keyout {name}.key -out req"),
    );
    std::fs::write(d.0.join("ext"), ext).unwrap();
    let ca = if name == issuer {
        format!("-signkey {name}.key")
    } else {
        format!("-CA {issuer}.pem -CAkey {issuer}.key")
    };
    openssl(
        d,
        &format!("x509 -req -in req {ca} -days 30 -extfile ext -out {name}.pem"),
    );
    openssl(d, &format!("x509 -in {name}.pem -outform DER"))
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn key(d: &wasi::Temp, name: &str) -> String {
    let der = openssl(d, &format!("pkey -in {name}.key -outform DER"));
    bytes(&der[der.len() - 32..])
}
const DOMAIN: &str = "prod.infrastacks.internal";
const URI: &str = "spiffe://prod.infrastacks.internal/ns/ai/sa/inferd";
const LEAF: &str = "basicConstraints=CA:false\nkeyUsage=digitalSignature";

#[test]
fn workload_ids_and_leaf_profiles() {
    use std::fmt::Write;
    let d = wasi::temp();
    cert(&d, "root", "root", CA);
    let valid = cert(
        &d,
        "valid",
        "root",
        &format!("{CLIENT}\nsubjectAltName=URI:{URI}"),
    );
    let mut src = format!(
        r#"import std.crypto.x509 {{x509_valid_spiffe_id,x509_extract_spiffe_id,X509Error}};
import std.crypto.hash {{ct_eq}};
fn main(sink root:RootCap)->i32{{
 let good={};let domain=b"{DOMAIN}";let id=b"{URI}";
 var out=[91u8;2048];var n=99usize;
 match x509_extract_spiffe_id(good[..],domain[..],inout out[..],inout n){{Ok(true)=>{{}},_=>return 1i32}}
 if !ct_eq(out[..n],id[..]){{return 2i32;}}
 let saved=out;
 "#,
        bytes(&valid)
    );
    let plain = cert(&d, "plain", "root", CLIENT);
    write!(src, "let plain={};", bytes(&plain)).unwrap();
    for (i, (domain, expected)) in [
        ("", "Err(X509Error::Identity)"),
        ("BAD..DOMAIN", "Err(X509Error::Identity)"),
        (DOMAIN, "Ok(false)"),
    ]
    .iter()
    .enumerate()
    {
        write!(src, r#"
 let expected{i}=b"{domain}";n=id.len;
 match x509_extract_spiffe_id(plain[..],expected{i}[..],inout out[..],inout n){{{expected}=>{{}},_=>return {}i32}}
 if n!=0usize||!ct_eq(out[..],saved[..]){{return 6i32;}}"#,3+i).unwrap();
    }
    let san = format!("subjectAltName=URI:{URI}");
    let mut cases = vec![];
    for (ext, error) in [
        (
            format!("{LEAF}\nsubjectAltName=URI:spiffe://prod.internal"),
            "Identity",
        ),
        (
            format!("{CLIENT}\nsubjectAltName=URI:spiffe://{DOMAIN}.evil/ns/ai/sa/x"),
            "Identity",
        ),
        (format!("{LEAF}\n{san},URI:https://example.org"), "Identity"),
        (
            format!("basicConstraints=critical,CA:true\nkeyUsage=digitalSignature\n{san}"),
            "Usage",
        ),
        (format!("{LEAF},keyCertSign\n{san}"), "Usage"),
        (format!("{LEAF},cRLSign\n{san}"), "Usage"),
        (format!("keyUsage=keyEncipherment\n{san}"), "Usage"),
        (san.clone(), "Usage"),
        (
            format!("{LEAF}\n{san}{}", "a".repeat(2049 - URI.len())),
            "Identity",
        ),
        (
            format!("{LEAF}\nsubjectAltName=DER:30:02:86:00"),
            "Extension",
        ),
    ] {
        cases.push((cert(&d, "bad", "root", &ext), error));
    }
    let off = valid
        .windows(URI.len())
        .position(|w| w == URI.as_bytes())
        .unwrap();
    let mut constructed = valid.clone();
    assert_eq!(constructed[off - 2], 0x86);
    constructed[off - 2] = 0xa6;
    cases.push((constructed, "Unsupported"));
    for b in [0, 31, 32, 127, 128, 255] {
        let mut bad = valid.clone();
        bad[off] = b;
        cases.push((bad, "Extension"));
    }
    cases.push((valid[1..].to_vec(), "Der"));
    for (i, (der, error)) in cases.iter().enumerate() {
        write!(src,r"
 let bad{i}={};n=id.len;
 match x509_extract_spiffe_id(bad{i}[..],domain[..],inout out[..],inout n){{Err(X509Error::{error})=>{{}},_=>return {}i32}}
 if n!=0usize || !ct_eq(out[..],saved[..]){{return {}i32;}}",bytes(der),10+i,30+i).unwrap();
    }
    for (i, domain) in [
        "",
        "prod",
        "Prod.internal",
        "prod.internal:443",
        &"x".repeat(256),
    ]
    .iter()
    .enumerate()
    {
        write!(src,r#"
 let td{i}=b"{domain}";n=id.len;
 match x509_extract_spiffe_id(good[..],td{i}[..],inout out[..],inout n){{Err(X509Error::Identity)=>{{}},_=>return {}i32}}
 if n!=0usize || !ct_eq(out[..],saved[..]){{return 59i32;}}"#,50+i).unwrap();
    }
    src.push_str(r"
 n=id.len;
 match x509_extract_spiffe_id(good[..],domain[..],inout out[..id.len-1],inout n){Err(X509Error::Bounds)=>{},_=>return 60i32}
 if n!=0usize || !ct_eq(out[..],saved[..]){return 61i32;}");
    let max = format!("spiffe://a/{}", "x".repeat(2037));
    for (i, id) in [
        "spiffe://a_b.c-d/Ab9/._-/...",
        &format!("spiffe://{}/x", "a".repeat(255)),
        &max,
        &format!("{max}x"),
        &format!("spiffe://{}/x", "a".repeat(256)),
        "",
        "SPIFFE://a/x",
        "spiffe:///x",
        "spiffe://a",
        "spiffe://a/",
        "spiffe://a/x/",
        "spiffe://a//x",
        "spiffe://a/x//y",
        "spiffe://a/./x",
        "spiffe://a/x/..",
        "spiffe://A/x",
        "spiffe://a/x?",
        "spiffe://a/x#",
        "spiffe://a/x@",
        "spiffe://a/x:",
        "spiffe://a/%20",
        "spiffe://a/x y",
        "spiffe://a/é",
        "spiffe://a/x\0",
    ]
    .iter()
    .enumerate()
    {
        write!(
            src,
            "let u{i}={};if x509_valid_spiffe_id(u{i}[..])!={}{{return {}i32;}}",
            if id.is_empty() {
                String::from("b\"\"")
            } else {
                bytes(id.as_bytes())
            },
            i < 3,
            70 + i
        )
        .unwrap();
    }
    src.push_str("0i32}");
    run(&src);
}

#[test]
fn strict_pins_server_names_and_policy_switch() {
    use std::fmt::Write;
    let d = wasi::temp();
    let ca = cert(
        &d,
        "root",
        "root",
        &format!("{CA}\nsubjectAltName=URI:spiffe://prod.internal"),
    );
    let inter = cert(&d, "inter", "root", CA);
    let child = cert(&d, "child", "inter", CLIENT);
    let chain = [child.as_slice(), inter.as_slice(), ca.as_slice()].concat();
    let direct = cert(&d, "direct", "direct", CLIENT);
    let roots = [direct.as_slice(), ca.as_slice()].concat();
    let direct_pins = [ca.as_slice(), direct.as_slice()].concat();
    let mut src = format!(
        r#"import std.crypto.x509 {{X509Step,X509Error,X509Purpose,X509EkuPolicy,x509_verified_anchor,x509_verify_init,x509_verify_step_policy}};
fn main(sink root:RootCap)->i32{{
 let host=b"example.org";let ca={};let pins=[ca.len];let chain={};let lens=[{}usize,{}usize,ca.len];
 let strict=X509EkuPolicy::RequireExplicit;let client=X509Purpose::Client;
 var st=x509_verify_init();
 match x509_verify_step_policy(inout st,chain[..],lens[..],ca[..],pins[..],client,strict,host[..],false,NOW){{X509Step::Continue=>{{}},_=>return 1i32}}
 match x509_verify_step_policy(inout st,chain[..],lens[..],ca[..],pins[..],client,X509EkuPolicy::Default,host[..],false,NOW){{X509Step::Err(X509Error::Path)=>{{}},_=>return 2i32}}
 if x509_verified_anchor(st)!=0u8{{return 3i32;}}
 st=x509_verify_init();
 match x509_verify_step_policy(inout st,chain[..],lens[..],ca[..],pins[..],client,X509EkuPolicy::Default,host[..],false,NOW){{X509Step::Continue=>{{}},_=>return 4i32}}
 match x509_verify_step_policy(inout st,chain[..],lens[..],ca[..],pins[..],client,strict,host[..],false,NOW){{X509Step::Err(X509Error::Path)=>{{}},_=>return 5i32}}
 let roots={};let sizes=[{}usize,ca.len];st=x509_verify_init();
 match x509_verify_step_policy(inout st,chain[..],lens[..],roots[..],sizes[..],client,strict,host[..],false,NOW){{X509Step::Continue=>{{}},_=>return 6i32}}
 if x509_verified_anchor(st)!=0u8{{return 7i32;}}
 match x509_verify_step_policy(inout st,chain[..],lens[..],roots[..],sizes[..],client,strict,host[..],false,NOW){{X509Step::Verified(_)=>{{}},_=>return 8i32}}
 if x509_verified_anchor(st)!=2u8{{return 9i32;}}
 let direct={};let dp=[ca.len,sizes[0]];let dl=[sizes[0]];st=x509_verify_init();
 match x509_verify_step_policy(inout st,direct[ca.len..],dl[..],direct[..],dp[..],client,strict,host[..],false,NOW){{X509Step::Verified(_)=>{{}},_=>return 40i32}}
 if x509_verified_anchor(st)!=2u8{{return 41i32;}}
 match x509_verify_step_policy(inout st,direct[ca.len..],dl[..],direct[..],dp[..],client,strict,host[..],false,NOW){{X509Step::Err(X509Error::Path)=>{{}},_=>return 42i32}}
 if x509_verified_anchor(st)!=0u8{{return 43i32;}}
 // A cast before the range check would alias pin 257 to pin 1.
 var many=[0u8;{}];var ml=[ca.len;257];var pos=0usize;
 for k in 0..256{{for t in 0..ca.len{{many[pos+t]=ca[t];}}pos=pos+ca.len;}}
 for t in 0..dl[0]{{many[pos+t]=direct[ca.len+t];}}ml[256]=dl[0];st=x509_verify_init();
 match x509_verify_step_policy(inout st,direct[ca.len..],dl[..],many[..],ml[..],client,strict,host[..],false,NOW){{X509Step::Verified(_)=>{{}},_=>return 44i32}}
 if x509_verified_anchor(st)!=0u8{{return 45i32;}}
 "#,
        bytes(&ca),
        bytes(&chain),
        child.len(),
        inter.len(),
        bytes(&roots),
        direct.len(),
        bytes(&direct_pins),
        256 * ca.len() + direct.len()
    );
    for (i, (ext, purpose, expected)) in [
        (LEAF.to_string(), "Client", "Err(X509Error::Usage)"),
        (CLIENT.to_string(), "Client", "Verified(_)"),
        (
            format!("{CLIENT},anyExtendedKeyUsage"),
            "Client",
            "Err(X509Error::Usage)",
        ),
        (format!("{SERVER},URI:{URI}"), "Server", "Verified(_)"),
        (
            SERVER.replace("DNS:example.org", "URI:https://example.org"),
            "Server",
            "Err(X509Error::Identity)",
        ),
        (
            format!("{LEAF}\nsubjectAltName=DNS:example.org"),
            "Server",
            "Err(X509Error::Usage)",
        ),
        (
            format!("{SERVER}{}", ",URI:x".repeat(127)),
            "Server",
            "Verified(_)",
        ),
        (
            format!("{SERVER}{}", ",URI:x".repeat(128)),
            "Server",
            "Err(X509Error::Bounds)",
        ),
    ]
    .iter()
    .enumerate()
    {
        let issuer = if i < 3 { "leaf" } else { "root" };
        let der = cert(&d, "leaf", issuer, ext);
        let (anchor, pins) = if i < 3 {
            (format!("b{i}"), format!("l{i}"))
        } else {
            ("ca".into(), "pins".into())
        };
        write!(src,r"
 let b{i}={};let l{i}=[b{i}.len];st=x509_verify_init();
 match x509_verify_step_policy(inout st,b{i}[..],l{i}[..],{anchor}[..],{pins}[..],X509Purpose::{purpose},strict,host[..],false,NOW){{X509Step::{expected}=>{{}},_=>return {}i32}}
 if x509_verified_anchor(st)!={}u8{{return {}i32;}}",bytes(&der),10+i,u8::from(expected.starts_with("Verified")),30+i).unwrap();
    }
    src.push_str("0i32}");
    run(&src.replace("NOW", &format!("{}u64", now())));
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
fn wire_bounds_and_mode_pinning() {
    let module = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    run(&format!(
        "{module}\n{UNAUTHENTICATED}\n{}",
        r#"
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var s:TlsSecrets@enclave=tls_secrets();
 let rc=probe(inout s,d);tls_secrets_drop(sink s);rc
}
fn probe(inout s:TlsSecrets@enclave,let d:cap Declassify)->i32{
 if size_of[TlsWireBuf]()>108592usize || size_of[TlsWireBuf]()>108416usize+8usize{return 1i32;}
 var w=tls_wire();
 for i in 0..8{
 w.phase=OPEN;w.client_verified=true;w.verified_anchor=1u8;w.count=1usize;w.total=1usize;w.lengths[0]=1usize;
 if i==0usize{w.phase=CLIENT_FINISH;}
 if i==1usize{w.client_verified=false;}
 if i==2usize{w.verified_anchor=0u8;}
 if i==3usize{w.verified_anchor=5u8;}
 if i==4usize{w.count=0usize;}
 if i==5usize{w.total=w.chain.len+1;}
 if i==6usize{w.lengths[0]=0usize;}
 if i==7usize{w.lengths[0]=2usize;}
 if i==2usize||i==3usize{
 let domain=b"prod.infrastacks.internal";var out=[91u8;32];var n=91usize;
 match tls_peer_spiffe_id(w,domain[..],255u8,inout out[..],inout n){Err(X509Error::Untrusted)=>{},_=>return 7i32}
 }else if !denied(w){return 2i32;}
 }
 let ca=[1u8];let sizes=[1usize];let kind=TlsSignKeyKind::Ed25519;var key:[u8;32]@enclave=[3u8;32];
 for i in 0..2{
 var e:[u8;64]@enclave=[5u8;64];
 if i==0usize{let _=tls_server_init_mtls_strict(inout w,inout s,inout e,kind,ca[..],sizes[..],1u64,d);}
 else{let _=tls_server_init_mtls(inout w,inout s,inout e,kind,ca[..],sizes[..],1u64,d);}
 if w.require_client_eku!=(i==0usize)||w.verified_anchor!=0u8{return 3i32;}
 match tls_server_step_mtls(inout w,inout s,ca[..],sizes[..],key[..],ca[..],sizes[..],1u64,d){TlsStep::NeedInput=>{},_=>return 4i32}
 w.require_client_eku=!w.require_client_eku;
 match tls_server_step_mtls(inout w,inout s,ca[..],sizes[..],key[..],ca[..],sizes[..],1u64,d){TlsStep::Failed(TlsError::State)=>{},_=>return 5i32}
 if w.require_client_eku||w.verified_anchor!=0u8||!denied(w){return 6i32;}
 }
 0i32
}"#
    ));
}

// The same wire buffer serves eight successive OpenSSL connections.
// Byte 1 requests one record. Byte 2 marks the end of a connection.
const LIVE: &str = r#"
import std.tls {TlsWireBuf,TlsSecrets,TlsSignKeyKind,TlsError,TlsStep,tls_secrets,tls_secrets_drop,tls_wire,tls_wire_wipe,tls_server_init,tls_server_init_mtls,tls_server_init_mtls_strict,tls_server_step,tls_server_step_mtls,tls_feed,tls_sent,tls_close,tls_peer_leaf_der,tls_peer_leaf_sha256,tls_peer_spiffe_id};
import std.crypto.hash {ct_eq};
import std.crypto.x509 {X509Error};
DENIED
fn identity(let w:TlsWireBuf,copy j:usize)->bool{
 let domain=b"prod.infrastacks.internal";let wrong=b"other.internal";
 let id=b"spiffe://prod.infrastacks.internal/ns/ai/sa/inferd";let expected=HASH;
 var hash=[0u8;32];var out=[91u8;2048];var n=91usize;
 if j==1usize{return denied(w);}
 if !tls_peer_leaf_sha256(w,inout hash){return false;}
 match tls_peer_spiffe_id(w,domain[..],0u8,inout out[..],inout n){
 Err(X509Error::Untrusted)=>{},_=>return false}
 if n!=0usize{return false;}
 n=91usize;
 let found=tls_peer_spiffe_id(w,domain[..],1u8,inout out[..],inout n);
 if j==2usize{
 match found{Err(X509Error::Untrusted)=>{},_=>return false}
 if n!=0usize{return false;}
 let spoof=b"spiffe://prod.infrastacks.internal/ns/ai/sa/spoof";
 match tls_peer_spiffe_id(w,domain[..],2u8,inout out[..],inout n){
 Ok(true)=>return ct_eq(out[..n],spoof[..]),_=>return false}
 }
 if j==3usize||j==4usize{let saved=[91u8;2048];match found{Ok(false)=>return n==0usize&&ct_eq(out[..],saved[..]),_=>return false}}
 match found{Ok(true)=>{},_=>return false}
 if !ct_eq(out[..n],id[..])||!ct_eq(hash[..],expected[..]){return false;}
 match tls_peer_spiffe_id(w,wrong[..],1u8,inout out[..],inout n){
 Err(X509Error::Identity)=>n==0usize,_=>false}
}
fn send(inout output:Stdout,let data:Slice[u8])->bool{
 var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}
fn receive_record(inout input:Stdin,inout output:Stdout,inout w:TlsWireBuf)->bool{
 let ask=[1u8];if !send(inout output,ask[..]){return false;}
 var buf=[0u8;16645];var p=0usize;var size=5usize;
 while p<size{
 let n=match stdin_read(inout input,inout buf[p..size]){Ok(x)=>x,Err(_)=>return false};
 if n==0usize{return false;}p=p+n;
 if p==5usize{size=5usize+(buf[3] as usize)*256+(buf[4] as usize);if size>buf.len{return false;}}
 }
 tls_feed(inout w,buf[..p])==p
}
fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
 FIXTURE
 var w=tls_wire();let end=[2u8];
 for j in 0..8{
 var e:[u8;64]@enclave=[0u8;64];
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>return 1i32}
 if j==1usize{let _=tls_server_init(inout w,inout s,inout e,d);}
 else if j==4usize{let _=tls_server_init_mtls(inout w,inout s,inout e,kind,anchors[..],pins[..],now,d);}
 else{let _=tls_server_init_mtls_strict(inout w,inout s,inout e,kind,anchors[..],pins[..],now,d);}
 var done=false;
 for i in 0..100{
 if w.tx_end!=0usize{
 let n=w.tx_end;if !send(inout output,w.tx_record[..n])||!tls_sent(inout w,n){return 2i32;}continue;
 }
 if done{break;}
 if i==0usize&&!denied(w){return 3i32;}
 var step=TlsStep::Continue;
 if j==1usize{step=tls_server_step(inout w,inout s,chain[..],lens[..],sk,d);}
 else{step=tls_server_step_mtls(inout w,inout s,chain[..],lens[..],sk[..],anchors[..],pins[..],now,d);}
 match step{
 TlsStep::NeedInput=>{if !denied(w)||!receive_record(inout input,inout output,inout w){return 4i32;}},
 TlsStep::Connected=>{
 if j>=5usize||!identity(w,j){return 10i32+(j as i32);}
 let _=tls_close(inout w,inout s,d);if !denied(w){return 42i32;}done=true;
 },
 TlsStep::Failed(TlsError::Authentication)=>{
 if j<5usize||w.tx_end==0usize||!denied(w){return 20i32+(j as i32);}done=true;
 },
 TlsStep::Continue=>{},TlsStep::NeedOutput=>{},_=>return 30i32+(j as i32)
 }
 }
 if !done{return 40i32;}
 tls_wire_wipe(inout w);if !denied(w)||!send(inout output,end[..]){return 41i32;}
 }
 secure_zero(inout sk[..]);0i32
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);let c=cap_stdio(root);let first=stdio_take(sink c);
 let pair=match sink first{Ok(x)=>sink x,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink pair;
 var input:Stdin=sink stdin;var output:Stdout=sink stdout;
 let r=cap_rng(root);var s:TlsSecrets@enclave=tls_secrets();let rc=worker(inout input,inout output,r,d,inout s);tls_secrets_drop(sink s);let _=stdin_close(sink input);let _=stdout_close(sink output);rc
}
"#;

use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Child, Stdio},
    time::{Duration, Instant},
};
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn handshake(d: &wasi::Temp, worker: &mut Child, name: &str, reject: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cmd = Command::new(openssl_bin());
    cmd.current_dir(&d.0).args([
        "s_client",
        "-quiet",
        "-tls1_3",
        "-connect",
        &addr.to_string(),
        "-servername",
        "example.org",
        "-verify_return_error",
        "-CAfile",
        "prod.pem",
    ]);
    if !name.is_empty() {
        cmd.args([
            "-cert",
            &format!("{name}.pem"),
            "-key",
            &format!("{name}.key"),
        ]);
    }
    let mut peer = Peer(
        cmd.stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    let mut socket = loop {
        if let Ok((s, _)) = listener.accept() {
            break s;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "connect {name}");
        std::thread::sleep(Duration::from_millis(10));
    };
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let rx = worker.stdout.as_mut().unwrap();
    let tx = worker.stdin.as_mut().unwrap();
    let mut buf = vec![0u8; 16645];
    loop {
        assert!(
            rx.read_exact(&mut buf[..1]).is_ok(),
            "{name} worker {}",
            worker.wait().unwrap()
        );
        if buf[0] == 2 {
            break;
        }
        let read = buf[0] == 1;
        if read {
            socket.read_exact(&mut buf[..5]).unwrap();
        } else {
            rx.read_exact(&mut buf[1..5]).unwrap();
        }
        let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        if read {
            socket.read_exact(&mut buf[5..end]).unwrap();
            tx.write_all(&buf[..end]).unwrap();
        } else {
            rx.read_exact(&mut buf[5..end]).unwrap();
            socket.write_all(&buf[..end]).unwrap();
        }
    }
    socket.shutdown(std::net::Shutdown::Write).unwrap();
    let mut log = String::new();
    peer.0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    assert_eq!(peer.0.wait().unwrap().success(), !reject, "{name}: {log}");
    if reject {
        assert!(log.contains("alert number 42"), "{name}: {log}");
    }
}

#[test]
fn openssl_35_peer_binding() {
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
    assert!(openssl(&d, "version").starts_with(b"OpenSSL 3.5."));
    let prod = cert(&d, "prod", "prod", CA);
    let staging = cert(&d, "staging", "staging", CA);
    let server = cert(&d, "server", "prod", SERVER);
    let ext = format!("{LEAF}\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=URI:{URI}");
    let good = cert(&d, "good", "prod", &ext);
    std::fs::write(d.0.join("good.der"), good).unwrap();
    let digest = openssl(&d, "dgst -sha256 -binary good.der");
    cert(&d, "spoof", "staging", &ext.replace("inferd", "spoof"));
    cert(&d, "plain", "prod", "extendedKeyUsage=clientAuth");
    cert(&d, "absent", "prod", LEAF);
    cert(
        &d,
        "any",
        "prod",
        &format!("{LEAF}\nextendedKeyUsage=anyExtendedKeyUsage"),
    );
    cert(&d, "wrong", "prod", SERVER);
    let fixture = format!(
        "let anchors={};let pins=[{}usize,{}usize];let chain={};let lens=[chain.len];var sk:[u8;32]@enclave={};let kind=TlsSignKeyKind::Ed25519;let now={}u64;",
        bytes(&[prod.as_slice(), staging.as_slice()].concat()),
        prod.len(),
        staging.len(),
        bytes(&server),
        key(&d, "server"),
        now()
    );
    d.source(
        &LIVE
            .replace("FIXTURE", &fixture)
            .replace("DENIED", UNAUTHENTICATED)
            .replace("HASH", &bytes(&digest)),
    );
    for mode in ["--dev", "--release"] {
        build(&d, mode, true);
        let mut worker = Peer(
            Command::new(d.0.join("out/m"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        for (j, name) in [
            "good", "", "spoof", "plain", "absent", "absent", "any", "wrong",
        ]
        .iter()
        .enumerate()
        {
            eprintln!("{mode} case {j} {name}");
            handshake(&d, &mut worker.0, name, j >= 5);
        }
        assert!(worker.0.wait().unwrap().success());
    }
}

#[test]
fn stdlib_format() {
    let status = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("SILEX_CACHE_DIR", "")
        .args(["fmt", "--check", "std/crypto/x509.sx", "std/tls.sx"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn mutual_tls_late_anchors() {
    let d = wasi::temp();
    let roots = ["one", "two", "three", "four", "issuer"].map(|name| cert(&d, name, name, CA));
    let server = cert(&d, "server", "issuer", SERVER);
    let client = cert(
        &d,
        "client",
        "issuer",
        &format!("{CLIENT}\nsubjectAltName=URI:{URI}"),
    );
    let fixture = format!(
        r#"let roots={};let sizes=[{}];let server={};let client={};
 var sk:[u8;32]@enclave={};var ck:[u8;32]@enclave={};
 let now={}u64;let domain=b"{DOMAIN}";let id=b"{URI}";"#,
        bytes(&roots.concat()),
        roots
            .iter()
            .map(|r| format!("{}usize", r.len()))
            .collect::<Vec<_>>()
            .join(","),
        bytes(&server),
        bytes(&client),
        key(&d, "server"),
        key(&d, "client"),
        now()
    );
    let module = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    let body = r#"
fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;tls_feed(inout b,a.tx_record[..n])==n && tls_sent(inout a,n)
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
}
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 let kind=TlsSignKeyKind::Ed25519;let host=b"example.org";let cl=[client.len];let sl=[server.len];
 let expected=sha256(client[..]);let masks=[4u8,8u8,255u8,255u8];
 var a=tls_wire();var b=tls_wire();
 // Drop leading roots to put the same issuer at positions 3, 4, 5 and 5 (default EKU).
 for j in 0..4{
 let starts=[2usize,1usize,0usize,0usize];let start=starts[j];
 var offset=0usize;for k in 0..start{offset=offset+sizes[k];}
 let anchors=roots[offset..];let pins=sizes[start..];
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 let _=tls_client_init_mtls(inout a,inout x,inout e,kind,anchors,pins,host[..],false,now,d);
 if j==3usize{let _=tls_server_init_mtls(inout b,inout y,inout f,kind,anchors,pins,now,d);}
 else{let _=tls_server_init_mtls_strict(inout b,inout y,inout f,kind,anchors,pins,now,d);}
 var connected=false;
 for i in 0..100{
 match tls_client_step_mtls(inout a,inout x,anchors,pins,host[..],false,now,client[..],cl[..],ck[..],d){
 TlsStep::Failed(_)=>return 1i32,TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return 2i32;}},_=>{}}
 match tls_server_step_mtls(inout b,inout y,server[..],sl[..],sk[..],anchors,pins,now,d){
 TlsStep::Failed(_)=>return 3i32,TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 4i32;}},
 TlsStep::Connected=>{connected=true;break;},_=>{}}
 }
 if !connected||a.phase!=OPEN{return 5i32;}
 var out=[91u8;8192];var n=0usize;var hash=[0u8;32];
 if !tls_peer_leaf_der(b,inout out[..],inout n)||!ct_eq(out[..n],client[..]){return 6i32;}
 if !tls_peer_leaf_sha256(b,inout hash)||!ct_eq(hash[..],expected[..]){return 7i32;}
 let saved=out;
 match tls_peer_spiffe_id(b,domain[..],1u8,inout out[..],inout n){Err(X509Error::Untrusted)=>{},_=>return 8i32}
 if n!=0usize||!ct_eq(out[..],saved[..]){return 9i32;}
 match tls_peer_spiffe_id(b,domain[..],masks[j],inout out[..],inout n){
 Ok(true)=>{if j>=2usize||!ct_eq(out[..n],id[..]){return 10i32;}},
 Err(X509Error::Untrusted)=>{if j<2usize||n!=0usize||!ct_eq(out[..],saved[..]){return 11i32;}},
 _=>return 12i32}
 match tls_close(inout b,inout y,d){TlsStep::NeedOutput=>{},_=>return 13i32}
 if b.phase!=OPEN||!b.sent_close||!denied(b){return 14i32;}
 tls_wire_wipe(inout a);tls_wire_wipe(inout b);
 }
 secure_zero(inout sk[..]);secure_zero(inout ck[..]);0i32
}
"#;
    run(&format!(
        "{module}\n{UNAUTHENTICATED}\n{}",
        body.replace("FIXTURE", &fixture)
    ));
}
