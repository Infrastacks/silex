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
    // Apply the strict budget to the full sans-I/O loopback and all pure probes.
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
fn hex(s: &str) -> String {
    bytes(&decode_hex(s))
}
fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc6979_sample() {
    run(&r#"import std.crypto.ecdsa {ecdsa_p256_sign_rfc6979,ecdsa_p256_public_key};
import std.crypto.hash {sha256,ct_eq};
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var key:[u8;32]@enclave=PRIVATE;
 let pk=PUBLIC;let sig=EXPECTED;let msg=b"sample";let h=sha256(msg[..]);
 var out=[0u8;65];var der=[0u8;72];var n=0usize;
 if !ecdsa_p256_public_key(key[..],inout out[..],d)||!ct_eq(pk[..],out[..]){return 1i32;}
 if !ecdsa_p256_sign_rfc6979(key[..],h[..],inout der[..],inout n,d)||!ct_eq(sig[..],der[..n]){return 2i32;}
 // bits2octets(n) and bits2octets(0) must agree.
 let order=ORDER;let zero=[0u8;32];var reduced=[0u8;72];var mlen=0usize;
 if !ecdsa_p256_sign_rfc6979(key[..],order[..],inout der[..],inout n,d) ||
 !ecdsa_p256_sign_rfc6979(key[..],zero[..],inout reduced[..],inout mlen,d) ||
 !ct_eq(der[..n],reduced[..mlen]){return 7i32;}
 for j in 0..6{
 var bad:[u8;32]@enclave=[0u8;32];
 if j==1usize{bad=ORDER;}
 if j==2usize{bad=[255u8;32];}
 var k=32usize;var m=32usize;var l=72usize;var p=65usize;
 if j>=3usize{bad=key;k=31usize;}
 if j==4usize{k=32usize;m=31usize;}
 if j==5usize{k=32usize;l=71usize;p=64usize;}
 out=[1u8;65];der=[1u8;72];n=99usize;
 if j!=4usize && ecdsa_p256_public_key(bad[..k],inout out[..p],d){return 3i32;}
 if ecdsa_p256_sign_rfc6979(bad[..k],h[..m],inout der[..l],inout n,d)||n!=0usize{return 4i32;}
 for i in 0..p{if j!=4usize && out[i]!=0u8{return 5i32;}}
 for i in 0..l{if der[i]!=0u8{return 6i32;}}
 }
 0i32
}"#.replace("PRIVATE",&hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")).replace("PUBLIC",&hex("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")).replace("EXPECTED",&hex("3046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716022100F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")).replace("ORDER",&hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")));
}

#[test]
fn p256_edge_scalars_openssl_verify() {
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Declassify\"");
    std::fs::write(d.0.join("message"), b"sample").unwrap();
    let last = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550";
    d.source(
        &r#"
import std.crypto.ecdsa {ecdsa_p256_sign_rfc6979};
import std.crypto.hash {sha256};
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);let c=cap_stdio(root);let first=stdio_take(sink c);
 let pair=match sink first{Ok(x)=>sink x,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink pair;let _=stdin_close(sink stdin);
 var output:Stdout=sink stdout;
 let msg=b"sample";let h=sha256(msg[..]);var rc=0i32;
 for i in 0..2{
 var k:[u8;32]@enclave=[0u8;32];k[31]=1u8;if i==1usize{k=LAST;}
 var der=[0u8;72];var n=0usize;
 if !ecdsa_p256_sign_rfc6979(k[..],h[..],inout der[..],inout n,d){rc=1i32;break;}
 let count=match stdout_write(inout output,der[..n]){Ok(x)=>x,Err(_)=>0usize};
 if count!=n{rc=2i32;break;}
 }
 let _=stdout_close(sink output);rc
}"#
        .replace("LAST", &hex(last)),
    );
    for mode in ["--dev", "--release"] {
        build(&d, mode, true);
        let output = Command::new(d.0.join("out/m"))
            .stdin(Stdio::piped())
            .output()
            .unwrap();
        assert!(output.status.success(), "{mode} {}", output.status);
        let mut signatures = output.stdout.as_slice();
        // Compressed points G and -G have the same x coordinate and opposite parity.
        for prefix in ["03", "02"] {
            let spki=decode_hex(&format!("3039301306072a8648ce3d020106082a8648ce3d030107032200{prefix}6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"));
            std::fs::write(d.0.join("public.der"), spki).unwrap();
            openssl(&d, "pkey -pubin -inform DER -in public.der -out public.pem");
            assert_eq!(signatures[0], 0x30);
            let (sig, rest) = signatures.split_at(2 + usize::from(signatures[1]));
            std::fs::write(d.0.join("signature"), sig).unwrap();
            openssl(
                &d,
                "dgst -sha256 -verify public.pem -signature signature message",
            );
            signatures = rest;
        }
        assert!(signatures.is_empty());
    }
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
fn cert(d: &wasi::Temp, name: &str, issuer: &str, ec: bool, ext: &str) -> Vec<u8> {
    let alg = if ec {
        "ec -pkeyopt ec_paramgen_curve:prime256v1"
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
fn key(d: &wasi::Temp, name: &str, ec: bool) -> String {
    let der = openssl(d, &format!("pkey -in {name}.key -outform DER"));
    let start = if ec {
        assert_eq!(&der[5..7], &[4, 32]);
        7
    } else {
        der.len() - 32
    };
    bytes(&der[start..start + 32])
}
fn fixture(d: &wasi::Temp, ec: bool) -> String {
    fixture_with_ca(d, ec, false)
}
fn fixture_with_ca(d: &wasi::Temp, ec: bool, rsa: bool) -> String {
    let root = if rsa {
        openssl(d, "req -new -x509 -newkey rsa:2048 -nodes -sha1 -days 30 -subj /CN=root -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign -keyout root.key -out root.pem");
        openssl(d, "x509 -in root.pem -outform DER")
    } else {
        cert(d, "root", "root", false, CA)
    };
    let server = cert(d, "server", "root", ec, SERVER);
    let client = cert(d, "client", "root", ec, CLIENT);
    let kind = if ec { "EcdsaP256" } else { "Ed25519" };
    format!(
        r#"let anchor={};let pins=[anchor.len];let host=b"example.org";let now={}u64;
 let server_chain={};let sl=[server_chain.len];var sk:[u8;32]@enclave={};
 let client_chain={};let cl=[client_chain.len];var ck:[u8;32]@enclave={};
 let kind=TlsSignKeyKind::{kind};"#,
        bytes(&root),
        now(),
        bytes(&server),
        key(d, "server", ec),
        bytes(&client),
        key(d, "client", ec)
    )
}
fn internal(body: &str) {
    let module = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    run(&format!("{module}\n{body}"));
}

#[test]
fn mutual_and_failures() {
    for ec in [false, true] {
        let d = wasi::temp();
        // The P-256 leaves use RSA PKCS#1 SHA-256. Only the root uses SHA-1.
        let config = fixture_with_ca(&d, ec, ec);
        let other = cert(&d, "other", "other", false, CA);
        internal(&r"
 fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;
 tls_feed(inout b,a.tx_record[..n])==n && tls_sent(inout a,n)
 }
 fn zeros(let b:Slice[u8])->bool{for i in 0..b.len{if b[i]!=0u8{return false;}}true}
 fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
 }
 fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 let other=OTHER;let op=[other.len];
 // M76 measured 108336 bytes on the 64-bit host.
 if size_of[TlsWireBuf]()!=108680usize{return 1i32;}
 // CertificateVerify is compatible, but extension 50 forbids the CA signature.
 var req=tls_wire();req.require_client_auth=true;req.sign_kind=kind;
 let list=[0u8,0u8,16u8,0u8,13u8,0u8,4u8,0u8,2u8,8u8,7u8,0u8,50u8,0u8,4u8,0u8,2u8,4u8,3u8];
 header(inout req,13u8,23usize);move_bytes(inout req.msg[4..],list[..]);
 put(inout req.msg[..],13usize,scheme(kind));
 if certificate_request(inout req)!=0u8||!req.compatible||!select_chain(inout req,anchor[..],pins[..])||!req.compatible||!select_chain(inout req,client_chain[..],cl[..])||req.compatible{return 25i32;}
 // A mismatch must not hide malformed trailing DER.
 var combined=[0u8;4096];move_bytes(inout combined[..],client_chain[..]);
 let parts=[client_chain.len,anchor.len];let total=client_chain.len+anchor.len;
 if select_chain(inout req,combined[..total],parts[..]){return 34i32;}
 move_bytes(inout combined[client_chain.len..],anchor[..]);
 if !select_chain(inout req,combined[..total],parts[..])||req.compatible{return 35i32;}
 if certificate_request(inout req)!=10u8{return 26i32;}
 req.requested=false;req.msg[4]=1u8;
 if certificate_request(inout req)!=50u8{return 27i32;}
 req.msg[4]=0u8;put(inout req.msg[..],7usize,99usize);
 if certificate_request(inout req)!=109u8{return 33i32;}
 var a=tls_wire();var b=tls_wire();var out=[91u8;8192];var n=1usize;
 for j in 0..14{
 tls_wire_wipe(inout a);tls_wire_wipe(inout b);
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 if j==1usize{let _=tls_client_init(inout a,inout x,inout e,d);}
 else{let _=tls_client_init_mtls(inout a,inout x,inout e,kind,anchor[..],pins[..],host[..],false,now,d);}
 if j==2usize{let _=tls_server_init_mtls(inout b,inout y,inout f,kind,other[..],op[..],now,d);}
 else{let _=tls_server_init_mtls(inout b,inout y,inout f,kind,anchor[..],pins[..],now,d);}
 var wrong=ck;wrong[31]=wrong[31]^1u8;
 var altered=anchor;altered[0]=0u8;
 var ended=false;var verified=false;
 for i in 0..100{
 var c=TlsStep::Continue;
 if j==1usize{c=tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d);}
 else if j==3usize{c=tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,server_chain[..],sl[..],sk[..],d);}
 else if j==4usize{c=tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],wrong[..],d);}
 else{
 // Skip CertificateVerify, or inject a sealed application record before Finished.
 if j==9usize && a.phase==CLIENT_SIGNATURE && a.tx_end==0usize{a.phase=CLIENT_FINISH;}
 if j==10usize && a.phase==CLIENT_FINISH && a.tx_end==0usize{
 if !seal(inout a,inout x,host[..],23u8,d){return 28i32;}
 }
 // Corrupt only the Finished transcript after sending a valid CertificateVerify.
 if j==5usize && a.phase==CLIENT_FINISH && a.tx_end==0usize{sha256_update(inout a.h,host[..]);sha384_update(inout a.g,host[..]);}
 var local=client_chain;var lengths=cl;
 if j==12usize{local[0]=0u8;}
 if j==13usize{lengths[0]=local.len+1usize;}
 c=tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,local[..],lengths[..],ck[..],d);
 if j>=12usize{match c{TlsStep::Failed(TlsError::Authentication)=>{if a.phase!=FAILED||a.tx_end!=24usize{return 29i32;}ended=true;break;},_=>{}}}
 }
 match c{TlsStep::Failed(_)=>return 2i32,TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return 3i32;}},_=>{}}
 if b.phase!=OPEN{
 out[0]=91u8;
 if tls_peer_leaf_der(b,inout out[..],inout n)||n!=0usize||out[0]!=91u8{return 4i32;}
 }
 if b.client_verified{verified=true;}
 let phase=b.phase;
 var v=TlsStep::Continue;
 // Offer only P-384 for certificate signatures on a real, authenticated transcript.
 if j==11usize && b.phase==REQUEST && b.tx_end==0usize{
 header(inout b,13u8,23usize);move_bytes(inout b.msg[4..],list[..]);
 put(inout b.msg[..],13usize,scheme(kind));put(inout b.msg[..],21usize,1283usize);
 remember(inout b);if !send_fragment(inout b,inout y,d){return 30i32;}
 }
 if j==6usize{v=tls_server_step(inout b,inout y,server_chain[..],sl[..],sk,d);}
 else if j==7usize{v=tls_server_step_mtls(inout b,inout y,server_chain[..],sl[..],sk[..],altered[..],pins[..],now,d);}
 else if j==8usize{v=tls_server_step_mtls(inout b,inout y,server_chain[..],sl[..],sk[..],anchor[..],pins[..],now+1u64,d);}
 else if j==2usize{v=tls_server_step_mtls(inout b,inout y,server_chain[..],sl[..],sk[..],other[..],op[..],now,d);}
 else{v=tls_server_step_mtls(inout b,inout y,server_chain[..],sl[..],sk[..],anchor[..],pins[..],now,d);}
 match v{
 TlsStep::Connected=>{
 if j!=0usize || !verified{return 5i32;}
 if tls_peer_leaf_der(b,inout out[..1],inout n)||n!=0usize||out[0]!=91u8{return 6i32;}
 if !tls_peer_leaf_der(b,inout out[..],inout n)||!ct_eq(out[..n],client_chain[..]){return 7i32;}
 ended=true;break;
 },
 TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 8i32;}},
 TlsStep::Failed(err)=>{
 if b.phase!=FAILED || b.client_verified || tls_peer_leaf_der(b,inout out[..],inout n)||n!=0usize||out[0]!=91u8{return 9i32;}
 match err{
 TlsError::State=>{if j<6usize||j>8usize{return 10i32;}},
 TlsError::CertificateRequired=>{
 if (j!=1usize && j!=11usize) || b.tx_end!=24usize || !zeros(b.tx_record[24..]){return 11i32;}
 if j==1usize{let _=tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d);}
 else{let _=tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],ck[..],d);}
 if a.phase!=OPEN || !transfer(inout b,inout a)||!zeros(b.tx_record[..]){return 12i32;}
 // Read the same sealed alert through the raw test peer and the public client API.
 var peer=tls_wire();peer.phase=OPEN;peer.suite=a.suite;peer.rx=a.rx;peer.used=a.used;
 if record(inout peer,inout x,d)!=21u8||peer.plain[1]!=116u8{return 22i32;}
 x.recv_seq[0]=0u64;
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::Failed(TlsError::Protocol)=>{},_=>return 23i32}
 if a.tx_end!=0usize{return 24i32;}
 },
 TlsError::Authentication=>{
 if j==9usize{if phase!=CLIENT_SIGNATURE||verified{return 31i32;}}
 else if j<2usize||j>5usize||b.tx_end!=24usize{return 13i32;}
 if j<=3usize && phase!=CLIENT_CHAIN{return 14i32;}
 if j==4usize && phase!=CLIENT_SIGNATURE{return 15i32;}
 if j==5usize && (!verified||phase!=CLIENT_FINISH){return 16i32;}
 },
 TlsError::Protocol=>{if j!=10usize||phase!=CLIENT_FINISH||!verified{return 32i32;}},
 _=>return 17i32
 }
 if !zeros(b.chain[..])||!zeros(b.msg[..])||!zeros(b.pin[..])||!zeros(b.rx[..])||!zeros(b.plain[..]){return 18i32;}
 ended=true;break;
 },_=>{}
 }
 }
 if !ended{return 19i32;}
 tls_wire_wipe(inout b);
 if b.phase!=0usize||b.client_verified||b.tx_end!=0usize||!zeros(b.tx_record[..])||!zeros(b.app_hash[..])||!zeros(b.random[..])||!zeros(b.peer[..])||!zeros(b.sid[..])||b.lengths[0]!=0usize{return 20i32;}
 match tls_server_step(inout b,inout y,server_chain[..],sl[..],sk,d){TlsStep::Failed(TlsError::State)=>{},_=>return 21i32}
 }
 0i32
 }
 ".replace("FIXTURE",&config).replace("OTHER",&bytes(&other)));
    }
}
// The Rust driver owns TCP. The worker requests a record with byte 1 and
// returns complete TLS records on stdout. No socket authority enters Silex.
const LIVE: &str = r#"
import std.tls {TlsSecrets,TlsWireBuf,TlsStep,tls_secrets,tls_secrets_drop,tls_wire,TlsSignKeyKind,tls_client_init_mtls,tls_server_init_mtls,tls_server_init_with_kind,tls_client_step_mtls,tls_server_step_mtls,tls_server_step,tls_sent,tls_feed,tls_write,tls_read,tls_close};
fn send(inout output:Stdout,let data:Slice[u8])->bool{
 var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}
fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
 FIXTURE
 var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];
 let role=match stdin_read(inout input,inout buf[..1]){Ok(x)=>x,Err(_)=>return 1i32};
 if role!=1usize{return 2i32;}
 let server=buf[0]!=0u8;let mutual=buf[0]!=2u8;
 var w=tls_wire();
 var e:[u8;64]@enclave=[0u8;64];
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>return 10i32}
 if !mutual{let _=tls_server_init_with_kind(inout w,inout s,inout e,kind,d);}
 else if server{let _=tls_server_init_mtls(inout w,inout s,inout e,kind,anchor[..],pins[..],now,d);}
 else{let _=tls_client_init_mtls(inout w,inout s,inout e,kind,anchor[..],pins[..],host[..],false,now,d);}
 var connected=false;var done=false;var closing=false;
 for i in 0..100{
 if w.tx_end!=0usize{
 let n=w.tx_end;if !send(inout output,w.tx_record[..n])||!tls_sent(inout w,n){return 3i32;}continue;
 }
 if closing{secure_zero(inout sk[..]);secure_zero(inout ck[..]);return 0i32;}
 if done{let _=tls_close(inout w,inout s,d);closing=true;continue;}
 var step=TlsStep::Continue;
 if connected{step=tls_read(inout w,inout s,inout out[..],d);}
 else if !mutual{step=tls_server_step(inout w,inout s,server_chain[..],sl[..],sk,d);}
 else if server{step=tls_server_step_mtls(inout w,inout s,server_chain[..],sl[..],sk[..],anchor[..],pins[..],now,d);}
 else{step=tls_client_step_mtls(inout w,inout s,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],ck[..],d);}
 match step{
 TlsStep::NeedInput=>{
 if !send(inout output,ask[..]){return 4i32;}
 var p=0usize;var size=5usize;
 while p<size{
 let n=match stdin_read(inout input,inout buf[p..size]){Ok(x)=>x,Err(_)=>return 5i32};
 if n==0usize{return 6i32;}p=p+n;
 if p==5usize{size=5usize+(buf[3] as usize)*256+(buf[4] as usize);if size>16645usize{return 7i32;}}
 }
 if tls_feed(inout w,buf[..p])!=p{return 8i32;}
 },
 TlsStep::Connected=>{connected=true;if !server{let req=b"GET / HTTP/1.0\r\n\r\n";let _=tls_write(inout w,inout s,req[..],d);}},
 TlsStep::Data(n)=>{if n==0usize||out[0]!=72u8{return 9i32;}if server{let reply=b"OK\n";let _=tls_write(inout w,inout s,reply[..],d);}done=true;},
 TlsStep::Continue=>{},TlsStep::NeedOutput=>{},_=>return 20i32+(i as i32)
 }
 }121i32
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
    net::{TcpListener, TcpStream},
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
fn relay(d: &wasi::Temp, mut socket: TcpStream, role: u8) {
    let server = role != 0;
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut worker = Peer(
        Command::new(d.0.join("out/m"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut tx = worker.0.stdin.take().unwrap();
    let mut rx = worker.0.stdout.take().unwrap();
    tx.write_all(&[role]).unwrap();
    let mut buf = vec![0u8; 16645];
    let mut encrypted_sent = false;
    let mut post_flight = 0;
    let mut ccs = 0;
    while rx.read_exact(&mut buf[..1]).is_ok() {
        if buf[0] == 1 {
            socket.read_exact(&mut buf[..5]).unwrap();
            if buf[0] == 20 {
                ccs += 1;
            }
            if encrypted_sent && buf[0] == 23 {
                post_flight += 1;
            }
            let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            socket.read_exact(&mut buf[5..end]).unwrap();
            tx.write_all(&buf[..end]).unwrap();
        } else {
            rx.read_exact(&mut buf[1..5]).unwrap();
            encrypted_sent |= buf[0] == 23;
            let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            rx.read_exact(&mut buf[5..end]).unwrap();
            socket.write_all(&buf[..end]).unwrap();
        }
    }
    let status = worker.0.wait().unwrap();
    assert!(status.success(), "worker {status}");
    if server {
        assert!(ccs > 0, "expected compatibility CCS");
    } else {
        assert!(
            post_flight >= 3,
            "expected two tickets and HTTP data, got {post_flight} records"
        );
    }
}
#[test]
fn openssl_35_interop() {
    for ec in [true, false] {
        let d = wasi::temp();
        assert!(openssl(&d, "version").starts_with(b"OpenSSL 3.5."));
        d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
        d.source(&LIVE.replace("FIXTURE", &fixture(&d, ec)));
        for mode in ["--dev", "--release"] {
            build(&d, mode, true);
            for suite in ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"] {
                for role in 0..3 {
                    eprintln!("{mode} {suite} role={role} ec={ec}");
                    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                    let addr = listener.local_addr().unwrap();
                    let server = role != 0;
                    let args = if server {
                        let auth = if role == 1 {
                            "-cert client.pem -key client.key"
                        } else {
                            ""
                        };
                        format!(
                            "s_client -tls1_3 -connect {addr} -CAfile root.pem -verify_return_error -servername example.org {auth}"
                        )
                    } else {
                        format!(
                            "s_server -tls1_3 -accept {addr} -cert server.pem -key server.key -www -num_tickets 2 -Verify 1 -verify_return_error -CAfile root.pem"
                        )
                    };
                    let mut peer = Peer(
                        Command::new(openssl_bin())
                            .current_dir(&d.0)
                            .args(args.split_whitespace())
                            .args(["-quiet", "-ciphersuites", suite])
                            .stdin(Stdio::piped())
                            .stdout(Stdio::piped())
                            .spawn()
                            .unwrap(),
                    );
                    let start = Instant::now();
                    let socket = if server {
                        peer.0
                            .stdin
                            .as_mut()
                            .unwrap()
                            .write_all(b"Hello\n")
                            .unwrap();
                        listener.set_nonblocking(true).unwrap();
                        loop {
                            if let Ok((s, _)) = listener.accept() {
                                break s;
                            }
                            assert!(start.elapsed() < Duration::from_secs(5));
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    } else {
                        drop(listener);
                        loop {
                            if let Ok(s) = TcpStream::connect(addr) {
                                break s;
                            }
                            assert!(start.elapsed() < Duration::from_secs(5));
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    };
                    relay(&d, socket, role);
                    if server {
                        let mut response = [0; 3];
                        peer.0
                            .stdout
                            .as_mut()
                            .unwrap()
                            .read_exact(&mut response)
                            .unwrap();
                        assert_eq!(&response, b"OK\n");
                    }
                }
            }
        }
    }
}

#[test]
fn sha384_cleanup() {
    let hash = include_str!("../std/crypto/hash.sx")
        .strip_prefix("module std.crypto.hash")
        .unwrap();
    run(&format!(
        "{hash}\n{}",
        r"
 fn main(sink root:RootCap)->i32{
 var st=sha384_init();let b=[77u8;127];sha384_update(inout st,b[..]);
 sha384_wipe(inout st);
 for i in 0..8{if st.h[i]!=0u64{return 1i32;}}
 for i in 0..128{if st.block[i]!=0u8{return 2i32;}}
 if st.size!=0u64{return 3i32;}0i32
 }"
    ));
}

#[test]
fn validity() {
    use std::fmt::Write;
    let d = wasi::temp();
    cert(&d, "root", "root", false, CA);
    cert(&d, "leaf", "root", false, SERVER);
    let dates = |a: &str, b: &str| {
        openssl(
            &d,
            &format!(
                "x509 -req -in req -CA root.pem -CAkey root.key -extfile ext -not_before {a} -not_after {b} -outform DER"
            ),
        )
    };
    let utc = dates("500101000000Z", "491231235959Z");
    let generalized = dates("20500101000000Z", "99991231235959Z");
    let mut s = format!(
        r"import std.crypto.x509 {{x509_parse_cert,x509_cert_valid_at,X509Error}};
 fn bounds(let b:Slice[u8],copy lo:i64,copy hi:i64)->bool{{
 match x509_parse_cert(b){{
 Result::Ok(c)=>c.not_before_utc==lo && c.not_after_utc==hi && x509_cert_valid_at(c,lo) && x509_cert_valid_at(c,hi) && !x509_cert_valid_at(c,lo-1i64) && !x509_cert_valid_at(c,hi+1i64),
 _=>false}}
 }}
 fn main(sink root:RootCap)->i32{{
 let utc={};let gen={};
 if !bounds(utc[..],0i64-631152000i64,2524607999i64){{return 1i32;}}
 if !bounds(gen[..],2524608000i64,253402300799i64){{return 2i32;}}
 ",
        bytes(&utc),
        bytes(&generalized)
    );
    let offset = generalized
        .windows(15)
        .position(|w| w == b"20500101000000Z")
        .unwrap();
    for (i, bad) in [
        "00000101000000Z",
        "19990101000000Z",
        "20491231235959Z",
        "21000229000000Z",
    ]
    .iter()
    .enumerate()
    {
        let mut b = generalized.clone();
        b[offset..offset + 15].copy_from_slice(bad.as_bytes());
        write!(s,"let b{i}={};match x509_parse_cert(b{i}[..]){{Result::Err(X509Error::Time)=>{{}},_=>return {}i32}}",bytes(&b),i+3).unwrap();
    }
    let mut inverted = generalized.clone();
    let end = inverted
        .windows(15)
        .position(|w| w == b"99991231235959Z")
        .unwrap();
    inverted[offset..offset + 15].copy_from_slice(b"20510101000000Z");
    inverted[end..end + 15].copy_from_slice(b"20500101000000Z");
    write!(s,"let inverted={};match x509_parse_cert(inverted[..]){{Result::Err(X509Error::Time)=>0i32,_=>7i32}}}}",bytes(&inverted)).unwrap();
    run(&s);
}

#[test]
fn san_and_purpose() {
    let d = wasi::temp();
    let root = cert(&d, "root", "root", false, CA);
    let a = cert(
        &d,
        "a",
        "root",
        false,
        &format!("{SERVER}{} ", ",IP:127.0.0.1".repeat(127)),
    );
    let b = cert(
        &d,
        "b",
        "root",
        false,
        &format!("{SERVER}{}", ",IP:127.0.0.1".repeat(128)),
    );
    let mut dup = cert(
        &d,
        "dup",
        "root",
        false,
        &format!("{SERVER}\nsubjectKeyIdentifier=hash"),
    );
    let ski = dup
        .windows(5)
        .position(|w| w == [6, 3, 85, 29, 14])
        .unwrap();
    dup[ski + 4] = 17;
    let client = cert(&d, "client", "root", false, CLIENT);
    let bad = cert(
        &d,
        "bad",
        "root",
        false,
        &CLIENT.replace("digitalSignature", "keyEncipherment"),
    );
    let uri = cert(
        &d,
        "uri",
        "root",
        false,
        &format!("{CLIENT}\nsubjectAltName=URI:https://example.org"),
    );
    let mut unsupported = uri.clone();
    let name = unsupported.windows(5).position(|w| w == b"https").unwrap();
    assert_eq!(unsupported[name - 2], 0x86);
    unsupported[name - 2] = 0xa4;
    let restricted = cert(
        &d,
        "restricted",
        "root",
        false,
        &format!("{CA}\nextendedKeyUsage=serverAuth"),
    );
    let child = cert(&d, "child", "restricted", false, CLIENT);
    let chain = [child.as_slice(), restricted.as_slice()].concat();
    run(&format!(
        r#"import std.crypto.x509 {{x509_parse_cert,x509_verify_chain,x509_verify_step,x509_verify_step_purpose,x509_verify_init,X509Purpose,X509Step,X509Error}};
 fn all_paths(let b:Slice[u8],let ca:Slice[u8],copy now:u64,copy expected:usize)->bool{{
 let l=[b.len];let pins=[ca.len];let host=b"example.org";
 let parse=match x509_parse_cert(b){{Result::Ok(_)=>0usize,Result::Err(X509Error::Bounds)=>1usize,Result::Err(X509Error::Duplicate)=>2usize,_=>3usize}};
 let verify=match x509_verify_chain(b,l[..],ca,pins[..],host[..],false,now){{Result::Ok(_)=>0usize,Result::Err(X509Error::Bounds)=>1usize,Result::Err(X509Error::Duplicate)=>2usize,_=>3usize}};
 var st=x509_verify_init();
 let step=match x509_verify_step(inout st,b,l[..],ca,pins[..],host[..],false,now){{X509Step::Verified(_)=>0usize,X509Step::Err(X509Error::Bounds)=>1usize,X509Step::Err(X509Error::Duplicate)=>2usize,_=>3usize}};
 parse==expected && verify==expected && step==expected
 }}
 fn purpose(let b:Slice[u8],let l:Slice[usize],let ca:Slice[u8],copy now:u64)->usize{{
 let pins=[ca.len];var st=x509_verify_init();
 for i in 0..4{{
 match x509_verify_step_purpose(inout st,b,l,ca,pins[..],X509Purpose::Client,b[..0],false,now){{
 X509Step::Verified(_)=>return 0usize,X509Step::Err(X509Error::Usage)=>return 1usize,X509Step::Err(X509Error::Unsupported)=>return 2usize,X509Step::Err(_)=>return 3usize,_=>{{}}
 }}
 }}4usize
 }}
 fn main(sink root:RootCap)->i32{{
 let ca={};let a={};let b={};let dup={};let now={}u64;
 if !all_paths(a[..],ca[..],now,0usize){{return 1i32;}}
 if !all_paths(b[..],ca[..],now,1usize){{return 2i32;}}
 if !all_paths(dup[..],ca[..],now,2usize){{return 3i32;}}
 let c={};let bad={};let uri={};let unsupported={};let restricted={};let child={};let chain={};
 let cl=[c.len];let al=[a.len];let bl=[bad.len];let ul=[uri.len];let child_l=[child.len,restricted.len];
 if purpose(c[..],cl[..],ca[..],now)!=0usize{{return 4i32;}}
 if purpose(a[..],al[..],ca[..],now)!=1usize{{return 5i32;}}
 if purpose(bad[..],bl[..],ca[..],now)!=1usize{{return 6i32;}}
 if purpose(unsupported[..],ul[..],ca[..],now)!=2usize{{return 10i32;}}
 if purpose(uri[..],ul[..],ca[..],now)!=0usize{{return 7i32;}}
 if purpose(child[..],child_l[..1],restricted[..],now)!=3usize{{return 8i32;}}
 if purpose(chain[..],child_l[..],ca[..],now)!=3usize{{return 9i32;}}
 0i32
 }}"#,
        bytes(&root),
        bytes(&a),
        bytes(&b),
        bytes(&dup),
        now(),
        bytes(&client),
        bytes(&bad),
        bytes(&uri),
        bytes(&unsupported),
        bytes(&restricted),
        bytes(&child),
        bytes(&chain)
    ));
}
