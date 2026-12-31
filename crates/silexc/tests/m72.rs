#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::process::Command;

fn run(src: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(src);
    for mode in ["--dev", "--release"] {
        let build = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args(["build", "m.sx", mode, "--emit=exe", "--out", "out"])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{mode} {}{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
#[test]
fn entropy() {
    run(
        r"import std.tls {TlsSecrets,tls_secrets,tls_secrets_drop,tls_wire,tls_client_init,tls_server_init,TlsStep};
import std.crypto.hash {ct_is_zero_enclave};
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var s:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout s,d);tls_secrets_drop(sink s);rc
}
fn test(inout s:TlsSecrets@enclave,let d:cap Declassify)->i32{
 var w=tls_wire();
 var e:[u8;64]@enclave=[0u8;64];
 for i in 0..3 {
 if i>0usize{e[(i-1)*32]=1u8;}
 match tls_client_init(inout w,inout s,inout e,d){TlsStep::Failed(_)=>{},_=>return 1i32}
 if !ct_is_zero_enclave(e[..],d){return 2i32;}
 }
 match tls_server_init(inout w,inout s,inout e,d){TlsStep::Failed(_)=>{},_=>return 3i32}
 0i32}",
    );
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
    let path = "/opt/homebrew/opt/openssl@3/bin/openssl";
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
fn certificate(
    d: &wasi::Temp,
    subject: &str,
    issuer: &str,
    algorithm: &str,
    extensions: &str,
) -> Vec<u8> {
    let pss = algorithm == "rsa-pss";
    let algorithm = if pss { "rsa:2048" } else { algorithm };
    let digest = if pss {
        "-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest"
    } else if algorithm == "ed25519" {
        ""
    } else if algorithm.contains("384") {
        "-sha384"
    } else {
        "-sha256"
    };
    let key = if let Some(curve) = algorithm.strip_prefix("ec:") {
        format!("ec -pkeyopt ec_paramgen_curve:{curve}")
    } else {
        algorithm.to_string()
    };
    openssl(
        d,
        &format!(
            "req -new -newkey {key} -nodes -subj /CN={subject} -keyout {subject}.key -out req"
        ),
    );
    std::fs::write(d.0.join("ext"), extensions).unwrap();
    let ca = if subject == issuer {
        format!("-signkey {subject}.key")
    } else {
        format!("-CA {issuer}.pem -CAkey {issuer}.key")
    };
    openssl(
        d,
        &format!(
            "x509 -req -in req {ca} -set_serial 42 -days 30 {digest} -extfile ext -out {subject}.pem"
        ),
    );
    openssl(d, &format!("x509 -in {subject}.pem -outform DER"))
}
const CA: &str =
    "basicConstraints=critical,CA:true,pathlen:2\nkeyUsage=critical,keyCertSign,cRLSign";
const LEAF: &str = "basicConstraints=critical,CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.org,DNS:*.example.net,IP:127.0.0.1,IP:2001:db8::1";
fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn fixture(d: &wasi::Temp) -> String {
    let ca = certificate(d, "root", "root", "ed25519", CA);
    let leaf = certificate(d, "leaf", "root", "ed25519", LEAF);
    let key = openssl(d, "pkey -in leaf.key -outform DER");
    format!(
        "let anchor={};let pins=[anchor.len];let chain={};let lens=[chain.len];var seed:[u8;32]@enclave={};let host=b\"example.org\";let now=TIMEu64;",
        bytes(&ca),
        bytes(&leaf),
        bytes(&key[key.len() - 32..])
    )
}
const LOOP: &str = r"
fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf,copy width:usize)->bool{
 while a.tx_end>0usize{
 var n=a.tx_end-a.tx_start;if n>width{n=width;}
 let used=tls_feed(inout b,a.tx_record[a.tx_start..a.tx_start+n]);
 if used!=n||!tls_sent(inout a,n){return false;}
 }true
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
}
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 for suite in 4865..4868{
 for j in 0..2{
 if a.tx_end!=0usize{let pending=a.tx_end;let _=tls_sent(inout a,pending);}
 var width=1usize;if j==1usize{width=7usize;}
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);let _=tls_server_init(inout b,inout y,inout f,d);
 // Reorder the offered suites and hash the actual ClientHello.
 let _=tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d);
 put(inout a.tx_record[..],46usize+(suite-4865)*2,4865usize);
 put(inout a.tx_record[..],46usize,suite);
 a.h=sha256_init();a.g=sha384_init();
 sha256_update(inout a.h,a.tx_record[5..a.tx_end]);sha384_update(inout a.g,a.tx_record[5..a.tx_end]);
 var ready=false;var steps=0usize;
 for i in 0..100{
 match tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d){
 TlsStep::Failed(_)=>return 10i32+(i as i32),TlsStep::NeedOutput=>{if !transfer(inout a,inout b,width){return 2i32;}},TlsStep::Continue=>{steps=steps+1;},_=>{}
 }
 match tls_server_step(inout b,inout y,chain[..],lens[..],seed,d){
 TlsStep::Failed(_)=>return 110i32+(i as i32),TlsStep::NeedOutput=>{if !transfer(inout b,inout a,width){return 3i32;}},TlsStep::Connected=>{ready=true;break;},_=>{}
 }
 }
 if !ready||steps<8usize||a.suite!=suite||b.suite!=suite{return 4i32;}
 APPLICATION
 }
 }
 secure_zero(inout seed[..]);0i32}
";
#[test]
fn loopback() {
    let d = wasi::temp();
    internal(
        &LOOP
            .replace("FIXTURE", &fixture(&d))
            .replace("TIME", &timestamp().to_string())
            .replace("APPLICATION", APP),
    );
}
const APP: &str = r#"
 let msg=b"hello";var out=[170u8;16384];
 match tls_write(inout a,inout x,msg[..],d){TlsStep::Data(n)=>{if n!=5usize{return 11i32;}},_=>return 12i32}
 let saved=a.tx_record;
 if tls_feed(inout b,a.tx_record[..width])!=width||!tls_sent(inout a,width){return 13i32;}
 let _=tls_key_update(inout b,inout y,true,d);
 if !transfer(inout b,inout a,width){return 14i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::NeedOutput=>{},_=>return 15i32}
 match tls_write(inout a,inout x,msg[..],d){TlsStep::NeedOutput=>{},_=>return 16i32}
 for k in 0..a.tx_end{if saved[k]!=a.tx_record[k]{return 17i32;}}
 if !transfer(inout a,inout b,width){return 18i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Data(n)=>{if n!=5usize||out[0]!=104u8{return 19i32;}},_=>return 20i32}
 let _=tls_flush(inout a,inout x,d);
 if !transfer(inout a,inout b,width){return 21i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Continue=>{},_=>return 22i32}
 for k in 0..2{
 let _=tls_write(inout a,inout x,msg[..],d);let _=tls_write(inout b,inout y,msg[..],d);
 if !transfer(inout a,inout b,width)||!transfer(inout b,inout a,width){return 23i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::Data(_)=>{},_=>return 24i32}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Data(_)=>{},_=>return 25i32}
 }
 if j==0usize{
 let _=tls_write(inout a,inout x,msg[..],d);
 if tls_feed(inout b,a.tx_record[..width])!=width||!tls_sent(inout a,width){return 35i32;}
 let _=tls_close(inout b,inout y,d);if !transfer(inout b,inout a,width){return 26i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::PeerClosed=>{},_=>return 27i32}
 match tls_write(inout a,inout x,msg[..],d){TlsStep::NeedOutput=>{},_=>return 36i32}
 if !transfer(inout a,inout b,width){return 37i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Data(_)=>{},_=>return 38i32}
 match tls_key_update(inout a,inout x,false,d){TlsStep::NeedOutput=>{},_=>return 42i32}
 if !transfer(inout a,inout b,width){return 43i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Continue=>{},_=>return 44i32}
 match tls_write(inout a,inout x,msg[..],d){TlsStep::Data(_)=>{},_=>return 39i32}
 if !transfer(inout a,inout b,width){return 40i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Data(_)=>{},_=>return 41i32}
 let _=tls_close(inout a,inout x,d);if !transfer(inout a,inout b,width){return 28i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Closed=>{},_=>return 29i32}
 }else{
 let _=tls_write(inout a,inout x,msg[..],d);let last=a.tx_end-1;a.tx_record[last]=a.tx_record[last]^1u8;
 if !transfer(inout a,inout b,width){return 30i32;}
 for k in 0..out.len{out[k]=170u8;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Failed(_)=>{},_=>return 31i32}
 for k in 0..out.len{if out[k]!=170u8{return 32i32;}}
 if b.tx_end!=24usize||!tls_sent(inout b,3usize){return 45i32;}
 let _=tls_close(inout b,inout y,d);
 if b.tx_start!=3usize||b.tx_end!=24usize{return 46i32;}
 if tls_feed(inout a,b.tx_record[..3])!=3usize||!transfer(inout b,inout a,width){return 47i32;}
 if record(inout a,inout x,d)!=21u8||a.end!=2usize||a.plain[0]!=2u8||a.plain[1]!=20u8{return 48i32;}
 match tls_eof(inout a,inout x,d){TlsStep::Failed(e)=>{match e{TlsError::UnexpectedEof=>{},_=>return 33i32}},_=>return 34i32}
 }
"#;

// The Rust driver owns TCP. The worker requests a record with byte 1 and
// returns complete TLS records on stdout. No socket authority enters Silex.
const LIVE: &str = r#"
import std.tls {TlsSecrets,TlsWireBuf,TlsStep,tls_secrets,tls_secrets_drop,tls_wire,tls_client_init,tls_server_init,tls_client_step,tls_server_step,tls_sent,tls_feed,tls_write,tls_read,tls_close};
fn send(inout output:Stdout,let data:Slice[u8])->bool{
 var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}
fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
 FIXTURE
 var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];
 let role=match stdin_read(inout input,inout buf[..1]){Ok(x)=>x,Err(_)=>return 1i32};
 if role!=1usize{return 2i32;}
 let server=buf[0]==1u8;
 var w=tls_wire();
 var e:[u8;64]@enclave=[0u8;64];
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>return 10i32}
 if server{let _=tls_server_init(inout w,inout s,inout e,d);}else{let _=tls_client_init(inout w,inout s,inout e,d);}
 var connected=false;var done=false;var closing=false;
 for i in 0..100{
 if w.tx_end!=0usize{
 let n=w.tx_end;if !send(inout output,w.tx_record[..n])||!tls_sent(inout w,n){return 3i32;}continue;
 }
 if closing{secure_zero(inout seed[..]);return 0i32;}
 if done{let _=tls_close(inout w,inout s,d);closing=true;continue;}
 var step=TlsStep::Continue;
 if connected{step=tls_read(inout w,inout s,inout out[..],d);}
 else if server{step=tls_server_step(inout w,inout s,chain[..],lens[..],seed,d);}
 else{step=tls_client_step(inout w,inout s,anchor[..],pins[..],host[..],false,now,d);}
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
fn relay(d: &wasi::Temp, mut socket: TcpStream, server: bool) {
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
    tx.write_all(&[u8::from(server)]).unwrap();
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
fn interop() {
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
    let config = fixture(&d);
    for (name, alg) in [
        ("p256", "ec:prime256v1"),
        ("p384", "ec:secp384r1"),
        ("rsa2048", "rsa:2048"),
        ("rsa4096", "rsa:4096"),
    ] {
        certificate(&d, name, "root", alg, LEAF);
    }
    d.source(
        &LIVE
            .replace("FIXTURE", &config)
            .replace("TIME", &timestamp().to_string()),
    );
    for mode in ["--dev", "--release"] {
        let build = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args(["build", "m.sx", mode, "--emit=exe", "--out", "out"])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{mode} {}",
            String::from_utf8_lossy(&build.stderr)
        );
        for suite in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ] {
            for name in [
                "leaf",
                "p256",
                "p384",
                "rsa2048",
                "rsa4096",
                "preferred",
                "client",
            ] {
                eprintln!("{mode} {suite} {name}");
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                let server = name == "client";
                let args = if server {
                    format!(
                        "s_client -connect {addr} -CAfile root.pem -verify_return_error -servername example.org -alpn http/1.1"
                    )
                } else {
                    let (name, groups) = if name == "preferred" {
                        ("leaf", "-groups P-256:X25519")
                    } else {
                        (name, "")
                    };
                    format!(
                        "s_server {groups} -accept {addr} -cert {name}.pem -key {name}.key -www -num_tickets 2"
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
                relay(&d, socket, server);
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

// Compile the actual module body with a private test peer. This permits
// authenticated malformed inputs without exporting a raw sealing API.
fn internal(test: &str) {
    let source = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    run(&format!("{source}\n{test}"));
}
#[test]
fn bad_records() {
    internal(
        r"
fn rejected(let step:TlsStep)->bool{match step{TlsStep::Failed(_)=>true,_=>false}}
fn inject(inout a:TlsWireBuf,inout b:TlsWireBuf,inout s:TlsSecrets@enclave,let data:Slice[u8],copy kind:u8,let d:cap Declassify)->TlsStep{
 if !seal(inout a,inout s,data,kind,d){trap();}
 let n=a.tx_end;if tls_feed(inout b,a.tx_record[..n])!=n||!tls_sent(inout a,n){trap();}
 var out=[0u8;16384];tls_read(inout b,inout s,inout out[..],d)
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var s:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout s,d);tls_secrets_drop(sink s);rc
}
fn test(inout s:TlsSecrets@enclave,let d:cap Declassify)->i32{
 var a=tls_wire();var b=tls_wire();
 let ccs=[20u8,3u8,3u8,0u8,1u8,1u8];let bad=[20u8,3u8,3u8,0u8,1u8,2u8];
 let oversized=[23u8,3u8,3u8,65u8,1u8];let ku=[24u8,0u8,0u8,1u8,0u8];
 let both=[24u8,0u8,0u8,1u8,0u8,24u8,0u8,0u8,1u8,0u8];
 let ticket_bytes=[4u8,0u8,0u8,14u8,0u8,0u8,0u8,1u8,0u8,0u8,0u8,0u8,0u8,0u8,1u8,1u8,0u8,0u8];
 var out=[0u8;16384];
 for j in 0..23{
 if b.tx_end!=0usize{let pending=b.tx_end;let _=tls_sent(inout b,pending);}
 var e:[u8;64]@enclave=[1u8;64];let _=tls_client_init(inout b,inout s,inout e,d);
 b.suite=4865usize;a.suite=b.suite;b.phase=OPEN;
 if j==0usize||j==1usize||j==2usize||j==3usize||j==4usize{
 if j==0usize{b.phase=HELLO;b.server=true;}
 if j==2usize||j==3usize{b.phase=HELLO;}
 if j==3usize{for i in 0..4{let _=tls_feed(inout b,ccs[..]);if record(inout b,inout s,d)!=2u8{return 2i32;}}}
 if j==2usize{let _=tls_feed(inout b,bad[..]);}else if j==4usize{let _=tls_feed(inout b,oversized[..]);}else{let _=tls_feed(inout b,ccs[..]);}
 let result=record(inout b,inout s,d);if result!=0u8&&result!=3u8{return 3i32;}
 }else if j==5usize{
 let _=tls_feed(inout b,ccs[..4]);
 match tls_eof(inout b,inout s,d){TlsStep::Failed(eof)=>{match eof{TlsError::UnexpectedEof=>{},_=>return 4i32}},_=>return 5i32}
 }else if j==6usize{
 if !rejected(inject(inout a,inout b,inout s,both[..],22u8,d)){return 6i32;}
 }else if j==7usize{
 for k in 0..9{
 if rejected(inject(inout a,inout b,inout s,ku[..],22u8,d))!=(k==8usize){return 7i32;}
 if k<8usize{if !rotate(a.suite,inout s.send,d){return 8i32;}s.send_seq[0]=0u64;}
 }
 }else if j==8usize{
 for k in 0..5{if rejected(inject(inout a,inout b,inout s,ticket_bytes[..],22u8,d))!=(k==4usize){return 9i32;}}
 }else if j==9usize{
 for k in 0..17{if rejected(inject(inout a,inout b,inout s,ku[..0],23u8,d))!=(k==16usize){return 10i32;}}
 }else if j==10usize{
 if !rejected(inject(inout a,inout b,inout s,ku[1..3],0u8,d)){return 11i32;}
 }else if j==11usize{
 if !rejected(inject(inout a,inout b,inout s,ccs[5..],20u8,d)){return 12i32;}
 }else if j==12usize{
 b.phase=FINISH;if !rejected(tls_write(inout b,inout s,ku[..],d)){return 13i32;}
 }else if j==13usize{
 b.phase=CLIENT_FINISH;b.server=true;if !rejected(tls_read(inout b,inout s,inout out[..],d)){return 14i32;}
 }else if j==14usize{
 var malformed=ticket_bytes;malformed[14]=0u8;
 if !rejected(inject(inout a,inout b,inout s,malformed[..],22u8,d)){return 15i32;}
 }else if j==15usize{
 let huge=[4u8,0u8,128u8,0u8];if !rejected(inject(inout a,inout b,inout s,huge[..],22u8,d)){return 16i32;}
 }else if j==16usize{
 s.send_seq[0]=16777152u64;
 match tls_write(inout b,inout s,ku[..],d){TlsStep::NeedOutput=>{},_=>return 17i32}
 if declassify(s.send_seq[0],d)!=0u64||b.tx_end!=27usize{return 18i32;}
 }else if j==17usize{
 s.send_seq[0]=16777216u64;if !rejected(tls_write(inout b,inout s,ku[..],d)){return 19i32;}
 }else if j==18usize{
 s.recv_seq[0]=16777216u64;
 if !rejected(tls_read(inout b,inout s,inout out[..],d))||b.tx_end!=24usize{return 20i32;}
 }else if j==19usize{
 for k in 0..8{
 match tls_key_update(inout b,inout s,false,d){TlsStep::NeedOutput=>{},_=>return 21i32}
 if !tls_sent(inout b,27usize){return 22i32;}
 }
 if !rejected(tls_key_update(inout b,inout s,false,d))||b.tx_end!=24usize{return 23i32;}
 }else if j==20usize{
 let large=[23u8,3u8,3u8,64u8,18u8];
 let _=tls_feed(inout b,large[..]);if record(inout b,inout s,d)!=3u8{return 24i32;}
 }else if j==21usize{
 var ticket_data=[0u8;30];move_bytes(inout ticket_data[..],ticket_bytes[..]);
 ticket_data[3]=26u8;ticket_data[17]=12u8;ticket_data[18]=250u8;ticket_data[19]=250u8;
 ticket_data[23]=42u8;ticket_data[25]=4u8;
 if !ticket(ticket_data[..]){return 25i32;}
 ticket_data[25]=3u8;if ticket(ticket_data[..]){return 26i32;}
 ticket_data[25]=4u8;ticket_data[22]=250u8;ticket_data[23]=250u8;
 if ticket(ticket_data[..]){return 27i32;}
 ticket_data[23]=251u8;ticket_data[25]=5u8;if ticket(ticket_data[..]){return 28i32;}
 }else{
 var pair=[0u8;36];move_bytes(inout pair[..],ticket_bytes[..]);move_bytes(inout pair[18..],ticket_bytes[..]);
 if rejected(inject(inout a,inout b,inout s,pair[..],22u8,d))||b.tickets!=1usize{return 29i32;}
 let _=tls_close(inout b,inout s,d);
 if rejected(tls_read(inout b,inout s,inout out[..],d))||b.tickets!=2usize{return 30i32;}
 for k in 0..pair.len{if b.plain[k]!=0u8{return 31i32;}}
 }
 }0i32}
 ",
    );
}
#[test]
fn authentication() {
    let d = wasi::temp();
    let config = fixture(&d);
    let rsa = certificate(&d, "rsa", "root", "rsa:2048", LEAF);
    std::fs::write(d.0.join("message"), b"example.org").unwrap();
    let sha256 = openssl(&d, "dgst -sha256 -sign rsa.key message");
    let sha384 = openssl(&d, "dgst -sha384 -sign rsa.key message");
    let other = certificate(&d, "other", "other", "ed25519", CA);
    let issuer = certificate(&d, "issuer", "root", "ed25519", CA);
    let good = certificate(&d, "good", "issuer", "ed25519", LEAF);
    let critical = certificate(
        &d,
        "critical",
        "issuer",
        "ed25519",
        &format!("{LEAF}\n1.2.3.4=critical,DER:05:00"),
    );
    let constrained = certificate(
        &d,
        "constrained",
        "issuer",
        "ed25519",
        &format!("{LEAF}\nnameConstraints=permitted;DNS:.example.org"),
    );
    let mut duplicate = certificate(
        &d,
        "duplicate",
        "issuer",
        "ed25519",
        &format!("{LEAF}\n1.2.3.4=DER:05:00\n1.2.3.5=DER:05:00"),
    );
    let mut mismatch = duplicate.clone();
    let outer = duplicate
        .windows(5)
        .rposition(|w| w == [6, 3, 43, 101, 112])
        .unwrap();
    mismatch[outer + 4] = 113;
    let oid = duplicate
        .windows(5)
        .position(|w| w == [6, 3, 42, 3, 5])
        .unwrap();
    duplicate[oid + 4] = 4;
    let start = 2 + usize::from(duplicate[1] & 127);
    std::fs::write(d.0.join("tbs"), &duplicate[start..outer - 2]).unwrap();
    duplicate[outer + 8..].copy_from_slice(&openssl(
        &d,
        "pkeyutl -sign -inkey issuer.key -rawin -in tbs",
    ));
    let nonca = certificate(
        &d,
        "issuer",
        "root",
        "ed25519",
        "basicConstraints=critical,CA:false\nkeyUsage=digitalSignature",
    );
    let child = certificate(&d, "child", "issuer", "ed25519", LEAF);
    let mut checks = format!("let other={};let wrong=b\"wrong.org\";", bytes(&other));
    for (i, (leaf, ca, target, trust, time, expected)) in [
        (&good, &issuer, "host", "anchor", "now", 2),
        (&good, &issuer, "host", "anchor", "0u64", 0),
        (&good, &issuer, "host", "anchor", "now+3000000u64", 0),
        (&good, &issuer, "wrong", "anchor", "now", 0),
        (&good, &issuer, "host", "other", "now", 0),
        (&child, &nonca, "host", "anchor", "now", 0),
        (&critical, &issuer, "host", "anchor", "now", 0),
        (&constrained, &issuer, "host", "anchor", "now", 0),
        (&duplicate, &issuer, "host", "anchor", "now", 0),
        (&mismatch, &issuer, "host", "anchor", "now", 0),
    ]
    .into_iter()
    .enumerate()
    {
        use std::fmt::Write as _;

        writeln!(checks,"let c{i}={};let l{i}=[{}usize,{}usize];if verify_path(inout s,c{i}[..],l{i}[..],{trust}[..],{target}[..],{time},d)!={expected}usize{{return {}i32;}}",bytes(&[leaf.as_slice(),ca].concat()),leaf.len(),ca.len(),i+1).unwrap();
    }
    let retry = bytes(&[
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ]);
    internal(
        &AUTH
            .replace("FIXTURE", &config)
            .replace("TIME", &timestamp().to_string())
            .replace("CHECKS", &checks)
            .replace("RETRY", &retry)
            .replace("RSA_DER", &bytes(&rsa))
            .replace("SIG256", &bytes(&sha256))
            .replace("SIG384", &bytes(&sha384)),
    );
}
const AUTH: &str = r"
fn verify_path(inout s:TlsSecrets@enclave,let der:Slice[u8],let sizes:Slice[usize],let trust:Slice[u8],let target:Slice[u8],copy time:u64,let d:cap Declassify)->usize{
 var w=tls_wire();
 let pins=[trust.len];w.phase=CERT;
 if !make_chain(inout w,der,sizes)||consume(inout w,inout s,false,d)!=0u8{return 99usize;}
 for i in 0..6{
 match tls_client_step(inout w,inout s,trust,pins[..],target,false,time,d){
 TlsStep::Continue=>{if w.phase==SIGNATURE{return i+1;}},TlsStep::Failed(_)=>return 0usize,_=>return 98usize
 }
 }97usize
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var s:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout s,d);tls_secrets_drop(sink s);rc
}
fn test(inout s:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 CHECKS
 var w=tls_wire();
 var e:[u8;64]@enclave=[77u8;64];let _=tls_server_init(inout w,inout s,inout e,d);
 w.suite=4865usize;if !hello(inout w,s,host[..],false,d){return 11i32;}
 let n=w.tx_end;var buf=w.tx_record;w.server=false;
 if parse_hello(inout w,buf[5..n])!=0u8{return 12i32;}
 buf[54]=3u8;if parse_hello(inout w,buf[5..n])==0u8{return 13i32;}buf[54]=4u8;
 let sentinel=[68u8,79u8,87u8,78u8,71u8,82u8,68u8,0u8];move_bytes(inout buf[35..],sentinel[..]);
 if parse_hello(inout w,buf[5..n])==0u8{return 26i32;}buf[42]=1u8;if parse_hello(inout w,buf[5..n])==0u8{return 27i32;}
 let retry=RETRY;move_bytes(inout buf[11..],retry[..]);if parse_hello(inout w,buf[5..n])==0u8{return 14i32;}
 buf=w.tx_record;buf[56]=43u8;if parse_hello(inout w,buf[5..n])==0u8{return 15i32;}
 buf[56]=99u8;if parse_hello(inout w,buf[5..n])==0u8{return 16i32;}
 w.phase=CERT;if !make_chain(inout w,chain[..],lens[..])||consume(inout w,inout s,false,d)!=0u8{return 17i32;}
 w.tx_end=0usize;
 let _=tls_client_step(inout w,inout s,anchor[..],pins[..],host[..],false,now,d);
 if w.phase!=SIGNATURE{return 18i32;}
 var ctx=[0u8;146];let size=context(w,inout ctx);
 header(inout w,15u8,72usize);put(inout w.msg[..],6usize,64usize);
 if !ed25519_sign(seed[..],ctx[..size],inout w.msg[8..72],d){return 19i32;}
 let algs=[1025usize,1281usize,1027usize,1283usize,2052usize,2053usize];
 for i in 0..algs.len{
 put(inout w.msg[..],4usize,algs[i]);if consume(inout w,inout s,false,d)==0u8{return 20i32;}
 }
 put(inout w.msg[..],4usize,2055usize);w.msg[8]=w.msg[8]^1u8;
 if consume(inout w,inout s,false,d)==0u8{return 21i32;}
 w.msg[8]=w.msg[8]^1u8;if consume(inout w,inout s,false,d)!=0u8{return 22i32;}
 if !make_finished(inout w,s,d){return 23i32;}
 w.msg[4]=w.msg[4]^1u8;if consume(inout w,inout s,false,d)==0u8{return 24i32;}
 w.msg[4]=w.msg[4]^1u8;if consume(inout w,inout s,false,d)!=0u8{return 25i32;}
 let rsa=RSA_DER;let sizes=[rsa.len];let sig256=SIG256;let sig384=SIG384;
 var peer=tls_wire();peer.phase=CERT;peer.suite=4865usize;
 if !make_chain(inout peer,rsa[..],sizes[..])||consume(inout peer,inout s,false,d)!=0u8{return 28i32;}
 let _=tls_client_step(inout peer,inout s,anchor[..],pins[..],host[..],false,now,d);
 match peer.leaf{
 Option::Some(key)=>{
 match key.kind{X509KeyType::Rsa=>{},_=>return 29i32}
 header(inout peer,15u8,264usize);put(inout peer.msg[..],6usize,256usize);
 put(inout peer.msg[..],4usize,1025usize);move_bytes(inout peer.msg[8..],sig256[..]);
 if verify_signature(key,rsa[..],peer.msg[..264],host[..]){return 30i32;}
 put(inout peer.msg[..],4usize,1281usize);move_bytes(inout peer.msg[8..],sig384[..]);
 if verify_signature(key,rsa[..],peer.msg[..264],host[..]){return 31i32;}
 },_=>return 32i32}
 secure_zero(inout seed[..]);0i32
}
";

#[test]
fn linear_secrets() {
    let d = wasi::temp();
    for (body, code) in [
        ("", "E0301_LINEAR_NOT_CONSUMED"),
        (
            "let copy_of_s=s;tls_secrets_drop(sink s);tls_secrets_drop(sink copy_of_s);",
            "E0112_INVALID_CALL_ARG_MODE",
        ),
    ] {
        d.source(&format!("import std.tls {{TlsSecrets,tls_secrets,tls_secrets_drop}};fn main()->i32{{var s:TlsSecrets@enclave=tls_secrets();{body}0i32}}"));
        d.run(&["check", "m.sx"], "", Some(code));
    }
}

#[test]
fn handshake_bounds() {
    internal(
        r"
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var s:TlsSecrets@enclave=tls_secrets();
 let rc=check_messages(inout s,d);tls_secrets_drop(sink s);rc
}
fn check_ee(inout w:TlsWireBuf,let body:Slice[u8],let ip:bool)->u8{
 header(inout w,8u8,6+body.len);put(inout w.msg[..],4usize,body.len);
 move_bytes(inout w.msg[6..],body);
 encrypted_extensions(inout w,ip)
}
fn check_messages(inout s:TlsSecrets@enclave,let d:cap Declassify)->i32{
 var w=tls_wire();var e:[u8;64]@enclave=[73u8;64];let host=[0u8;4];
 let _=tls_client_init(inout w,inout s,inout e,d);
 if !hello(inout w,s,host[..],true,d){return 1i32;}
 let n=w.tx_end-5;let original=w.msg;w.server=true;
 if parse_hello(inout w,original[..n])!=0u8{return 2i32;}
 // No session ID or SNI. Extensions start at 51 after the cipher list and compression.
 for i in 0..9{
 var b=original;w.suite=0usize;
 if i==0usize{b[61]=1u8;}
 if i==1usize{b[63]=3u8;}
 if i==2usize{b[69]=3u8;}
 if i==3usize{b[71]=23u8;}
 if i==4usize{b[n-33]=31u8;}
 if i==5usize{b[n-35]=23u8;}
 if i==6usize{b[n-37]=37u8;}
 if i==7usize{b[52]=42u8;}
 if i==8usize{b[52]=43u8;}
 if parse_hello(inout w,b[..n])==0u8{return 3i32+(i as i32);}
 }
 var extended=original;
 for i in 0..27{
 let p=n+i*4;put(inout extended[..],p,60000usize+i);put(inout extended[..],p+2,0usize);
 let end=p+4;put(inout extended[..],49usize,end-51);put(inout extended[..],2usize,end-4);
 w.suite=0usize;if (parse_hello(inout w,extended[..end])==0u8)!=(i<26usize){return 12i32;}
 }
 put(inout extended[..],n+4,60000usize);put(inout extended[..],49usize,n+8-51);put(inout extended[..],2usize,n+8-4);
 if parse_hello(inout w,extended[..n+8])==0u8{return 13i32;}
 var keys=[0u8;48];put(inout keys[..],0usize,46usize);
 put(inout keys[..],2usize,23usize);put(inout keys[..],4usize,1usize);
 move_bytes(inout keys[7..],original[n-36..n]);put(inout keys[..],43usize,24usize);put(inout keys[..],45usize,1usize);
 if !shares(inout w,keys[..]){return 14i32;}
 keys[44]=23u8;if shares(inout w,keys[..]){return 15i32;}
 let ee=[0u8,0u8,0u8,0u8,0u8,10u8,0u8,4u8,0u8,2u8,0u8,23u8];
 if check_ee(inout w,ee[..],false)!=0u8||check_ee(inout w,ee[..],true)!=110u8{return 16i32;}
 var invalid=ee;invalid[5]=16u8;if check_ee(inout w,invalid[..],false)!=110u8{return 17i32;}
 invalid=ee;invalid[9]=1u8;if check_ee(inout w,invalid[..],false)!=47u8{return 18i32;}
 invalid=ee;invalid[5]=0u8;invalid[7]=0u8;if check_ee(inout w,invalid[..8],false)!=47u8{return 19i32;}
 if check_ee(inout w,ee[..11],false)!=50u8{return 24i32;}
 invalid=ee;invalid[5]=23u8;if check_ee(inout w,invalid[..],false)!=110u8{return 25i32;}
 // Build complete certificate vectors to exercise inbound limits independently of make_chain.
 for j in 0..4{
 var count=5usize;var size=1usize;
 if j==1usize{count=1usize;size=8193usize;}
 if j>=2usize{count=3usize;size=8192usize;}
 var p=8usize;w.msg[4]=0u8;
 for k in 0..count{
 w.msg[p]=0u8;put(inout w.msg[..],p+1,size);put(inout w.msg[..],p+3+size,0usize);p=p+5+size;
 }
 if j==3usize{w.msg[p]=0u8;put(inout w.msg[..],p+1,1usize);put(inout w.msg[..],p+4,0usize);p=p+6;}
 header(inout w,11u8,p);w.msg[5]=0u8;put(inout w.msg[..],6usize,p-8);
 if (certificates(inout w)==0u8)!=(j==2usize){return 20i32+(j as i32);}
 }
 0i32
}
",
    );
}

#[test]
fn fatal_alerts() {
    internal(
        r"
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var s:TlsSecrets@enclave=tls_secrets();var peer:TlsSecrets@enclave=tls_secrets();
 let rc=alerts(inout s,inout peer,d);tls_secrets_drop(sink s);tls_secrets_drop(sink peer);rc
}
fn alerts(inout s:TlsSecrets@enclave,inout peer:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let codes=[10u8,47u8,50u8,51u8,70u8,80u8,42u8,22u8,110u8];
 for i in 0..codes.len{
 var w=tls_wire();var other=tls_wire();w.suite=4865usize;other.suite=w.suite;
 w.phase=EXTENSIONS;other.phase=OPEN;
 // Use a nonzero traffic key and sequence to detect sealing after a wipe.
 s.send[48]=77u8;peer.recv[48]=77u8;s.send_seq[0]=3u64;peer.recv_seq[0]=3u64;
 w.plain[0]=8u8;w.plain[3]=2u8;w.end=6usize;
 if i==0usize{w.plain[0]=11u8;}
 if i==1usize{w.plain[3]=7u8;w.plain[5]=5u8;w.plain[9]=1u8;w.end=11usize;}
 if i==8usize{w.plain[3]=6u8;w.plain[5]=4u8;w.plain[7]=16u8;w.end=10usize;}
 if i==2usize{w.plain[5]=1u8;}
 if i==3usize{w.phase=FINISH;w.plain[0]=20u8;w.plain[3]=32u8;w.end=36usize;}
 if i==4usize||i==7usize{
 w.end=0usize;w.used=5usize;w.rx[0]=23u8;
 if i==7usize{w.rx[1]=3u8;w.rx[2]=3u8;put(inout w.rx[..],3usize,16402usize);}
 }
 var result=TlsStep::Continue;
 if i==5usize{result=tls_close(inout w,inout s,d);}
 else if i==6usize{
 w.phase=VERIFY_CHAIN;let empty=[0u8;1];let sizes=[0usize];
 result=tls_client_step(inout w,inout s,empty[..0],sizes[..0],empty[..],false,0u64,d);
 }else{result=receive(inout w,inout s,false,d);}
 match result{TlsStep::Failed(_)=>{},_=>return 10i32+(i as i32)}
 if w.tx_end!=24usize||!ct_is_zero_enclave(s.send[..],d)||declassify(s.send_seq[0],d)!=0u64{return 20i32+(i as i32);}
 for k in 0..w.plain.len{if w.plain[k]!=0u8{return 30i32;}}
 if tls_feed(inout other,w.tx_record[..24])!=24usize||record(inout other,inout peer,d)!=21u8{return 31i32;}
 if other.end!=2usize||other.plain[0]!=2u8||other.plain[1]!=codes[i]{return 40i32+(i as i32);}
 }
 0i32
}
",
    );
}
