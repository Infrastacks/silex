#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::process::Command;

fn build(d: &wasi::Temp, mode: &str) {
    let result = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .env("TMPDIR", &d.0)
        .env("SILEX_CACHE_DIR", "")
        .args(["build", "m.sx", mode, "--emit=exe", "--out", "out"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{mode} {}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn configuration_and_layout() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(r"import std.tls {TlsWireBuf,TlsSignKeyKind,TlsSecrets,TlsStep,TlsError,tls_wire,tls_secrets,tls_secrets_drop,tls_client_init,tls_set_alpn,tls_feed,tls_client_step,TLS_ALPN_MAX_PROTOCOL_LEN,TLS_ALPN_MAX_PROTOCOLS,TLS_ALPN_MAX_OFFER_BYTES}
fn rejected(let step:TlsStep)->bool{
 match step{TlsStep::Failed(e)=>match e{TlsError::State=>true,_=>false},_=>false}
}
fn check(inout s:TlsSecrets@enclave,let d:cap Declassify)->i32{
 if size_of[TlsWireBuf]()!=108648usize||size_of[TlsSignKeyKind]()!=1usize{return 1i32;}
 if TLS_ALPN_MAX_PROTOCOL_LEN!=64usize||TLS_ALPN_MAX_PROTOCOLS!=8usize||TLS_ALPN_MAX_OFFER_BYTES!=128usize{return 2i32;}
 var w=tls_wire();var e:[u8;64]@enclave=[1u8;64];
 let _=tls_client_init(inout w,inout s,inout e,d);
 let valid=[2u8,104u8,50u8];
 for i in 0..8{
 var b=[1u8;129];var n=0usize;
 if i==1usize{n=1usize;}
 if i==2usize{b[0]=0u8;n=3usize;}
 if i==3usize{b[0]=65u8;n=66usize;}
 if i==4usize{for j in 0..9{b[2*j+1]=j as u8;}n=18usize;}
 if i==5usize{b[0]=64u8;b[65]=63u8;n=129usize;}
 if i==6usize{n=4usize;}
 if i==7usize{b[0]=2u8;n=2usize;}
 if !rejected(tls_set_alpn(inout w,inout s,b[..n],true,d)){return 10i32+(i as i32);}
 }
 w.tx_end=1usize;
 if !rejected(tls_set_alpn(inout w,inout s,valid[..],true,d))||w.tx_end!=1usize{return 20i32;}
 w.tx_end=0usize;
 match tls_set_alpn(inout w,inout s,valid[..],true,d){TlsStep::Continue=>{},_=>return 21i32}
 if !rejected(tls_set_alpn(inout w,inout s,valid[..],false,d)){return 22i32;}
 var f:[u8;64]@enclave=[2u8;64];let _=tls_client_init(inout w,inout s,inout f,d);
 if tls_feed(inout w,valid[..1])!=1usize||!rejected(tls_set_alpn(inout w,inout s,valid[..],true,d)){return 23i32;}
 var g:[u8;64]@enclave=[3u8;64];let _=tls_client_init(inout w,inout s,inout g,d);
 let lens=[3usize];let _=tls_client_step(inout w,inout s,valid[..],lens[..],valid[..],false,1u64,d);
 if w.tx_end==0usize{return 24i32;}
 w.tx_end=0usize;
 if !rejected(tls_set_alpn(inout w,inout s,valid[..],true,d)){return 25i32;}
 0i32
}
fn main(sink root:RootCap)->i32{
 var s:TlsSecrets@enclave=tls_secrets();let rc=check(inout s,cap_declassify(root));tls_secrets_drop(sink s);rc
}");
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}

#[allow(dead_code)]
mod fixtures {
    use super::{Command, wasi};
    include!("common/spiffe.rs");
    pub(super) fn fixture(d: &wasi::Temp) -> String {
        let ca = cert(d, "root", "root", CA);
        let leaf = cert(
            d,
            "leaf",
            "root",
            "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.org",
        );
        format!(
            r#"let anchor={};let pins=[anchor.len];let chain={};let lens=[chain.len];var seed:[u8;32]@enclave={};let host=b"example.org";let now=1704067200u64;"#,
            bytes(&ca),
            bytes(&leaf),
            key(d, "leaf")
        )
    }
    pub(super) fn vector(data: &[u8]) -> String {
        bytes(data)
    }
    pub(super) fn binary() -> &'static str {
        openssl_bin()
    }
}
use fixtures::{binary as openssl_bin, fixture};
const LIVE: &str = r#"
import std.tls {TlsSecrets,TlsWireBuf,TlsStep,tls_secrets,tls_secrets_drop,tls_wire,tls_client_init,tls_server_init,tls_client_step,tls_server_step,tls_sent,tls_feed,tls_write,tls_read,tls_close,tls_set_alpn,tls_alpn_protocol};
fn send(inout output:Stdout,let data:Slice[u8])->bool{
 var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}
fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
 FIXTURE
 var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];
 let role=match stdin_read(inout input,inout buf[..1]){Ok(x)=>x,Err(_)=>return 1i32};
 if role!=1usize{return 2i32;}
 let server=buf[0]!=0u8;let disjoint=buf[0]==2u8;
 var w=tls_wire();
 var e:[u8;64]@enclave=[0u8;64];
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>return 10i32}
 if server{let _=tls_server_init(inout w,inout s,inout e,d);}else{let _=tls_client_init(inout w,inout s,inout e,d);}
 let offer=[2u8,104u8,50u8,8u8,104u8,116u8,116u8,112u8,47u8,49u8,46u8,49u8];
 let count=if disjoint{3usize}else{offer.len};
 match tls_set_alpn(inout w,inout s,offer[..count],true,d){TlsStep::Continue=>{},_=>return 11i32}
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
 TlsStep::Failed(_)=>{
 if !disjoint||w.tx_end!=7usize||!send(inout output,w.tx_record[..7])||!tls_sent(inout w,7usize){return 12i32;}
 return 0i32;
 },
 TlsStep::Connected=>{
 var len=0usize;
 if !tls_alpn_protocol(w,inout out[..],inout len){return 13i32;}
 let start=if server{1usize}else{4usize};
 if len!=(offer[start-1] as usize){return 14i32;}
 for j in 0..len{if out[j]!=offer[start+j]{return 15i32;}}
 connected=true;if !server{let req=b"GET / HTTP/1.0\r\n\r\n";let _=tls_write(inout w,inout s,req[..],d);}},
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
    let mut alert = false;
    while rx.read_exact(&mut buf[..1]).is_ok() {
        if buf[0] == 1 {
            socket.read_exact(&mut buf[..5]).unwrap();
            let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            socket.read_exact(&mut buf[5..end]).unwrap();
            tx.write_all(&buf[..end]).unwrap();
        } else {
            rx.read_exact(&mut buf[1..5]).unwrap();
            let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            rx.read_exact(&mut buf[5..end]).unwrap();
            if role == 2 {
                assert!(!alert);
                assert_eq!(&buf[..end], &[21, 3, 3, 0, 2, 2, 120]);
                alert = true;
            }
            socket.write_all(&buf[..end]).unwrap();
        }
    }
    let status = worker.0.wait().unwrap();
    assert!(status.success(), "role {role} worker {status}");
    assert_eq!(alert, role == 2);
}

#[test]
fn openssl_interop() {
    let version = Command::new(openssl_bin()).arg("version").output().unwrap();
    assert!(
        version.status.success() && version.stdout.starts_with(b"OpenSSL 3.5."),
        "{version:?}"
    );
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
    d.source(&LIVE.replace("FIXTURE", &fixture(&d)));
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        for role in 0..3 {
            let server = role != 0;
            let alpn = if role == 2 { "spdy/3" } else { "http/1.1,h2" };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let args = if server {
                format!(
                    "s_client -connect {addr} -CAfile root.pem -verify_return_error -servername example.org"
                )
            } else {
                format!("s_server -accept {addr} -cert leaf.pem -key leaf.key -www")
            };
            let mut peer = Peer(
                Command::new(openssl_bin())
                    .current_dir(&d.0)
                    .args(args.split_whitespace())
                    .args(["-quiet", "-tls1_3", "-alpn", alpn, "-groups", "X25519"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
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
            if role == 1 {
                let mut response = [0; 3];
                peer.0
                    .stdout
                    .as_mut()
                    .unwrap()
                    .read_exact(&mut response)
                    .unwrap();
                assert_eq!(&response, b"OK\n");
            }
            if role == 2 {
                let mut err = String::new();
                peer.0
                    .stderr
                    .as_mut()
                    .unwrap()
                    .read_to_string(&mut err)
                    .unwrap();
                assert!(err.contains("alert number 120"), "{err}");
            }
        }
    }
}

// Use the real module with a private peer for authenticated test records.
fn internal(body: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let source = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    let body = if body.contains("FIXTURE") {
        body.replace("FIXTURE", &fixture(&d))
    } else {
        body.to_owned()
    };
    d.source(&format!("{source}\n{PEERS}\n{body}"));
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
const PEERS: &str = r#"
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
}
fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;
 tls_feed(inout b,a.tx_record[..n])==n&&tls_sent(inout a,n)
}
fn absent(let w:TlsWireBuf)->bool{
 var buf=[255u8;64];var len=9usize;let zeros=[0u8;64];
 !tls_alpn_protocol(w,inout buf[..],inout len)&&len==0usize&&ct_eq(buf[..],zeros[..])
}
fn selected(let w:TlsWireBuf)->bool{
 var buf=[255u8;64];var len=9usize;let h2=b"h2";
 tls_alpn_protocol(w,inout buf[..],inout len)&&len==2usize&&ct_eq(buf[..len],h2[..])&&buf[2]==0u8
}
fn wiped(let w:TlsWireBuf)->bool{
 let zeros=[0u8;128];w.alpn_offer_len==0u8&&ct_eq(w.alpn_offer[..],zeros[..])
}
"#;

#[test]
fn loopback_reuse_and_close() {
    internal(
        r#"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 let client=[8u8,104u8,116u8,116u8,112u8,47u8,49u8,46u8,49u8,2u8,104u8,50u8];
 let server=[2u8,104u8,50u8,8u8,104u8,116u8,116u8,112u8,47u8,49u8,46u8,49u8];
 for j in 0..3{
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 e[0]=j as u8;f[0]=j as u8;
 let _=tls_client_init(inout a,inout x,inout e,d);let _=tls_server_init(inout b,inout y,inout f,d);
 if !absent(a)||!absent(b)||a.alpn_configured||b.alpn_configured{return 1i32;}
 if j!=1usize{match tls_set_alpn(inout a,inout x,client[..],j==0usize,d){TlsStep::Continue=>{},_=>return 2i32}}
 if j==0usize{
 match tls_set_alpn(inout a,inout x,server[..3],false,d){TlsStep::Failed(TlsError::State)=>{},_=>return 25i32}
 if !a.alpn_required||a.alpn_offer_len!=12u8||!ct_eq(a.alpn_offer[..12],client[..]){return 26i32;}
 }
 if j!=2usize{match tls_set_alpn(inout b,inout y,server[..],j==0usize,d){TlsStep::Continue=>{},_=>return 3i32}}
 var ready=false;
 for i in 0..100{
 if (a.phase!=OPEN&&!absent(a))||(b.phase!=OPEN&&!absent(b)){return 4i32;}
 match tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d){
 TlsStep::Failed(_)=>return 5i32,TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return 6i32;}},_=>{}
 }
 match tls_server_step(inout b,inout y,chain[..],lens[..],seed,d){
 TlsStep::Failed(_)=>return 7i32,TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 8i32;}},TlsStep::Connected=>{ready=true;break;},_=>{}
 }
 }
 if !ready||!wiped(a)||!wiped(b){return 9i32;}
 let zero=[0u8;32];
 if a.phase!=OPEN||b.phase!=OPEN||ct_eq(a.id_pin[..],zero[..])||ct_eq(b.id_pin[..],zero[..]){return 28i32;}
 if j==0usize{
 if !selected(a)||!selected(b){return 10i32;}
 var small=[255u8];var len=1usize;
 if tls_alpn_protocol(a,inout small[..],inout len)||small[0]!=0u8||len!=0usize{return 11i32;}
 }else if !absent(a)||!absent(b){return 12i32;}
 let data=b"hello";var buf=[0u8;16];
 let _=tls_write(inout a,inout x,data[..],d);
 if !transfer(inout a,inout b){return 13i32;}
 match tls_read(inout b,inout y,inout buf[..],d){TlsStep::Data(n)=>{if !ct_eq(buf[..n],data[..]){return 14i32;}},_=>return 15i32}
 let _=tls_write(inout b,inout y,buf[..5],d);secure_zero(inout buf[..]);
 if !transfer(inout b,inout a){return 16i32;}
 match tls_read(inout a,inout x,inout buf[..],d){TlsStep::Data(n)=>{if !ct_eq(buf[..n],data[..]){return 17i32;}},_=>return 18i32}
 if j==0usize&&(!selected(a)||!selected(b)){return 19i32;}
 let _=tls_close(inout a,inout x,d);
 if !absent(a)||!transfer(inout a,inout b){return 20i32;}
 match tls_read(inout b,inout y,inout buf[..],d){TlsStep::PeerClosed=>{},_=>return 21i32}
 if !absent(b){return 22i32;}
 let zeros=[0u8;64];
 if !ct_eq(a.alpn_sel[..],zeros[..])||!ct_eq(b.alpn_sel[..],zeros[..])||!ct_eq(a.id_pin[..],zeros[..32])||!ct_eq(b.id_pin[..],zeros[..32]){return 27i32;}
 let _=tls_close(inout b,inout y,d);
 if !transfer(inout b,inout a){return 23i32;}
 match tls_read(inout a,inout x,inout buf[..],d){TlsStep::Closed=>{},_=>return 24i32}
 }
 secure_zero(inout seed[..]);0i32
}
"#,
    );
}

#[test]
fn client_hello_alerts() {
    internal(
        r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 let h2=[2u8,104u8,50u8];
 let codes=[120u8,120u8,47u8,50u8,50u8,50u8,50u8,50u8,0u8,50u8,10u8,0u8,0u8];
 for i in 0..codes.len{
 var e:[u8;64]@enclave=[4u8;64];var f:[u8;64]@enclave=[9u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);
 let _=tls_server_init(inout b,inout y,inout f,d);
 if i<2usize||codes[i]==0u8{let _=tls_set_alpn(inout b,inout y,h2[..],i==1usize,d);}
 let _=tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d);
 // Append to a real ClientHello (empty session ID and three cipher suites).
 let start=a.tx_end;
 var n=3usize;
 var list=[1u8;1025];move_bytes(inout list[..],h2[..]);
 if i==0usize{list[1]=120u8;}
 if i==3usize{list[0]=0u8;}
 if i==4usize{list[0]=3u8;}
 if i==5usize{n=4usize;}
 if i==6usize{n=1025usize;for j in 0..3{list[j*256]=255u8;}list[768]=254u8;list[1023]=1u8;}
 if i==7usize{n=130usize;list[0]=1u8;}
 if i==8usize{n=74usize;list[0]=70u8;move_bytes(inout list[71..],h2[..]);}
 // Three 255-byte names, one 252-byte name, then h2.
 if i==11usize{
 n=1024usize;
 for j in 0..3{list[j*256]=255u8;list[j*256+1]=j as u8;}
 list[768]=252u8;move_bytes(inout list[1021..],h2[..]);
 }
 if i==12usize{
 n=129usize;
 for j in 0..63{list[j*2]=1u8;list[j*2+1]=j as u8;}
 move_bytes(inout list[126..],h2[..]);
 }
 if i==10usize{a.tx_record[5]=2u8;}
 if i!=1usize&&i!=10usize{
 let copies=if i==2usize{2usize}else{1usize};
 for k in 0..copies{
 let p=start+k*(n+6);
 put(inout a.tx_record[..],p,16usize);put(inout a.tx_record[..],p+2,n+2);
 put(inout a.tx_record[..],p+4,n);move_bytes(inout a.tx_record[p+6..],list[..n]);
 if i==9usize{a.tx_record[p+5]=1u8;}
 }
 let end=start+copies*(n+6);
 put(inout a.tx_record[..],54usize,end-56);
 put(inout a.tx_record[..],7usize,end-9);
 put(inout a.tx_record[..],3usize,end-5);a.tx_end=end;
 }
 if !transfer(inout a,inout b){return 1i32;}
 let step=tls_server_step(inout b,inout y,chain[..],lens[..],seed,d);
 if codes[i]==0u8{
 if b.phase!=SERVER_HELLO||!wiped(b)||b.alpn_sel_len!=2u8||!ct_eq(b.alpn_sel[..2],h2[1..]){return 2i32;}
 continue;
 }
 match step{TlsStep::Failed(_)=>{},_=>return 10i32+(i as i32)}
 if b.phase!=FAILED||!wiped(b)||!absent(b){return 3i32;}
 if codes[i]==10u8{if b.tx_end!=0usize{return 4i32;}continue;}
 let alert=[21u8,3u8,3u8,0u8,2u8,2u8,codes[i]];
 if b.tx_end!=7usize||b.tx_start!=0usize||!ct_eq(b.tx_record[..7],alert[..]){return 30i32+(i as i32);}
 if !tls_sent(inout b,3usize){return 5i32;}
 let _=tls_server_step(inout b,inout y,chain[..],lens[..],seed,d);
 if b.tx_start!=3usize||!ct_eq(b.tx_record[3..7],alert[3..])||!tls_sent(inout b,4usize){return 6i32;}
 let zeros=[0u8;7];if b.tx_end!=0usize||!ct_eq(b.tx_record[..7],zeros[..]){return 7i32;}
 }
 secure_zero(inout seed[..]);0i32
}
",
    );
}

#[test]
fn server_hello_alerts() {
    internal(
        r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 let h2=[2u8,104u8,50u8];
 let codes=[110u8,47u8];
 for i in 0..codes.len{
 var a=tls_wire();var b=tls_wire();
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);
 let _=tls_server_init(inout b,inout y,inout f,d);
 if i==1usize{match tls_set_alpn(inout a,inout x,h2[..],false,d){TlsStep::Continue=>{},_=>return 1i32}}
 let _=tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d);
 if !transfer(inout a,inout b){return 2i32;}
 let _=tls_server_step(inout b,inout y,chain[..],lens[..],seed,d);
 let _=tls_server_step(inout b,inout y,chain[..],lens[..],seed,d);
 if b.phase!=EXCHANGE||b.tx_end!=95usize{return 3i32;}
 // Append an h2 selection to ServerHello with an empty session ID.
 let ext=[0u8,16u8,0u8,5u8,0u8,3u8,2u8,104u8,50u8];
 let end=b.tx_end+ext.len;
 move_bytes(inout b.tx_record[95..],ext[..]);
 put(inout b.tx_record[..],47usize,end-49);
 put(inout b.tx_record[..],7usize,end-9);
 put(inout b.tx_record[..],3usize,end-5);b.tx_end=end;
 if !transfer(inout b,inout a){return 4i32;}
 match tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d){TlsStep::Failed(_)=>{},_=>return 5i32}
 let alert=[21u8,3u8,3u8,0u8,2u8,2u8,codes[i]];
 if a.tx_start!=0usize||a.tx_end!=7usize||!ct_eq(a.tx_record[..7],alert[..]){return 6i32+(i as i32);}
 }
 secure_zero(inout seed[..]);0i32
}
",
    );
}

#[test]
fn hello_eof_allows_reinit() {
    internal(
        r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var w=tls_wire();
 var e:[u8;64]@enclave=[1u8;64];var f:[u8;64]@enclave=[2u8;64];
 let _=tls_server_init(inout w,inout x,inout e,d);
 let _=tls_server_step(inout w,inout x,chain[..],lens[..],seed,d);
 secure_zero(inout seed[..]);
 if w.phase!=HELLO{return 1i32;}
 match tls_eof(inout w,inout x,d){TlsStep::Failed(TlsError::UnexpectedEof)=>{},_=>return 2i32}
 if w.tx_end!=0usize{return 3i32;}
 match tls_server_init(inout w,inout x,inout f,d){TlsStep::Continue=>{},_=>return 4i32}
 if w.phase!=START||w.tx_end!=0usize{return 5i32;}
 0i32
}
",
    );
}

#[test]
fn encrypted_extension_alerts() {
    internal(
        r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let codes=[110u8,47u8,50u8,50u8,50u8,50u8,47u8,120u8,50u8,50u8,110u8];
 let h2=[2u8,104u8,50u8];
 for i in 0..codes.len{
 var a=tls_wire();var b=tls_wire();
 var e:[u8;64]@enclave=[5u8;64];let _=tls_client_init(inout a,inout x,inout e,d);
 if i!=0usize&&i!=10usize{let _=tls_set_alpn(inout a,inout x,h2[..],true,d);}
 wipe(inout y);a.phase=EXTENSIONS;b.phase=EXTENSIONS;a.suite=4865usize;b.suite=a.suite;
 x.send[48]=71u8;y.recv[48]=71u8;x.recv[48]=93u8;y.send[48]=93u8;
 var msg=[0u8;96];msg[0]=8u8;
 var n=3usize;
 if i==2usize{n=1usize;}
 if i==3usize{n=66usize;}
 if i==4usize{n=6usize;}
 if i==8usize{n=4usize;}
 let copies=if i==1usize{2usize}else{1usize};
 var size=copies*(n+6);
 if i==7usize{size=0usize;}
 if i==10usize{size=4usize;}
 for j in 0..copies{
 let p=6usize+j*(n+6);
 put(inout msg[..],p,16usize);put(inout msg[..],p+2,n+2);put(inout msg[..],p+4,n);
 move_bytes(inout msg[p+6..],h2[..]);
 if i==2usize||i==9usize{msg[p+6]=0u8;}
 if i==3usize{msg[p+6]=65u8;}
 if i==4usize{move_bytes(inout msg[p+9..],h2[..]);}
 if i==5usize{msg[p+5]=2u8;}
 if i==6usize{msg[p+7]=120u8;}
 }
 if i==10usize{put(inout msg[..],8usize,0usize);}
 put(inout msg[..],2usize,size+2);put(inout msg[..],4usize,size);
 if !seal(inout b,inout y,msg[..6+size],22u8,d)||!transfer(inout b,inout a){return 1i32;}
 match receive(inout a,inout x,false,d){TlsStep::Failed(_)=>{},_=>return 10i32+(i as i32)}
 if a.tx_end!=24usize||a.tx_record[0]!=23u8||!absent(a)||!wiped(a)||!transfer(inout a,inout b){return 30i32+(i as i32);}
 if record(inout b,inout y,d)!=21u8||b.end!=2usize||b.plain[0]!=2u8||b.plain[1]!=codes[i]{return 50i32+(i as i32);}
 }
 0i32
}
",
    );
}

#[test]
fn stack_and_sizes() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(r"import std.tls {TlsWireBuf,TlsSecrets,TlsStep,tls_set_alpn,tls_alpn_protocol,tls_client_step,tls_client_step_mtls,tls_client_step_spiffe,tls_client_step_mtls_spiffe,tls_server_step,tls_server_step_with_key,tls_server_step_mtls}
fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let k:Slice[u8]@enclave,let seed:[u8;32]@enclave,inout out:MutSlice[u8],let d:cap Declassify){
 var n=0usize;
 let _=tls_set_alpn(inout w,inout s,a,true,d);
 let _=tls_alpn_protocol(w,inout out,inout n);
 let _=tls_client_step(inout w,inout s,a,l,a,false,1u64,d);
 let _=tls_client_step_mtls(inout w,inout s,a,l,a,false,1u64,a,l,k,d);
 let _=tls_client_step_spiffe(inout w,inout s,a,l,a,a,1u8,1u64,d);
 let _=tls_client_step_mtls_spiffe(inout w,inout s,a,l,a,a,1u8,1u64,a,l,k,d);
 let _=tls_server_step(inout w,inout s,a,l,seed,d);
 let _=tls_server_step_with_key(inout w,inout s,a,l,k,d);
 let _=tls_server_step_mtls(inout w,inout s,a,l,k,a,l,1u64,d);
}");
    let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
    for name in [
        "TlsWireBuf",
        "TlsSecrets",
        "tls_set_alpn",
        "tls_alpn_protocol",
        "tls_client_step",
        "tls_client_step_mtls",
        "tls_client_step_spiffe",
        "tls_client_step_mtls_spiffe",
        "tls_server_step",
        "tls_server_step_with_key",
        "tls_server_step_mtls",
    ] {
        let ty = name.starts_with('T');
        let key = if ty {
            "\"layout\":{\"size\":"
        } else {
            "\"max_call_chain_bytes\":"
        };
        let value = report
            .split_once(&format!("\"name\":\"{name}\",\"module\":"))
            .unwrap()
            .1
            .split_once(key)
            .unwrap()
            .1
            .split([',', '}'])
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        eprintln!("{name} {value} bytes");
        if name == "TlsSecrets" {
            assert_eq!(value, 280);
        }
        if !ty {
            assert!((1..=65536).contains(&value), "{name} {value}");
        }
    }
}

// Independent SHA-256 vectors for client and server identity policies.
#[test]
fn policy_identity() {
    let vectors = [
        "4390fa40a1ad273763d9aecb650cd36d7640c543008cdcb03cca0f300945d3b0",
        "1bc182ed63ba8798bddb21b3927259b461a4c27a024928b531e8899aacde7faf",
        "09910fcf31347803a3a2830f3e3e54b3aa4ac4a7d03f2ae75fdffe7f0fa7b820",
        "14405a7af9890cf0723a3ea82482da9423b1ec33cb52662792d8ed1b407c6ac5",
        "23ce88f1e8c678ed5487d0ef437b131c3e37e538c2c547c90d6aac75ca28eb38",
        "3c5c1bbc1f7c358104ab1a46e5edecf9a8ce6650888603ba036178626778efad",
        "fa1269efe648e31afbee4af52efd473c93bc13c3c4b883bc47ea6be6ac8ebe46",
        "ff6233457282a53d0a84a4e49b86e88f904f94894740d9d389cba5b2e81478df",
    ];
    let mut body=r#"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 var w=tls_wire();let a=b"abc";let l=[1usize,2usize];let h=b"example.org";let path=b"/a";
 let zero=[0u8;32];
 let dns=PIN0;let spiffe=PIN1;let server=PIN2;let mutual=PIN3;
 var previous=[0u8;32];
 for i in 0..2{
 var e:[u8;64]@enclave=[9u8;64];
 let _=tls_client_init_pinned(inout w,inout x,inout e,a[..],l[..],h[..],false,i as u64,d);
 if !ct_eq(w.id_pin[..],dns[..])||ct_eq(w.pin[..],previous[..]){return 1i32;}
 previous=w.pin;
 }
 var f:[u8;64]@enclave=[8u8;64];
 let _=tls_client_init_spiffe_strict(inout w,inout x,inout f,a[..],l[..],h[..],path[..],2u8,9u64,d);
 if !ct_eq(w.id_pin[..],spiffe[..]){return 2i32;}
 var g:[u8;64]@enclave=[7u8;64];
 let _=tls_server_init_with_kind(inout w,inout y,inout g,TlsSignKeyKind::EcdsaP384,d);
 if !ct_eq(w.id_pin[..],server[..]){return 3i32;}
 var k:[u8;64]@enclave=[6u8;64];
 let _=tls_server_init_mtls_strict(inout w,inout y,inout k,TlsSignKeyKind::EcdsaP256,a[..],l[..],8u64,d);
 if !ct_eq(w.id_pin[..],mutual[..]){return 4i32;}
 let ip=PIN4;let mtls=PIN5;let spiffe_mtls=PIN6;let ed=PIN7;
 let addr=[127u8,0u8,0u8,1u8];
 var r:[u8;64]@enclave=[4u8;64];
 let _=tls_client_init_pinned(inout w,inout x,inout r,a[..],l[..],addr[..],true,8u64,d);
 if !ct_eq(w.id_pin[..],ip[..]){return 8i32;}
 var t:[u8;64]@enclave=[3u8;64];
 let _=tls_client_init_mtls(inout w,inout x,inout t,TlsSignKeyKind::EcdsaP256,a[..],l[..],h[..],false,8u64,d);
 if !ct_eq(w.id_pin[..],mtls[..]){return 9i32;}
 var u:[u8;64]@enclave=[2u8;64];
 let _=tls_client_init_mtls_spiffe_strict(inout w,inout x,inout u,TlsSignKeyKind::EcdsaP256,a[..],l[..],h[..],path[..],2u8,9u64,d);
 if !ct_eq(w.id_pin[..],spiffe_mtls[..]){return 10i32;}
 var v:[u8;64]@enclave=[1u8;64];
 let _=tls_server_init(inout w,inout y,inout v,d);
 if !ct_eq(w.id_pin[..],ed[..]){return 11i32;}
 var m:[u8;64]@enclave=[5u8;64];
 let _=tls_client_init(inout w,inout x,inout m,d);
 if !ct_eq(w.id_pin[..],zero[..]){return 5i32;}
 let _=tls_client_step(inout w,inout x,a[..],l[..],h[..],false,42u64,d);
 if !ct_eq(w.id_pin[..],dns[..]){return 6i32;}
 let _=tls_client_step(inout w,inout x,a[..],l[..],h[..],false,43u64,d);
 if w.phase!=FAILED||!ct_eq(w.id_pin[..],zero[..]){return 7i32;}
 0i32
}
"#.to_owned();
    for (i, hex) in vectors.iter().enumerate() {
        let bytes: Vec<_> = (0..64)
            .step_by(2)
            .map(|p| u8::from_str_radix(&hex[p..p + 2], 16).unwrap())
            .collect();
        body = body.replace(&format!("PIN{i}"), &fixtures::vector(&bytes));
    }
    internal(&body);
}

#[test]
fn alert_phases_and_limits() {
    internal(
        r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 var w=tls_wire();var peer=tls_wire();
 let codes=[47u8,50u8,51u8,109u8,110u8,120u8,10u8,0u8,80u8,120u8];
 for i in 0..codes.len{
 w.phase=HELLO;
 if i==9usize{w.tx_end=1usize;w.tx_record[0]=22u8;}
 let _=fail(inout w,inout x,TlsError::Protocol,codes[i],d);
 if i<6usize{
 let alert=[21u8,3u8,3u8,0u8,2u8,2u8,codes[i]];
 if w.tx_end!=7usize||!ct_eq(w.tx_record[..7],alert[..])||!tls_sent(inout w,7usize){return 1i32;}
 }else if w.tx_end!=0usize||w.tx_record[0]!=0u8{return 2i32;}
 }
 // CertificateEntry with an unsolicited extension, then a truncated vector.
 for i in 0..2{
 w.phase=CERT;peer.phase=CERT;w.suite=4865usize;peer.suite=w.suite;
 wipe(inout y);
 var cert=[11u8,0u8,0u8,14u8,0u8,0u8,0u8,10u8,0u8,0u8,1u8,9u8,0u8,4u8,0u8,16u8,0u8,0u8];
 if i==1usize{cert[13]=5u8;}
 if !seal(inout peer,inout y,cert[..],22u8,d)||!transfer(inout peer,inout w){return 3i32;}
 match receive(inout w,inout x,false,d){TlsStep::Failed(_)=>{},_=>return 4i32}
 let expected=if i==0usize{110u8}else{50u8};
 if !transfer(inout w,inout peer)||record(inout peer,inout y,d)!=21u8||peer.plain[0]!=2u8||peer.plain[1]!=expected{return 5i32;}
 tls_wire_wipe(inout peer);
 }
 // Exactly eight names, 128 encoded bytes and one 64-byte opaque name.
 var offer=[0u8;128];offer[0]=64u8;
 for i in 0..7{offer[65+i*9]=8u8;offer[66+i*9]=i as u8;}
 var e:[u8;64]@enclave=[1u8;64];
 let _=tls_client_init(inout w,inout x,inout e,d);
 match tls_set_alpn(inout w,inout x,offer[..],false,d){TlsStep::Continue=>{},_=>return 6i32}
 if w.alpn_offer_len!=128u8||!ct_eq(w.alpn_offer[..],offer[..]){return 7i32;}
 0i32
}
",
    );
}
