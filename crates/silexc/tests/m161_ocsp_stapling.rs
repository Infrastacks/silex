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
fn stack_and_sizes() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(r"import std.tls {TlsWireBuf,TlsSecrets,TlsStep,TlsSignKeyKind,tls_client_request_ocsp_staple,tls_server_step_with_ocsp,tls_server_step_mtls_with_ocsp,tls_server_ocsp_verified,tls_client_step,tls_client_step_mtls,tls_client_step_spiffe,tls_client_step_mtls_spiffe,tls_server_step,tls_server_step_with_key,tls_server_step_mtls}
fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let k:Slice[u8]@enclave,let seed:[u8;32]@enclave,let d:cap Declassify){
 let _=tls_client_request_ocsp_staple(inout w,inout s,true,d);
 let _=tls_server_step_with_ocsp(inout w,inout s,a,l,k,a,d);
 let _=tls_server_step_mtls_with_ocsp(inout w,inout s,a,l,k,a,a,l,1u64,d);
 let _=tls_server_ocsp_verified(w);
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
        "TlsSignKeyKind",
        "tls_client_request_ocsp_staple",
        "tls_server_step_with_ocsp",
        "tls_server_step_mtls_with_ocsp",
        "tls_server_ocsp_verified",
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
        if name == "TlsWireBuf" {
            assert!(value <= 109_056);
        }
        if name == "TlsSignKeyKind" {
            assert_eq!(value, 1);
        }
        if !ty {
            assert!((1..65536).contains(&value), "{name} {value}");
        }
    }
}

include!("common/staple_cases.rs");
const LIVE: &str = r#"
import std.tls {TlsSecrets,TlsWireBuf,TlsStep,tls_secrets,tls_secrets_drop,tls_wire,tls_client_init,tls_server_init,tls_client_step,tls_sent,tls_feed,tls_write,tls_read,tls_close,tls_server_init_mtls,TlsSignKeyKind,tls_client_request_ocsp_staple,tls_server_ocsp_verified,tls_server_step_with_ocsp,tls_server_step_mtls_with_ocsp};
fn send(inout output:Stdout,let data:Slice[u8])->bool{
 var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}
fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
 FIXTURE
 var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];
 let role=match stdin_read(inout input,inout buf[..1]){Ok(x)=>x,Err(_)=>return 1i32};
 if role!=1usize{return 2i32;}
 let server=buf[0]==1u8||buf[0]==2u8;let mutual=buf[0]==2u8;let deep=buf[0]==3u8;
 var w=tls_wire();
 var e:[u8;64]@enclave=[0u8;64];
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>return 10i32}
 if mutual{let _=tls_server_init_mtls(inout w,inout s,inout e,TlsSignKeyKind::Ed25519,anchor[..],pins[..],now,d);}
 else if server{let _=tls_server_init(inout w,inout s,inout e,d);}
 else{
 let _=tls_client_init(inout w,inout s,inout e,d);
 match tls_client_request_ocsp_staple(inout w,inout s,true,d){TlsStep::Continue=>{},_=>return 11i32}
 }
 var connected=false;var done=false;var closing=false;
 for i in 0..100{
 if w.tx_end!=0usize{
 let n=w.tx_end;if !send(inout output,w.tx_record[..n])||!tls_sent(inout w,n){return 3i32;}continue;
 }
 if closing{secure_zero(inout seed[..]);return 0i32;}
 if done{let _=tls_close(inout w,inout s,d);if tls_server_ocsp_verified(w){return 14i32;}closing=true;continue;}
 var step=TlsStep::Continue;
 if connected{step=tls_read(inout w,inout s,inout out[..],d);}
 else if mutual{step=tls_server_step_mtls_with_ocsp(inout w,inout s,chain[..],lens[..],seed[..],good[..],anchor[..],pins[..],now,d);}
 else if server{step=tls_server_step_with_ocsp(inout w,inout s,chain[..],lens[..],seed[..],good[..],d);}
 else if deep{step=tls_client_step(inout w,inout s,root_ca[..],roots[..],host[..],false,now,d);}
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
 TlsStep::Failed(_)=>return 12i32,
 TlsStep::Connected=>{
 if tls_server_ocsp_verified(w)==server{return 13i32;}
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
            // `s_server -www` closes the socket right after sending the HTTP reply,
            // so forwarding the client's trailing `close_notify` may hit EPIPE/ECONNRESET.
            if let Err(err) = socket.write_all(&buf[..end]) {
                assert!(
                    matches!(
                        err.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ),
                    "role {role} socket write: {err}"
                );
            }
        }
    }
    let status = worker.0.wait().unwrap();
    assert!(status.success(), "role {role} worker {status}");
}

#[test]
fn openssl_interop() {
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
    d.source(&LIVE.replace("FIXTURE", &fixture(&d, false)));
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        for role in 0..4 {
            let server = role == 1 || role == 2;
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let args = if server {
                let client = if role == 2 {
                    "-cert leaf.pem -key leaf.key"
                } else {
                    ""
                };
                format!(
                    "s_client -connect {addr} -status -partial_chain -CAfile ca.pem -verify_return_error -servername example.org {client}"
                )
            } else {
                let chain = if role == 3 { "-cert_chain ca.pem" } else { "" };
                format!(
                    "s_server -quiet -accept {addr} -cert leaf.pem -key leaf.key -www -status_file good.der {chain}"
                )
            };
            let mut peer = Peer(
                Command::new(openssl_bin())
                    .current_dir(&d.0)
                    .args(args.split_whitespace())
                    .args(["-tls1_3", "-groups", "X25519"])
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
            if server {
                let mut response = String::new();
                peer.0
                    .stdout
                    .as_mut()
                    .unwrap()
                    .read_to_string(&mut response)
                    .unwrap();
                assert!(
                    response.contains("OCSP Response Status: successful")
                        && response.contains("Cert Status: good")
                        && response.contains("OK\n"),
                    "{response}"
                );
            }
        }
    }
}

// Compile private test peers with the unmodified module to check decrypted alerts.
fn internal(body: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let tls = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    let body = if body.contains("FIXTURE") {
        body.replace("FIXTURE", &fixture(&d, true))
    } else {
        body.to_owned()
    };
    d.source(&format!("{tls}\n{PEERS}\n{body}"));
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
#[test]
fn mutual_handshake_and_reuse() {
    internal(MUTUAL_HANDSHAKE_AND_REUSE);
}

#[test]
fn encrypted_wire_alerts() {
    internal(ENCRYPTED_WIRE_ALERTS);
}

#[test]
fn hello_and_configuration() {
    internal(
        r#"
fn state(let step:TlsStep)->bool{match step{TlsStep::Failed(TlsError::State)=>true,_=>false}}
fn append(inout w:TlsWireBuf,copy offset:usize,let body:Slice[u8]){
 let p=w.tx_end;let end=p+4+body.len;
 put(inout w.tx_record[..],p,5usize);put(inout w.tx_record[..],p+2,body.len);
 move_bytes(inout w.tx_record[p+4..],body);
 put(inout w.tx_record[..],offset,end-offset-2);
 put(inout w.tx_record[..],7usize,end-9);
 put(inout w.tx_record[..],3usize,end-5);w.tx_end=end;
}
fn plain_alert(let w:TlsWireBuf,copy code:u8)->bool{
 let expected=[21u8,3u8,3u8,0u8,2u8,2u8,code];
 w.phase==FAILED&&w.tx_start==0usize&&w.tx_end==7usize&&ct_eq(w.tx_record[..7],expected[..])
}
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let chain=[1u8,2u8];let lens=[1usize,1usize];let host=b"example.org";
 var seed:[u8;32]@enclave=[3u8;32];let big=[9u8;4097];
 var a=tls_wire();var b=tls_wire();
 // Duplicate, short, wrong type, oversized list, short id, empty id,
 // id overrun, bad extensions length, restricted ids, restricted extensions,
 // empty request, unsolicited ServerHello, requested ServerHello.
 let codes=[47u8,50u8,50u8,50u8,50u8,50u8,50u8,50u8,0u8,0u8,0u8,110u8,47u8];
 for i in 0..codes.len{
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);let _=tls_server_init(inout b,inout y,inout f,d);
 if !state(tls_client_request_ocsp_staple(inout b,inout y,true,d))||b.ocsp_requested||b.ocsp_required||b.phase!=START||declassify(y.scalar[0],d)!=7u8{return 1i32;}
 if !state(tls_server_step_with_ocsp(inout b,inout y,chain[..],lens[..],seed[..],big[..],d))||b.phase!=START{return 2i32;}
 if !state(tls_server_step_mtls_with_ocsp(inout b,inout y,chain[..],lens[..],seed[..],big[..],chain[..],lens[..],1u64,d))||b.phase!=START{return 3i32;}
 a.used=1usize;
 if !state(tls_client_request_ocsp_staple(inout a,inout x,true,d))||a.used!=1usize||a.ocsp_requested||a.ocsp_required{return 4i32;}
 a.used=0usize;a.tx_end=1usize;
 if !state(tls_client_request_ocsp_staple(inout a,inout x,true,d))||a.tx_end!=1usize||a.ocsp_requested||a.ocsp_required{return 5i32;}
 a.tx_end=0usize;
 if i==0usize||i==10usize||i==12usize{
 match tls_client_request_ocsp_staple(inout a,inout x,true,d){TlsStep::Continue=>{},_=>return 6i32}
 if !state(tls_client_request_ocsp_staple(inout a,inout x,false,d))||!a.ocsp_required||!a.ocsp_requested{return 7i32;}
 }
 let _=tls_client_step(inout a,inout x,chain[..],lens[..],host[..],false,1u64,d);
 var body=[1u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8];var n=5usize;
 if i==1usize{n=4usize;}
 if i==2usize{body[0]=2u8;}
 if i==3usize{body[2]=1u8;}
 if i==4usize{body[2]=1u8;n=6usize;}
 if i==5usize{body[2]=2u8;n=7usize;}
 if i==6usize{body[2]=3u8;body[4]=2u8;n=8usize;}
 if i==7usize{body[4]=1u8;}
 if i==8usize{body[2]=3u8;body[4]=1u8;body[5]=3u8;n=8usize;}
 if i==9usize{body[4]=2u8;body[5]=48u8;n=7usize;}
 if i<10usize{append(inout a,54usize,body[..n]);}
 if !transfer(inout a,inout b){return 8i32;}
 if !state(tls_client_request_ocsp_staple(inout a,inout x,true,d))||a.phase!=HELLO||declassify(x.scalar[0],d)!=5u8{return 9i32;}
 let step=tls_server_step_with_ocsp(inout b,inout y,chain[..],lens[..],seed[..],big[..4096],d);
 if i<8usize{
 match step{TlsStep::Failed(_)=>{},_=>return 20i32+(i as i32)}
 if !plain_alert(b,codes[i]){return 40i32+(i as i32);}
 if !tls_sent(inout b,7usize){return 15i32;}
 }else if i<=10usize{
 if b.phase!=SERVER_HELLO||b.peer_ocsp_requested!=(i==10usize){return 60i32+(i as i32);}
 if !make_chain_with_ocsp(inout b,chain[..],lens[..],big[..4096]){return 10i32;}
 let extra=if i==10usize{4104usize}else{0usize};
 if b.have!=20usize+extra||word(b.msg[..],12usize)!=extra||word(b.msg[..],18usize+extra)!=0usize{return 11i32;}
 if !make_chain_with_ocsp(inout a,chain[..],lens[..],big[..4096])||a.have!=20usize{return 12i32;}
 }else{
 let _=tls_server_step(inout b,inout y,chain[..],lens[..],seed,d);
 if b.phase!=EXCHANGE{return 13i32;}
 append(inout b,47usize,body[..0]);
 if !transfer(inout b,inout a){return 14i32;}
 let _=tls_client_step(inout a,inout x,chain[..],lens[..],host[..],false,1u64,d);
 if !plain_alert(a,codes[i]){return 80i32+(i as i32);}
 if !tls_sent(inout a,7usize){return 16i32;}
 }
 }
 secure_zero(inout seed[..]);0i32
}
"#,
    );
}
