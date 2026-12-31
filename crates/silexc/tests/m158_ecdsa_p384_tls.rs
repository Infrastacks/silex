#![forbid(unsafe_code)]
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

fn stack(log: &str) -> usize {
    log.split_once("\"max_call_chain_bytes\":")
        .unwrap_or_else(|| panic!("{}", &log[..log.len().min(800)]))
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn hosted_stack() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    for (name, args) in [
        ("tls_server_step_with_key", "a,l,k"),
        ("tls_server_step_mtls", "a,l,k,a,l,1u64"),
        ("tls_client_step_mtls", "a,l,a,false,1u64,a,l,k"),
        ("tls_client_step_mtls_spiffe", "a,l,a,a,1u8,1u64,a,l,k"),
    ] {
        d.source(&format!("import std.tls {{TlsWireBuf,TlsSecrets,TlsStep,{name}}};
 fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let k:Slice[u8]@enclave,let d:cap Declassify)->TlsStep{{
 {name}(inout w,inout s,{args},d)
 }}"));
        // inspect reports one backend-independent IR estimate per function.
        let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
        let root = stack(
            report
                .split_once(&format!("\"name\":\"{name}\",\"module\":"))
                .unwrap()
                .1,
        );
        assert!((1..=262_144).contains(&root));
        for mode in ["--dev", "--release"] {
            d.run(
                &[
                    "build",
                    "m.sx",
                    mode,
                    "--no-cache",
                    "--emit=obj",
                    "--out",
                    "out",
                    "--max-stack-bytes=262144",
                ],
                "",
                None,
            );
            eprintln!("{mode} {name} IR {root} B");
        }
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

fn openssl(d: &wasi::Temp, args: &str) -> Vec<u8> {
    let o = Command::new("openssl")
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
fn cert(d: &wasi::Temp, name: &str, curve: &str, ext: &str) -> Vec<u8> {
    let issuer = "root";
    let alg = format!("ec -pkeyopt ec_paramgen_curve:{curve}");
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
        &format!("x509 -req -in req {ca} -sha384 -days 30 -extfile ext -out {name}.pem"),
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
    assert_eq!(&der[6..8], &[4, 48]);
    bytes(&der[8..56])
}
const CURVE: &str = "secp384r1";
const SPIFFE: &str = "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=URI:spiffe://example.org/ns/a/sa/svc1";
fn fixture(d: &wasi::Temp) -> String {
    let root = cert(d, "root", CURVE, CA);
    let server = cert(d, "server", CURVE, SERVER);
    let client = cert(d, "client", CURVE, CLIENT);
    format!(
        r#"let anchor={};let pins=[anchor.len];let host=b"example.org";let now={}u64;
 let server_chain={};let sl=[server_chain.len];var sk:[u8;48]@enclave={};
 let client_chain={};let cl=[client_chain.len];var ck:[u8;48]@enclave={};
 let kind=TlsSignKeyKind::EcdsaP384;"#,
        bytes(&root),
        now(),
        bytes(&server),
        key(d, "server"),
        bytes(&client),
        key(d, "client")
    )
}

const LIVE: &str = r#"
import std.tls {TlsSecrets,TlsWireBuf,TlsStep,TlsError,tls_client_init_mtls_spiffe_strict,tls_client_step_mtls_spiffe,tls_secrets,tls_secrets_drop,tls_wire,TlsSignKeyKind,tls_client_init_mtls,tls_server_init_mtls,tls_server_init_with_kind,tls_client_step_mtls,tls_server_step_mtls,tls_server_step_with_key,tls_sent,tls_feed,tls_write,tls_read,tls_close};
fn send(inout output:Stdout,let data:Slice[u8])->bool{
    var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}

fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
    FIXTURE
    var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];
    let role=match stdin_read(inout input,inout buf[..1]){Ok(x)=>x,Err(_)=>return 1i32};
    if role!=1usize{return 2i32;}
    let spiffe=buf[0]==3u8;let path=b"/ns/a/sa/svc1";
    let server=buf[0]==1u8||buf[0]==2u8;let mutual=buf[0]!=2u8;
    var w=tls_wire();
    var e:[u8;64]@enclave=[0u8;64];
    match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>return 10i32}
    if !mutual{let _=tls_server_init_with_kind(inout w,inout s,inout e,kind,d);}
    else if server{let _=tls_server_init_mtls(inout w,inout s,inout e,kind,anchor[..],pins[..],now,d);}
    else if spiffe{let _=tls_client_init_mtls_spiffe_strict(inout w,inout s,inout e,kind,anchor[..],pins[..],host[..],path[..],1u8,now,d);}
    else{let _=tls_client_init_mtls(inout w,inout s,inout e,kind,anchor[..],pins[..],host[..],false,now,d);}
    var connected=false;var done=false;var closing=false;
    for i in 0..100{
        if w.tx_end!=0usize{
            let n=w.tx_end;if !send(inout output,w.tx_record[..n])||!tls_sent(inout w,n){return 3i32;}continue;
        }
        if closing{secure_zero(inout sk[..]);secure_zero(inout ck[..]);return 0i32;}
        if done{
            match tls_close(inout w,inout s,d){TlsStep::NeedOutput=>{},_=>return 11i32}
            if !mutual{
                let saved=w.tx_record;
                match tls_server_step_with_key(inout w,inout s,server_chain[..],sl[..],sk[..32],d){
                    TlsStep::Failed(TlsError::State)=>{},_=>return 12i32}
                if w.tx_end!=24usize||w.tx_start!=0usize{return 13i32;}
                for j in 0..24{if saved[j]!=w.tx_record[j]{return 14i32;}}
            }
            closing=true;continue;
        }
        var step=TlsStep::Continue;
        if connected{step=tls_read(inout w,inout s,inout out[..],d);}
        else if !mutual{step=tls_server_step_with_key(inout w,inout s,server_chain[..],sl[..],sk[..],d);}
        else if server{step=tls_server_step_mtls(inout w,inout s,server_chain[..],sl[..],sk[..],anchor[..],pins[..],now,d);}
        else if spiffe{step=tls_client_step_mtls_spiffe(inout w,inout s,anchor[..],pins[..],host[..],path[..],1u8,now,client_chain[..],cl[..],ck[..],d);}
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
            TlsStep::Data(n)=>{let hello=b"Hello\n";let http=b"HTTP/1.0 200";
                let expected=if server{hello[..]}else{http[..]};
                if n<expected.len{return 9i32;}
                for j in 0..expected.len{if out[j]!=expected[j]{return 15i32;}}
                if server{let reply=b"OK\n";let _=tls_write(inout w,inout s,reply[..],d);}done=true;},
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
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn relay(d: &wasi::Temp, mut socket: TcpStream, role: u8) {
    let server = matches!(role, 1 | 2);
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
fn openssl_interop() {
    let d = wasi::temp();
    let version = String::from_utf8(openssl(&d, "version")).unwrap();
    assert!(
        version.starts_with("OpenSSL 3.")
            && version.split('.').nth(1).unwrap().parse::<u32>().unwrap() >= 5,
        "{version}"
    );
    d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
    d.source(&LIVE.replace("FIXTURE", &fixture(&d)));
    cert(&d, "uri", CURVE, SPIFFE);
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
        for suite in ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"] {
            // DNS client, mutual server, ordinary server, strict SPIFFE client.
            for role in 0..4 {
                eprintln!("{mode} {suite} role={role}");
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                let server = matches!(role, 1 | 2);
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
                    let leaf = if role == 3 { "uri" } else { "server" };
                    format!(
                        "s_server -naccept 1 -tls1_3 -accept {addr} -cert {leaf}.pem -key {leaf}.key -www -num_tickets 2 -Verify 1 -verify_return_error -CAfile root.pem"
                    )
                };
                let mut peer = Peer(
                    Command::new("openssl")
                        .current_dir(&d.0)
                        .args(args.split_whitespace())
                        .args([
                            "-quiet",
                            "-msg",
                            "-msgfile",
                            "trace",
                            "-ciphersuites",
                            suite,
                        ])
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
                drop(peer.0.stdin.take());
                assert!(peer.0.wait().unwrap().success());
                let trace = std::fs::read_to_string(d.0.join("trace")).unwrap();
                let hello = handshake(&trace, "ServerHello", server);
                let at = 39 + usize::from(hello[38]);
                assert_eq!(
                    &hello[at..at + 2],
                    &[
                        0x13,
                        if suite == "TLS_AES_128_GCM_SHA256" {
                            1
                        } else {
                            2
                        }
                    ]
                );
                check_signature(&handshake(&trace, "CertificateVerify", true));
            }
        }
    }
}

fn handshake(trace: &str, name: &str, incoming: bool) -> Vec<u8> {
    let mut lines = trace.lines();
    let direction = if incoming { "<<<" } else { ">>>" };
    lines
        .find(|l| l.starts_with(direction) && l.ends_with(name))
        .unwrap_or_else(|| panic!("missing {direction} {name}"));
    lines
        .take_while(|l| l.starts_with("    "))
        .flat_map(str::split_whitespace)
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn check_signature(msg: &[u8]) {
    let n = u8::try_from(msg.len() - 8).unwrap();
    assert!((8..=104).contains(&n));
    assert_eq!(&msg[..8], &[15, 0, 0, 4 + n, 5, 3, 0, n]);
    assert_eq!(&msg[8..10], &[0x30, n - 2]);
    let mut rest = &msg[10..];
    for _ in 0..2 {
        assert_eq!(rest[0], 2);
        let len = usize::from(rest[1]);
        assert!((1..=49).contains(&len));
        let value = &rest[2..2 + len];
        assert!(value[0] < 128 && (len < 49 || value[0] == 0));
        if value[0] == 0 {
            assert!(len > 1 && value[1] >= 128);
        }
        rest = &rest[2 + len..];
    }
    assert!(rest.is_empty());
}

#[test]
fn loopback_and_guards() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let setup = fixture(&d);
    let uri = cert(&d, "uri", CURVE, SPIFFE);
    let mismatch = cert(&d, "p256", "prime256v1", SERVER);
    let setup = format!(
        "{setup} let uri={};let uk:[u8;48]@enclave={};let mismatch={};",
        bytes(&uri),
        key(&d, "uri"),
        bytes(&mismatch)
    );
    let tls = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    d.source(&format!("{tls}\n{}", LOOPBACK.replace("FIXTURE", &setup)));
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
                "--max-stack-bytes=1572864",
            ],
            "",
            None,
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
        eprintln!("{mode} TlsSignKeyKind 1 B, TlsWireBuf 108416 B");
    }
}
const LOOPBACK: &str = r#"
fn main(sink root:RootCap)->i32{
    if size_of[TlsSignKeyKind]()!=1usize||size_of[TlsWireBuf]()!=108416usize{return 1i32;}
    let d=cap_declassify(root);
    var x:TlsSecrets@enclave=tls_secrets();
    var y:TlsSecrets@enclave=tls_secrets();
    let rc=matrix(inout x,inout y,d);
    tls_secrets_drop(sink x);
    tls_secrets_drop(sink y);
    rc
}

fn state_error(copy step:TlsStep)->bool{
    match step{TlsStep::Failed(TlsError::State)=>true,_=>false}
}

fn wiped(let s:TlsSecrets@enclave,let d:cap Declassify)->bool{
    declassify(s.send_seq[0]==0u64&&s.recv_seq[0]==0u64,d)&&
    ct_is_zero_enclave(s.scalar[..],d)&&ct_is_zero_enclave(s.master[..],d)&&
    ct_is_zero_enclave(s.send[..],d)&&ct_is_zero_enclave(s.recv[..],d)
}

fn guards(inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify)->i32{
    let kind=TlsSignKeyKind::EcdsaP384;
    let k:[u8;49]@enclave=[8u8;49];
    let old:[u8;32]@enclave=[7u8;32];
    let h=b"example.org";let path=b"/ns/a/sa/svc1";
    var w=tls_wire();
    // Fresh, client, mutual server, closed, failed, legacy fixed-width API.
    for i in 0..6{
        var e:[u8;64]@enclave=[9u8;64];
        if i==1usize{let _=tls_client_init(inout w,inout s,inout e,d);}
        else if i==2usize{let _=tls_server_init_mtls(inout w,inout s,inout e,kind,a,l,1u64,d);}
        else if i>=3usize{let _=tls_server_init_with_kind(inout w,inout s,inout e,kind,d);}
        if i!=0usize&&w.phase!=START{return 2i32;}
        if i==3usize{w.phase=CLOSED;}
        if i==4usize{w.phase=FAILED;}
        s.scalar[0]=1u8;s.master[47]=1u8;s.send[91]=1u8;s.recv[91]=1u8;
        s.send_seq[0]=3u64;s.recv_seq[0]=4u64;
        let width=if i<=1usize{32usize}else{48usize};
        let step=if i==5usize{tls_server_step(inout w,inout s,a,l,old,d)}
        else{tls_server_step_with_key(inout w,inout s,a,l,k[..width],d)};
        if !state_error(step)||w.phase!=FAILED||w.tx_end!=0usize||!wiped(s,d){return 3i32+(i as i32);}
    }
    for i in 0..3{
        let sign=if i==0usize{kind}else if i==1usize{TlsSignKeyKind::EcdsaP256}else{TlsSignKeyKind::Ed25519};
        let widths=if i==0usize{[32usize,47usize,49usize]}else{[48usize,31usize,33usize]};
        for role in 0..4{
            for j in 0..3{
                var e:[u8;64]@enclave=[7u8;64];
                let start=if role==0usize{tls_server_init_with_kind(inout w,inout s,inout e,sign,d)}
                else if role==1usize{tls_server_init_mtls(inout w,inout s,inout e,sign,a,l,1u64,d)}
                else if role==2usize{tls_client_init_mtls(inout w,inout s,inout e,sign,a,l,h[..],false,1u64,d)}
                else{tls_client_init_mtls_spiffe_strict(inout w,inout s,inout e,sign,a,l,h[..],path[..],1u8,1u64,d)};
                match start{TlsStep::Continue=>{},_=>return 10i32}
                if w.phase!=START||wiped(s,d){return 11i32;}
                let n=widths[j];
                let step=if role==0usize{tls_server_step_with_key(inout w,inout s,a,l,k[..n],d)}
                else if role==1usize{tls_server_step_mtls(inout w,inout s,a,l,k[..n],a,l,1u64,d)}
                else if role==2usize{tls_client_step_mtls(inout w,inout s,a,l,h[..],false,1u64,a,l,k[..n],d)}
                else{tls_client_step_mtls_spiffe(inout w,inout s,a,l,h[..],path[..],1u8,1u64,a,l,k[..n],d)};
                if !state_error(step)||w.phase!=FAILED||w.tx_end!=0usize||!wiped(s,d){return 12i32+(role as i32);}
            }
        }
    }
    0i32
}

fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
    let n=a.tx_end;
    tls_feed(inout b,a.tx_record[..n])==n&&tls_sent(inout a,n)
}

// Check the decoded handshake after the receiving peer authenticated the record.
fn cv(let w:TlsWireBuf)->bool{
    let n=word(w.msg[..],6usize);
    w.msg[0]==15u8&&triple(w.msg[..],1usize)==4usize+n&&word(w.msg[..],4usize)==1283usize&&
    n>=8usize&&n<=104usize&&w.msg[8]==48u8&&(w.msg[9] as usize)+2usize==n
}

// Replace only the P-384 offer in extension 13. Keep extension 50 intact.
fn omit(inout b:MutSlice[u8])->bool{
    var i=0usize;
    while i+16usize<=b.len{
        if b[i]==0u8&&b[i+1]==13u8&&b[i+3]==12u8&&b[i+5]==10u8&&b[i+10]==5u8&&b[i+11]==3u8{
            b[i+10]=6u8;return true;
        }
        i=i+1usize;
    }
    false
}

fn matrix(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
    FIXTURE
    let rc=guards(inout x,anchor[..],pins[..],d);
    if rc!=0i32{return rc;}
    let path=b"/ns/a/sa/svc1";
    let wrong_key:[u8;32]@enclave=[8u8;32];
    // DNS, URI-only SPIFFE, missing offer, missing request scheme, mismatched leaf.
    for i in 0..5{
        let spiffe=i==1usize;
        let leaf=if spiffe{uri[..]}else if i==4usize{mismatch[..]}else{server_chain[..]};
        let lengths=[leaf.len];
        let key:[u8;48]@enclave=if spiffe{uk}else{sk};
        var a=tls_wire();var b=tls_wire();
        var e:[u8;64]@enclave=[3u8;64];
        let start=if spiffe{tls_client_init_mtls_spiffe_strict(inout a,inout x,inout e,kind,anchor[..],pins[..],host[..],path[..],1u8,now,d)}
        else{tls_client_init_mtls(inout a,inout x,inout e,kind,anchor[..],pins[..],host[..],false,now,d)};
        match start{TlsStep::Continue=>{},_=>return 20i32}
        e=[7u8;64];
        match tls_server_init_mtls(inout b,inout y,inout e,kind,anchor[..],pins[..],now,d){
            TlsStep::Continue=>{},_=>return 21i32}
        var server_cv=false;var client_cv=false;var empty=false;var done=false;
        for j in 0..100{
            let before=a.phase;
            let cs=if spiffe{tls_client_step_mtls_spiffe(inout a,inout x,anchor[..],pins[..],host[..],path[..],1u8,now,client_chain[..],cl[..],ck[..],d)}
            else{tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],ck[..],d)};
            match cs{
                TlsStep::Failed(TlsError::Authentication)=>{
                    if i!=4usize||before!=SIGNATURE||a.phase!=FAILED||!server_cv{return 22i32;}
                    done=true;break;
                },
                TlsStep::Failed(_)=>return 23i32,
                TlsStep::NeedOutput=>{
                    if i==2usize&&!omit(inout a.tx_record[..a.tx_end]){return 24i32;}
                    if !transfer(inout a,inout b){return 25i32;}
                },_=>{}}
            if before==SIGNATURE&&a.phase==FINISH&&!cv(a){return 26i32;}
            if before==CLIENT_CERT&&a.phase==CLIENT_FINISH{
                empty=a.msg[0]==11u8&&triple(a.msg[..],1usize)==4usize&&a.msg[4]==0u8&&triple(a.msg[..],5usize)==0usize;
            }
            let prior=b.phase;
            // Seal the modified request with matching transcript and traffic keys.
            if i==3usize&&prior==REQUEST&&b.tx_end==0usize{
                let n=signature_extensions(inout b.msg[7..]);
                header(inout b,13u8,7usize+n);b.msg[4]=0u8;put(inout b.msg[..],5usize,n);
                if !omit(inout b.msg[7..7+n]){return 27i32;}
                remember(inout b);
                if !send_fragment(inout b,inout y,d){return 28i32;}
                continue;
            }
            let ss=tls_server_step_mtls(inout b,inout y,leaf,lengths[..],key[..],anchor[..],pins[..],now,d);
            match ss{
                TlsStep::Failed(TlsError::Authentication)=>{
                    if i!=2usize||b.phase!=FAILED||b.tx_end!=0usize||server_cv{return 29i32;}
                    done=true;break;
                },
                TlsStep::Failed(TlsError::CertificateRequired)=>{
                    if i!=3usize||!empty||client_cv||b.phase!=FAILED{return 30i32;}
                    done=true;break;
                },
                TlsStep::Failed(_)=>return 31i32,
                TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 32i32;}},_=>{}}
            if prior==SIGNATURE&&b.phase==FINISH{server_cv=cv(b);}
            if prior==CLIENT_SIGNATURE&&b.phase==CLIENT_FINISH{client_cv=cv(b);}
            if a.phase==OPEN&&b.phase==OPEN{
                if i>1usize||!server_cv||!client_cv||!b.client_verified{return 33i32;}
                match tls_close(inout b,inout y,d){TlsStep::NeedOutput=>{},_=>return 34i32}
                let saved=b.tx_record;
                let poll=tls_server_step_with_key(inout b,inout y,leaf,lengths[..],wrong_key[..],d);
                if !state_error(poll)||b.phase!=OPEN||b.tx_end!=24usize||!ct_eq(saved[..24],b.tx_record[..24])||wiped(y,d){return 35i32;}
                let poll_mtls=tls_server_step_mtls(inout b,inout y,leaf,lengths[..],wrong_key[..],anchor[..],pins[..],now,d);
                if !state_error(poll_mtls)||b.phase!=OPEN||b.tx_end!=24usize||!ct_eq(saved[..24],b.tx_record[..24])||wiped(y,d){return 39i32;}
                match tls_close(inout a,inout x,d){TlsStep::NeedOutput=>{},_=>return 40i32}
                let csaved=a.tx_record;
                let cp1=tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],wrong_key[..],d);
                if !state_error(cp1)||a.phase!=OPEN||a.tx_end!=24usize||!ct_eq(csaved[..24],a.tx_record[..24])||wiped(x,d){return 41i32;}
                let cp2=tls_client_step_mtls_spiffe(inout a,inout x,anchor[..],pins[..],host[..],path[..],1u8,now,client_chain[..],cl[..],wrong_key[..],d);
                if !state_error(cp2)||a.phase!=OPEN||a.tx_end!=24usize||!ct_eq(csaved[..24],a.tx_record[..24])||wiped(x,d){return 42i32;}
                if !transfer(inout b,inout a){return 36i32;}
                var buf=[0u8;32];
                match tls_read(inout a,inout x,inout buf[..],d){TlsStep::Closed=>{},_=>return 37i32}
                if !transfer(inout a,inout b){return 43i32;}
                match tls_read(inout b,inout y,inout buf[..],d){TlsStep::Closed=>{},_=>return 44i32}
                done=true;break;
            }
        }
        if !done{return 38i32;}
    }
    0i32
}
"#;
