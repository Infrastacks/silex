#![forbid(unsafe_code)]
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

use std::{collections::BTreeMap, process::Command};
#[test]
fn stack_limits() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let chain = "let a:Slice[u8],let l:Slice[usize]";
    let wire = "inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify";
    for (name, params, ret, args, limit) in [
        (
            "x509_valid_trust_domain",
            "let a:Slice[u8]".into(),
            "bool",
            "a",
            2048,
        ),
        (
            "x509_verify_chain_server_spiffe",
            chain.into(),
            "Result[X509LeafKey,X509Error]",
            "a,l,a,l,a,a,1u64",
            48128,
        ),
        (
            "x509_verify_step_server_spiffe",
            format!("inout v:X509ChainVerifier,{chain}"),
            "X509Step",
            "inout v,a,l,a,l,a,a,1u64",
            48128,
        ),
        (
            "tls_client_init_spiffe_strict",
            format!("inout e:[u8;64]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,inout e,a,l,a,a,1u8,1u64,d",
            65536,
        ),
        (
            "tls_client_init_mtls_spiffe_strict",
            format!("inout e:[u8;64]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,inout e,TlsSignKeyKind::Ed25519,a,l,a,a,1u8,1u64,d",
            65536,
        ),
        (
            "tls_client_step_spiffe",
            wire.into(),
            "TlsStep",
            "inout w,inout s,a,l,a,a,1u8,1u64,d",
            262_144,
        ),
        (
            "tls_client_step_mtls_spiffe",
            format!("let k:Slice[u8]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,a,l,a,a,1u8,1u64,a,l,k,d",
            262_144,
        ),
    ] {
        let x = name.starts_with("x509");
        let imports = if x {
            "std.crypto.x509 {X509ChainVerifier,X509Step,X509LeafKey,X509Error"
        } else {
            "std.tls {TlsSecrets,TlsWireBuf,TlsStep,TlsSignKeyKind"
        };
        d.source(&format!(
            "import {imports},{name}}}; fn probe({params})->{ret}{{{name}({args})}}"
        ));
        for (mode, target) in [
            ("--dev", ""),
            ("--release", ""),
            ("--release", "x86_64-unknown-none-elf"),
        ] {
            if !x && !target.is_empty() {
                continue;
            }
            if !target.is_empty() {
                let body = match ret {
                    "bool" => format!("{name}(a)"),
                    "X509Step" => format!(
                        "var v=x509_verify_init();match {name}({args}){{X509Step::Verified(_)=>true,_=>false}}"
                    ),
                    _ => format!("match {name}({args}){{Ok(_)=>true,_=>false}}"),
                };
                d.source(&format!("import {imports},x509_verify_init,{name}}}; export \"C\" fn probe({chain})->bool{{{body}}}"));
            }
            let mut args = vec![
                "inspect",
                "m.sx",
                "--json",
                "--no-cache",
                "--max-stack-bytes=262144",
            ];
            if !target.is_empty() {
                args.push("--freestanding");
            }
            let report = d.run(&args, target, None);
            let measured = stack(
                report
                    .split_once(&format!("\"name\":\"{name}\",\"module\":"))
                    .expect("root")
                    .1,
            );
            eprintln!("{name} {mode} {target} IR {measured}");
            assert!((1..=limit).contains(&measured));
            let mut build = vec!["build", "m.sx", mode, "--no-cache", "--emit=obj"];
            let budget = format!("--max-stack-bytes={limit}");
            if target.is_empty() {
                build.push(&budget);
                d.run(&build, target, None);
            } else {
                // The ELF budget includes the exported wrapper and measured machine frames.
                let mut required = stack(
                    report
                        .split_once("\"name\":\"probe\",\"module\":")
                        .unwrap()
                        .1,
                );
                loop {
                    assert!(required <= limit, "{name} needs {required} bytes");
                    let result = Command::new(env!("CARGO_BIN_EXE_silexc"))
                        .current_dir(&d.0)
                        .args(&build)
                        .args([
                            "--freestanding",
                            "--target",
                            target,
                            "--diag=json",
                            &format!("--max-stack-bytes={required}"),
                        ])
                        .output()
                        .unwrap();
                    if result.status.success() {
                        break;
                    }
                    let log = String::from_utf8([result.stdout, result.stderr].concat()).unwrap();
                    assert!(log.contains("E0606_STACK_BUDGET_EXCEEDED"), "{log}");
                    let next = log
                        .split_once(" requires ")
                        .unwrap()
                        .1
                        .split_whitespace()
                        .next()
                        .unwrap()
                        .parse()
                        .unwrap();
                    assert!(next > required);
                    required = next;
                }
                eprintln!("{name} ELF combined budget {required}");
                let frames = stack_sizes(&std::fs::read(d.0.join("m.o")).unwrap());
                eprintln!(
                    "{name} ELF {:?} max {:?}",
                    frames
                        .iter()
                        .filter(|(n, _)| n.contains(name) || n.contains("probe"))
                        .collect::<Vec<_>>(),
                    frames.values().max()
                );
                assert!(
                    frames.contains_key("probe") && frames.values().all(|&v| v <= limit as u64)
                );
            }
        }
    }
}
/// The frames that `clang` wrote to `.stack_sizes` of an x86-64 ELF object.
/// This decoder does not use the one in the compiler.
fn stack_sizes(elf: &[u8]) -> BTreeMap<String, u64> {
    let get = |at: usize, len: usize| {
        let bytes = elf[at..at + len].iter().rev();
        let n = bytes.fold(0u64, |n, b| n << 8 | u64::from(*b));
        usize::try_from(n).unwrap()
    };
    assert_eq!(elf[..6], *b"\x7fELF\x02\x01");
    assert_eq!((get(18, 2), get(58, 2)), (62, 64));
    let headers = (0..get(60, 2)).map(|i| get(40, 8) + 64 * i);
    let headers: Vec<_> = headers.collect();
    let string = |table: usize, at: usize| {
        let text = &elf[get(headers[table] + 24, 8) + at..];
        let end = text.iter().position(|b| *b == 0).unwrap();
        String::from_utf8(text[..end].to_vec()).unwrap()
    };
    // The type, section and value of a symbol, and its name.
    let symbol = |table: usize, i: usize| {
        let at = get(headers[table] + 24, 8) + 24 * i;
        let place = (get(at + 4, 1) & 15, get(at + 6, 2), get(at + 8, 8));
        (place, string(get(headers[table] + 40, 4), get(at, 4)))
    };
    let mut out = BTreeMap::new();
    for &rela in headers.iter().filter(|h| get(**h + 4, 4) == 4) {
        let target = headers[get(rela + 44, 4)];
        if string(get(62, 2), get(target, 4)) != ".stack_sizes" {
            continue;
        }
        let table = get(rela + 40, 4);
        let symbols = get(headers[table] + 32, 8) / 24;
        let relocations = get(rela + 24, 8);
        for i in 0..get(rela + 32, 8) / 24 {
            let at = relocations + 24 * i;
            // `R_X86_64_64` against a function or its section.
            assert_eq!(get(at + 8, 4), 1);
            let ((_, section, value), _) = symbol(table, get(at + 12, 4));
            let place = (2, section, value + get(at + 16, 8));
            let mut names = (0..symbols).map(|i| symbol(table, i));
            let (_, name) = names.find(|s| s.0 == place).unwrap();
            let record = get(target + 24, 8) + get(at, 8) + 8;
            let mut size = 0;
            for (i, byte) in elf[record..].iter().enumerate() {
                size |= u64::from(byte & 127) << (7 * i);
                if byte & 128 == 0 {
                    break;
                }
            }
            assert!(out.insert(name, size).is_none());
        }
    }
    out
}
include!("common/spiffe.rs");
fn run_both(d: &wasi::Temp) {
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--no-cache",
                "--out",
                "out",
                "--max-stack-bytes=1572864",
            ],
            "",
            None,
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}

#[test]
fn chain_policy() {
    let d = wasi::temp();
    let root = cert(&d, "root", "root", CA);
    let inter = cert(&d, "inter", "root", CA);
    let impostor = cert(&d, "impostor", "impostor", CA);
    let leaf = cert(
        &d,
        "leaf",
        "inter",
        &format!("{LEAF},DNS:example.org,IP:127.0.0.1"),
    );
    let direct = cert(&d, "direct", "root", LEAF);
    let other = cert(&d, "other", "other", CA);
    let mut cases = String::new();
    let mut id = 20;
    let mut check = |b: &[u8], a: &[u8], domain: &str, path: &str, want: &str| {
        writeln!(cases,"let b{id}={};let a{id}={};let d{id}=b\"{domain}\";let p{id}=b\"{path}\";let bl{id}=[b{id}.len];let al{id}=[a{id}.len];
 match x509_verify_chain_server_spiffe(b{id}[..],bl{id}[..],a{id}[..],al{id}[..],d{id}[..],p{id}[..],now){{{want}=>{{}},_=>return {id}i32}}",bytes(b),bytes(a)).unwrap();
        id += 1;
    };
    let domain = "example.org";
    let path = "/ns/a/sa/svc1";
    let identity = "Err(X509Error::Identity)";
    for bad in [
        "svc1",
        "/",
        "/a//b",
        "/a/..",
        "/a/.",
        "/a?b",
        "/a#b",
        ":80/a",
        "/ns/a/sa/svc2",
    ] {
        check(&direct, &root, domain, bad, identity);
    }
    for bad in ["", "UPPER", "example.org:80"] {
        check(&direct, &root, bad, "", identity);
    }
    for (i, ext) in [
        LEAF.replace("extendedKeyUsage=serverAuth\n", ""),
        LEAF.replace("serverAuth", "clientAuth"),
        LEAF.replace("serverAuth", "serverAuth,anyExtendedKeyUsage"),
        LEAF.replace("CA:false", "critical,CA:true"),
        LEAF.replace("digitalSignature", "keyEncipherment"),
        LEAF.replace("keyUsage=digitalSignature\n", ""),
        LEAF.replace("digitalSignature", "digitalSignature,cRLSign"),
        LEAF.replace("digitalSignature", "digitalSignature,keyCertSign"),
        LEAF.replace("URI:spiffe://example.org/ns/a/sa/svc1", "DNS:example.org"),
        LEAF.replace("URI:spiffe://example.org/ns/a/sa/svc1", "IP:127.0.0.1"),
        format!("{LEAF},URI:spiffe://example.org/other"),
        LEAF.replace("example.org", "other.org"),
        LEAF.replace("spiffe:", "https:"),
    ]
    .iter()
    .enumerate()
    {
        check(
            &cert(&d, &format!("bad{i}"), "root", ext),
            &root,
            domain,
            "",
            if i < 8 {
                "Err(X509Error::Usage)"
            } else {
                identity
            },
        );
    }
    for name in ["expired", "future"] {
        check(
            &cert(&d, name, "root", LEAF),
            &root,
            domain,
            path,
            "Err(X509Error::Time)",
        );
    }
    for (name, ext) in [
        ("v1", ""),
        ("nosign", "basicConstraints=critical,CA:true"),
        ("noca", "keyUsage=keyCertSign"),
        ("bare", LEAF),
    ] {
        let a = cert(&d, name, name, ext);
        check(
            &cert(&d, "child", name, LEAF),
            &a,
            domain,
            path,
            "Err(X509Error::Untrusted)",
        );
    }
    check(&direct, &direct, domain, path, "Err(X509Error::Untrusted)");
    let large = "a".repeat(255);
    let full = format!("/{}", "b".repeat(1783));
    let max = cert(
        &d,
        "max",
        "root",
        &LEAF.replace(domain, &large).replace(path, &full),
    );
    check(&max, &root, &large, &full, "Ok(_)");
    check(&max, &root, &large, &format!("{full}b"), identity);
    check(&max, &root, &format!("{large}a"), "", identity);
    check(
        &cert(
            &d,
            "long",
            "root",
            &LEAF
                .replace(domain, &large)
                .replace(path, &format!("{full}b")),
        ),
        &root,
        &large,
        "",
        identity,
    );
    check(
        &cert(
            &d,
            "longdomain",
            "root",
            &LEAF.replace(domain, &format!("{large}a")),
        ),
        &root,
        domain,
        "",
        identity,
    );
    let setup = format!(
        "let chain={};let lengths=[{}usize,{}usize];let pins={};let sizes=[{}usize,{}usize];let direct={};let one=[direct.len];let five={};let n={}usize;let many=[n,n,n,n,{}usize];",
        bytes(&[leaf.clone(), inter.clone()].concat()),
        leaf.len(),
        inter.len(),
        bytes(&[impostor.clone(), root.clone()].concat()),
        impostor.len(),
        root.len(),
        bytes(&direct),
        bytes(&[other.repeat(4), root.clone()].concat()),
        other.len(),
        root.len()
    );
    d.source(
        &format!(
            "{}\n{CHAIN}",
            include_str!("../std/crypto/x509.sx")
                .strip_prefix("module std.crypto.x509")
                .unwrap()
        )
        .replace("SETUP", &setup)
        .replace("CASES", &cases),
    );
    run_both(&d);
}
const CHAIN: &str = r#"
fn main(sink root:RootCap)->i32{
 if size_of[X509ChainVerifier]()!=360usize{return 1i32;}
 let now=1704067200u64;let h=b"example.org";let p=b"/ns/a/sa/svc1";
 let big=[97u8;256];
 if !x509_valid_trust_domain(big[..255])||x509_valid_trust_domain(big[..]){return 2i32;}
 SETUP
 for i in 0..2{
 let count=i*5usize;let end=i*five.len;
 var state=x509_verify_init();
 match x509_verify_chain_server_spiffe(direct[..],one[..],five[..end],many[..count],h[..],p[..],now){Err(X509Error::Bounds)=>{},_=>return 3i32}
 match x509_verify_step_server_spiffe(inout state,direct[..],one[..],five[..end],many[..count],h[..],p[..],now){X509Step::Err(X509Error::Bounds)=>{},_=>return 4i32}
 if !state.done||x509_verified_anchor(state)!=0u8{return 5i32;}
 }
 for j in 0..6{
 var state=x509_verify_init();
 if state.spiffe_server{return 6i32;}
 for i in 0..3{
 let normal=(j==1usize&&i==0usize)||(j==2usize&&i>0usize)||(j==4usize&&i<2usize)||(j==5usize&&i==2usize);
 let time=if j==3usize&&i==1usize{253402300800u64}else{now};
 let step=if normal{x509_verify_step_policy(inout state,chain[..],lengths[..],pins[..],sizes[..],X509Purpose::Server,X509EkuPolicy::RequireExplicit,h[..],false,time)}
 else{x509_verify_step_server_spiffe(inout state,chain[..],lengths[..],pins[..],sizes[..],h[..],p[..],time)};
 match step{
 X509Step::Continue=>{if i==2usize{return 7i32;}},
 X509Step::Verified(_)=>{if j!=0usize||i!=2usize||x509_verified_anchor(state)!=2u8{return 8i32;}},
 X509Step::Err(X509Error::Time)=>{if j!=3usize||i!=1usize{return 9i32;}break;},
 X509Step::Err(X509Error::Path)=>{if j==0usize||j==3usize||!state.done||x509_verified_anchor(state)!=0u8||i!=(if j<4usize{1usize}else{2usize}){return 10i32;}break;},
 _=>return 11i32
 }
 }
 }
 CASES
 0i32
}
"#;

#[test]
fn handshakes() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let tls = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    d.source(&format!("{tls}\n{}", handshake_fixture()));
    run_both(&d);
}
const LIVE: &str = r#"
import std.tls {TlsSecrets,TlsStep,tls_secrets,tls_secrets_drop,tls_wire,tls_client_init_spiffe_strict,tls_client_step_spiffe,tls_sent,tls_feed,tls_write,tls_read,tls_close};
fn send(inout output:Stdout,let data:Slice[u8])->bool{
 var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}
fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
 FIXTURE
 var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];
 var w=tls_wire();
 var e:[u8;64]@enclave=[0u8;64];
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>return 10i32}
 let h=b"example.org";let path=b"/ns/a/sa/svc1";let l=[a.len];
 match tls_client_init_spiffe_strict(inout w,inout s,inout e,a[..],l[..],h[..],path[..],1u8,1704067200u64,d){TlsStep::Continue=>{},_=>return 1i32}
 var connected=false;var done=false;var closing=false;
 for i in 0..100{
 if w.tx_end!=0usize{
 let n=w.tx_end;if !send(inout output,w.tx_record[..n])||!tls_sent(inout w,n){return 3i32;}continue;
 }
 if closing{return 0i32;}
 if done{let _=tls_close(inout w,inout s,d);closing=true;continue;}
 var step=TlsStep::Continue;
 if connected{step=tls_read(inout w,inout s,inout out[..],d);}
 else{step=tls_client_step_spiffe(inout w,inout s,a[..],l[..],h[..],path[..],1u8,1704067200u64,d);}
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
 TlsStep::Connected=>{connected=true;let req=b"GET / HTTP/1.0\r\n\r\n";let _=tls_write(inout w,inout s,req[..],d);},
 TlsStep::Data(n)=>{if n==0usize||out[0]!=72u8{return 9i32;}done=true;},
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
fn relay(d: &wasi::Temp, mut socket: TcpStream) {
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

    let mut buf = vec![0u8; 16645];
    let mut encrypted_sent = false;
    let mut post_flight = 0;

    while rx.read_exact(&mut buf[..1]).is_ok() {
        if buf[0] == 1 {
            socket.read_exact(&mut buf[..5]).unwrap();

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
    assert!(post_flight >= 3, "expected tickets and HTTP data");
}
#[test]
fn openssl_interop() {
    let d = wasi::temp();
    assert!(openssl(&d, "version").starts_with(b"OpenSSL 3."));
    let ca = cert(&d, "root", "root", CA);
    cert(&d, "server", "root", LEAF);
    d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
    d.source(&LIVE.replace("FIXTURE", &format!("let a={};", bytes(&ca))));
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--no-cache",
                "--out",
                "out",
            ],
            "",
            None,
        );
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut peer = Peer(
            Command::new(openssl_bin())
                .current_dir(&d.0)
                .args([
                    "s_server",
                    "-quiet",
                    "-tls1_3",
                    "-accept",
                    &addr.to_string(),
                    "-cert",
                    "server.pem",
                    "-key",
                    "server.key",
                    "-www",
                    "-num_tickets",
                    "2",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        loop {
            if let Ok(socket) = TcpStream::connect(addr) {
                relay(&d, socket);
                break;
            }
            assert!(
                peer.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(5)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
