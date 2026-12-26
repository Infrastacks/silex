#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, process::Command};
use wasi::{Temp, temp};
fn build(d: &Temp, release: bool, extra: &[&str], error: Option<&str>) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
    cmd.current_dir(&d.0)
        .env("SILEX_CACHE_DIR", "")
        .env("TMPDIR", &d.0)
        .args([
            "build",
            "m.sx",
            "--no-cache",
            "--diag=json",
            "--out",
            "out",
            "--emit=exe",
        ]);
    if release {
        cmd.arg("--release");
    }
    let o = cmd.args(extra).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.status.success(), error.is_none(), "{cmd:?} {text}");
    if let Some(code) = error {
        assert!(text.contains(code), "{code} {text}");
    }
}
#[test]
fn reactor_only() {
    let d = temp();
    d.grant(r#""Net[Listen(\"127.0.0.1:8000\")]""#);
    d.source(
        r#"fn main(sink root:RootCap)->i32 {
 let c:cap Net[Listen("127.0.0.1:8000")]=cap_net(root);
 let result=reactor_new(c);
 let r=match sink result{Ok(x)=>sink x,Err(e)=>return e};
 match reactor_close(sink r){Ok(_)=>0i32,Err(e)=>e}
 }"#,
    );
    for release in [false, true] {
        run(&d, release, &["__silex_net_"]);
    }
}
fn run(d: &Temp, release: bool, absent: &[&str]) {
    build(d, release, &[], None);
    let path = d.0.join("out/m");
    let bytes = fs::read(&path).unwrap();
    for name in absent.iter().chain(&["__silex_fs_"]) {
        assert!(
            !bytes.windows(name.len()).any(|w| w == name.as_bytes()),
            "{name}"
        );
    }
    let status = Command::new(&path).status().unwrap();
    assert_eq!(status.code(), Some(0), "{status:?}, release={release}");
}

fn local(d: &Temp, port: u16, body: &str) {
    let listen = format!(r#"Net[Listen("127.0.0.1:{port}")]"#);
    let outbound = format!(r#"Net[AllowHost("127.0.0.1:{port}")]"#);
    d.grant(&format!("{listen:?},{outbound:?}"));
    d.source(&format!(
        r#"
 fn status(let r:Result[(),i32])->i32{{match r{{Ok(_)=>0i32,Err(e)=>e}}}}
 fn count(let r:Result[usize,i32])->usize{{match r{{Ok(n)=>n,Err(_)=>trap()}}}}
 fn error(let r:Result[usize,i32])->i32{{match r{{Ok(_)=>0i32,Err(e)=>e}}}}
 fn main(sink root:RootCap)->i32{{
 let local:cap {listen}=cap_net(root);
 let remote:cap {outbound}=cap_net(root);
 let host=b"127.0.0.1";
 let port={port}u16;
 let data=b"abc";
 {body}
 }}"#
    ));
}

#[test]
fn tcp_multi_brand() {
    let d = temp();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    local(
        &d,
        port,
        r"
 let q=reactor_new(local);
 var r=match sink q{Ok(x)=>sink x,Err(e)=>return e};
 let b=net_tcp_bind(local,host[..],port);
 var l=match sink b{Ok(x)=>sink x,Err(_)=>trap()};
 let a=status(reactor_register_tcp_listener(inout r,l,9u64,1u32));
 let dup=status(reactor_register_tcp_listener(inout r,l,9u64,1u32));
 let c=net_tcp_connect(remote,host[..],port,2000u32);
 var s=match sink c{Ok(x)=>sink x,Err(_)=>trap()};
 let bad=status(reactor_register_tcp_stream(inout r,s,9u64,4u32));
 let reg=status(reactor_register_tcp_stream(inout r,s,9u64,2u32));
 var arr=[NetEvent{token:0u64,readiness:0u32,_pad:7u32};4];
 let events:MutSlice[NetEvent]=arr[..];
 let empty:MutSlice[NetEvent]=events[0usize..0usize];
 let invalid=error(reactor_poll(inout r,0i32,inout empty));
 let timeout=error(reactor_poll(inout r,-2i32,inout events));
 let n=count(reactor_poll(inout r,2000i32,inout events));
 let first=events[0];
 let valid1=first.token==9u64 && first._pad==0u32;
 let bits=first.readiness;
 let more=if n==1usize{count(reactor_poll(inout r,2000i32,inout events))}else{0usize};
 let second=if n==1usize{events[0]}else{events[1]};
 let valid2=second.token==9u64 && second._pad==0u32;
 let mask=bits|second.readiness;
 let accepted=net_tcp_accept(inout l);
 var peer=match sink accepted{Ok(x)=>sink x,Err(_)=>trap()};
 let dl=status(reactor_deregister_tcp_listener(inout r,l));
 let ds=status(reactor_deregister_tcp_stream(inout r,s));
 let rp=status(reactor_register_tcp_stream(inout r,peer,11u64,1u32));
 let written=count(net_tcp_write(inout s,data[..]));
 let shut=status(net_tcp_shutdown_write(inout s));
 var bytes=[0u8;3];let buf:MutSlice[u8]=bytes[..];
 let ready=count(reactor_poll(inout r,2000i32,inout events));
 let got=count(net_tcp_read(inout peer,inout buf));
 let eof=count(net_tcp_read(inout peer,inout buf));
 let dp=status(reactor_deregister_tcp_stream(inout r,peer));
 let rs=status(reactor_register_tcp_stream(inout r,s,12u64,1u32));
 let echoed=count(net_tcp_write(inout peer,data[..]));
 let ready2=count(reactor_poll(inout r,2000i32,inout events));
 let read=count(net_tcp_read(inout s,inout buf));
 let ds2=status(reactor_deregister_tcp_stream(inout r,s));
 let cl=status(net_listener_close(sink l));let cs=status(net_tcp_close(sink s));
 let cp=status(net_tcp_close(sink peer));let cr=status(reactor_close(sink r));
 if a!=0i32 || reg!=0i32 || dup!=17i32 || bad!=22i32 || invalid!=22i32 || timeout!=22i32{return 81i32;}
 if n+more!=2usize{return 82i32;}
 if !valid1 || !valid2{return 89i32;}
 if mask!=3u32{return 88i32;}
 if shut!=0i32 || eof!=0usize{return 90i32;}
 if written!=3usize || got!=3usize || echoed!=3usize || read!=3usize || buf[2]!=99u8{return 83i32;}
 if ready!=1usize || ready2!=1usize{return 84i32;}
 dl+ds+cl+cs+cp+cr+dp+rp+rs+ds2
 ",
    );
    for release in [false, true] {
        run(&d, release, &[]);
    }
}

#[test]
fn udp_peer_and_truncation() {
    let d = temp();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    local(
        &d,
        port,
        r"
 let b=net_udp_bind(local,host[..],port);
 var u=match sink b{Ok(x)=>sink x,Err(e)=>return e};
 let c=net_udp_connect(remote,host[..],port);
 var s=match sink c{Ok(x)=>sink x,Err(_)=>trap()};
 var addr=NetAddrV4{ip:0u32,port:0u16,_pad:5u16};
 var bytes=[0u8;3];let buf:MutSlice[u8]=bytes[..];
 let again=error(net_udp_recv_from(inout u,inout buf,inout addr));
 let q=reactor_new(remote);var r=match sink q{Ok(x)=>sink x,Err(_)=>trap()};
 var arr=[NetEvent{token:0u64,readiness:0u32,_pad:1u32};2];
 let ev:MutSlice[NetEvent]=arr[..];
 let reg=status(reactor_register_udp(inout r,u,1u64,1u32));
 let n=count(net_udp_send(inout s,data[..]));
 let a1=count(reactor_poll(inout r,2000i32,inout ev));
 let got=count(net_udp_recv_from(inout u,inout buf,inout addr));
 let m=count(net_udp_send(inout s,data[..]));
 let tiny:MutSlice[u8]=buf[0usize..1usize];
 let a2=count(reactor_poll(inout r,2000i32,inout ev));
 let trunc=error(net_udp_recv_from(inout u,inout tiny,inout addr));
 let dereg=status(reactor_deregister_udp(inout r,u));let close=status(reactor_close(sink r));
 let a=status(net_udp_close(sink s));let b2=status(net_udp_close(sink u));
 if n!=3usize || m!=3usize || got!=3usize || again!=11i32 || trunc!=90i32{return 85i32;}
 if addr.port==0u16 || addr.ip!=16777343u32 || addr._pad!=0u16 || buf[2]!=99u8{return 86i32;}
 if a1!=1usize || a2!=1usize{return 87i32;}
 a+b2+reg+dereg+close
 ",
    );
    for release in [false, true] {
        run(&d, release, &[]);
    }
}

#[test]
fn endpoint_enforcement() {
    let d = temp();
    d.grant(r#""Net[AllowHost(\"127.0.0.1:8000\")]""#);
    d.source(r#"
 fn attempt(let c:cap Net[AllowHost("127.0.0.1:8000")],let host:Slice[u8],let port:u16)->i32{
 let result=net_udp_connect(c,host,port);
 match sink result{Err(e)=>e,Ok(x)=>{let _=net_udp_close(sink x);0i32}}
 }
 fn main(sink root:RootCap)->i32{
 let c:cap Net[AllowHost("127.0.0.1:8000")]=cap_net(root);
 let host=b"127.0.0.1";let other=b"127.0.0.2";let short=b"127.1";
 let octal=b"0177.0.0.1";let hex=b"0x7f000001";let invalid=b"256.1.1.1";
 if attempt(c,host[..],8001u16)!=13i32 || attempt(c,other[..],8000u16)!=13i32{return 1i32;}
 if attempt(c,short[..],8000u16)!=22i32 || attempt(c,octal[..],8000u16)!=22i32 || attempt(c,hex[..],8000u16)!=22i32 || attempt(c,invalid[..],8000u16)!=22i32{return 2i32;}
 0i32
 }"#);
    for release in [false, true] {
        run(&d, release, &["__silex_reactor_"]);
    }
}

#[test]
fn compile_rejections() {
    let d = temp();
    d.grant(r#""Net""#);
    for (source, code) in [
        ("fn f(sink h:TcpStream[Net]){}", "E0301"),
        (
            "fn f(let c:cap Net,let h:Slice[u8]@enclave)->Result[TcpStream[Net],i32]{net_tcp_connect(c,h,80u16,1u32)}",
            "E0401",
        ),
        (
            "fn f(let c:cap Net,let h:Slice[u8],let t:u32@enclave)->Result[TcpStream[Net],i32]{net_tcp_connect(c,h,80u16,t)}",
            "E0401",
        ),
        (
            "fn f(inout r:Reactor[Net],let s:TcpStream[Net],let i:u32@enclave){let _=reactor_register_tcp_stream(inout r,s,1u64,i);}",
            "E0401",
        ),
        (
            "fn f(inout r:Reactor[Net],inout ev:MutSlice[NetEvent]@enclave){let _=reactor_poll(inout r,0i32,inout ev);}",
            "E0401",
        ),
        (
            "fn f(inout s:UdpSocket[Net],inout b:MutSlice[u8],inout p:NetAddrV4@enclave){let _=net_udp_recv_from(inout s,inout b,inout p);}",
            "E0401",
        ),
        (
            "fn f(inout s:UdpSocket[Net],inout b:MutSlice[u8]@enclave,inout p:NetAddrV4){let _=net_udp_recv_from(inout s,inout b,inout p);}",
            "E0401",
        ),
        (
            "fn f(sink h:Reactor[Net],let b:bool){if b{let _=reactor_close(sink h);}}",
            "E0301",
        ),
        (
            "fn f(sink h:UdpSocket[Net]){let _=net_udp_close(sink h);let _=net_udp_close(sink h);}",
            "E0302",
        ),
        (
            "fn f(sink h:Reactor[Net]){let _=reactor_close(sink h);let _=reactor_close(sink h);}",
            "E0302",
        ),
        (
            "fn f(sink h:Reactor[Net],sink j:Reactor[Net]){var r=sink h;r=sink j;let _=reactor_close(sink r);}",
            "E0303",
        ),
        ("fn f(sink h:TcpListener[Net]){let h=1u8;}", "E0306"),
        ("fn f(let c:cap Net){reactor_new(c);}", "E0309"),
        (
            "struct Bad{h:Reactor[Net]} fn f(sink b:Bad)->Bad{sink b}",
            "E0307",
        ),
        (
            "fn f(sink h:[UdpSocket[Net];2])->[UdpSocket[Net];2]{sink h}",
            "E0310",
        ),
        (
            "fn f(sink h:TcpStream[OUT])->TcpStream[LOCAL]{sink h}",
            "E0511",
        ),
        ("fn f(let c:cap OUT){let a:cap Net=attenuate(c);}", "E0507"),
        (
            "fn f(let c:cap LOCAL){let a:cap Net=attenuate(c);}",
            "E0507",
        ),
        (
            "fn f(let c:cap LOCAL){let a:cap OUT=attenuate(c);}",
            "E0507",
        ),
        (
            "fn f(let c:cap OUT){let a:cap LOCAL=attenuate(c);}",
            "E0507",
        ),
        (
            "fn f(let c:cap LOCAL,let h:Slice[u8]){let _=net_tcp_connect(c,h,80u16,1u32);}",
            "E0511",
        ),
        (
            "fn f(let c:cap OUT,let h:Slice[u8]){let _=net_tcp_bind(c,h,80u16);}",
            "E0511",
        ),
        (
            "fn f(let c:cap LOCAL,let h:Slice[u8]){let _=net_udp_connect(c,h,80u16);}",
            "E0511",
        ),
        (
            "fn f(let c:cap OUT,let h:Slice[u8]){let _=net_udp_bind(c,h,80u16);}",
            "E0511",
        ),
        (
            r#"fn f(let c:cap Net[AllowHost("example.com")]){let _=reactor_new(c);}"#,
            "E0511",
        ),
        (
            r#"fn f(let c:cap Net[Listen("127.0.0.1")]){let _=reactor_new(c);}"#,
            "E0511",
        ),
        (
            r#"fn f(let c:cap Net[Listen("example.com:80")]){let _=reactor_new(c);}"#,
            "E0511",
        ),
        (
            "fn f(let c:cap Net,let h:Slice[u8],let p:u16@enclave)->Result[UdpSocket[Net],i32]{net_udp_bind(c,h,p)}",
            "E0401",
        ),
        (
            "fn f(inout r:Reactor[Net],let s:TcpStream[Net],let t:u64@enclave){let _=reactor_register_tcp_stream(inout r,s,t,1u32);}",
            "E0401",
        ),
        (
            "fn f(inout s:TcpStream[Net],let data:Slice[u8]@enclave){let _=net_tcp_write(inout s,data);}",
            "E0401",
        ),
        (
            "fn f(sink h:Reactor[Net]@enclave)->Reactor[Net]@enclave{sink h}",
            "E0401",
        ),
        (
            r#"export "C" fn f(sink h:UdpSocket[Net]){let _=net_udp_close(sink h);}"#,
            "E0601",
        ),
        (
            r#"export "C" fn getaddrinfo(){} fn f(sink h:UdpSocket[Net]){let _=net_udp_close(sink h);}"#,
            "E0505",
        ),
        (
            r#"export "C" fn kevent(){} fn f(sink h:Reactor[Net]){let _=reactor_close(sink h);}"#,
            "E0505",
        ),
    ] {
        let source = source
            .replace("LOCAL", r#"Net[Listen("127.0.0.1:80")]"#)
            .replace("OUT", r#"Net[AllowHost("127.0.0.1:80")]"#);
        d.source(&format!("{source} fn main(sink root:RootCap){{}}"));
        for release in [false, true] {
            build(&d, release, &[], Some(code));
        }
    }
}

#[test]
fn target_and_stack() {
    let d = temp();
    d.grant(r#""Net""#);
    d.source(
        "fn f(sink h:Reactor[Net]){let _=reactor_close(sink h);} fn main(sink root:RootCap){}",
    );
    for release in [false, true] {
        build(&d, release, &["--max-stack-bytes", "65536"], Some("E0606"));
        for target in ["wasm32-wasip1", "x86_64-unknown-none-elf"] {
            build(
                &d,
                release,
                &["--target", target, "--emit=obj"],
                Some("E0604"),
            );
        }
        build(
            &d,
            release,
            &["--freestanding", "--emit=obj"],
            Some("E0604"),
        );
        build(&d, release, &["--emit=obj,lib"], None);
    }
}

#[test]
fn address_filter_and_policy_tags() {
    // Test the pinned implementation directly, without relying on DNS or a live service.
    let d = temp();
    let source = d.0.join("filter.c");
    let exe = d.0.join("filter");
    fs::write(&source,format!("{}\n{}",silex_codegen_mlir::NET_RUNTIME,r#"
#include <assert.h>
int main(void) {
    const char *bad4[] = {"0.0.0.0","10.1.1.1","100.64.0.1","127.0.0.1","168.63.129.16",
        "169.254.169.254","172.31.255.255","192.0.0.192","192.0.2.1","192.88.99.1",
        "192.168.1.1","198.19.255.255","198.51.100.1","203.0.113.1","224.1.1.1","255.255.255.255"};
    const char *bad6[] = {"::","::1","::ffff:127.0.0.1","::ffff:8.8.8.8","64:ff9b::7f00:1",
        "64:ff9b:1::1","2001::1","2001:db8::1","2002::1","fc00::1","fe80::1","fec0::1","ff00::1"};
    struct sockaddr_in a = {0}; a.sin_family=AF_INET;
    struct sockaddr_in6 b = {0}; b.sin6_family=AF_INET6;
    for (size_t i=0;i<sizeof bad4/sizeof *bad4;i++) {
        assert(inet_pton(AF_INET,bad4[i],&a.sin_addr)==1);
        assert(denied((struct sockaddr *)&a));
    }
    for (size_t i=0;i<sizeof bad6/sizeof *bad6;i++) {
        assert(inet_pton(AF_INET6,bad6[i],&b.sin6_addr)==1);
        assert(denied((struct sockaddr *)&b));
    }
    assert(inet_pton(AF_INET,"8.8.8.8",&a.sin_addr)==1 && !denied((struct sockaddr *)&a));
    assert(inet_pton(AF_INET6,"2606:4700:4700::1111",&b.sin6_addr)==1 && !denied((struct sockaddr *)&b));
    int fd;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (int i=0; i<2; i++) {
        assert(attempt((struct sockaddr *)&a,sizeof a,i ? SOCK_STREAM : SOCK_DGRAM,1,0,&fd)==0);
        int value;
        socklen_t len=sizeof value;
        assert(getsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&value,&len)==0 && !!value==i);
#ifdef __APPLE__
        if (i) {
            assert(getsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&value,&len)==0 && value);
            socklen_t size=sizeof a;
            assert(getsockname(fd,(struct sockaddr *)&a,&size)==0);
            int client=socket(AF_INET,SOCK_STREAM,0), child;
            assert(client>=0 && connect(client,(struct sockaddr *)&a,size)==0);
            struct pollfd listener={fd,POLLIN,0};
            assert(poll(&listener,1,2000)==1);
            assert(__silex_net_tcp_accept(fd,&child)==0);
            assert(getsockopt(child,SOL_SOCKET,SO_NOSIGPIPE,&value,&len)==0 && value);
            assert(close(child)==0 && close(client)==0);
        }
#endif
        assert(close(fd)==0);
    }
    assert(__silex_net_udp_connect(0,NULL,0,"127.0.0.1",9,80,&fd)==SX_EACCES);
    assert(__silex_net_udp_connect(4,NULL,0,"127.0.0.1",9,80,&fd)==SX_EACCES);
    assert(__silex_net_udp_connect(2,"",0,"127.0.0.1",9,80,&fd)==SX_EACCES);
    assert(__silex_net_udp_bind(3,"127.0.0.1",9,"127.0.0.1",9,80,&fd)==SX_EACCES);
    assert(__silex_net_udp_connect(3,"127.0.0.1:80",12,"127.0.0.1",9,80,&fd)==SX_EACCES);
    return 0;
}
"#)).unwrap();
    run_c(&source, &exe);
}

fn run_c(source: &std::path::Path, exe: &std::path::Path) {
    run_c_with(source, exe, &[]);
}
fn run_c_with(source: &std::path::Path, exe: &std::path::Path, extra: &[&std::path::Path]) {
    let output = silex_codegen_mlir::clang_driver(None)
        .unwrap()
        .args(extra)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-fPIE",
            "-fno-strict-aliasing",
            "-fstack-protector-strong",
            if cfg!(target_os = "macos") {
                "-D_DARWIN_C_SOURCE"
            } else {
                "-D_GNU_SOURCE"
            },
        ])
        .arg(source)
        .arg("-o")
        .arg(exe)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(Command::new(exe).status().unwrap().success());
}

#[test]
fn per_function_authorization() {
    use silex_codegen_mlir::native_verify::{authorized_expected, checked_expected};
    use silex_diag::{DiagBag, ErrorCode, FileId};
    use silex_ir::IrInst;
    let mut d = DiagBag::new();
    let module=silex_parser::parse_module(FileId(0),r#"module m
 fn a(sink h:TcpStream[Net[AllowHost("a:80")]]){let _=net_tcp_close(sink h);}
 fn b(sink h:TcpStream[Net[AllowHost("b:80")]]){let _=net_tcp_close(sink h);}
 fn register(inout r:Reactor[Net[Listen("127.0.0.1:80")]],let s:TcpStream[Net[AllowHost("a:80")]]){let _=reactor_register_tcp_stream(inout r,s,3u64,1u32);}
 fn connect(let c:cap Net[AllowHost("a:80")],let h:Slice[u8])->Result[TcpStream[Net[AllowHost("a:80")]],i32]{net_tcp_connect(c,h,80u16,5u32)}
 "#,&mut d).unwrap();
    let policy =
        silex_typeck::BuildPolicy::parse("[policy]\ncapabilities=[\"Net\"]", FileId(1), &mut d)
            .unwrap();
    let mut p = silex_typeck::check_package_for_target(
        &[("m.sx".into(), module)],
        policy,
        false,
        silex_ast::TargetLayout::default(),
        &mut d,
    )
    .unwrap()
    .pop()
    .unwrap();
    let ir = silex_ir::lower_program(&p, &mut d).unwrap();
    let expected = authorized_expected(&p, &ir).unwrap();
    for symbol in [
        "__silex_net_tcp_close",
        "__silex_reactor_register_tcp_stream",
        "__silex_net_tcp_connect",
    ] {
        assert!(expected.externs.contains(symbol));
    }
    for mutation in 0..4 {
        let mut forged = ir.clone();
        for inst in forged
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            if let IrInst::Net(op, policy, socket, values) = &mut inst.kind {
                match mutation {
                    0 if op.closes() => *policy = silex_ast::CapKind::NetAllowHost("b:80".into()),
                    1 if op.reactor() => *socket = Some(silex_ast::CapKind::Net),
                    2 if op.reactor() => *policy = silex_ast::CapKind::Net,
                    3 if op.endpoint() => values[0] = values[5],
                    _ => {}
                }
            }
        }
        let mut errors = DiagBag::new();
        assert!(checked_expected(&p, &forged, &mut errors).is_none());
        assert!(
            errors
                .items()
                .iter()
                .any(|e| e.code == ErrorCode::E0607_BINARY_VERIFY_FAILED)
        );
    }
    p.package_policies
        .get_mut(&silex_typeck::PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&p, &ir).is_err());
}

#[test]
fn reactor_fd_reuse() {
    let d = temp();
    let source = d.0.join("reuse.c");
    let net = d.0.join("net.c");
    fs::write(
        &net,
        format!(
            "{}\nint adopt(int fd, int *out) {{ return register_stream(fd, out); }}",
            silex_codegen_mlir::NET_RUNTIME
        ),
    )
    .unwrap();
    fs::write(
        &source,
        format!(
            "{}\n{}",
            silex_codegen_mlir::REACTOR_RUNTIME,
            r#"
#include <assert.h>
#include <sys/socket.h>
int main(void) {
    extern int adopt(int, int *);
    extern int __silex_net_tcp_close(int);
    int q, pair[2], old, current;
    assert(__silex_reactor_new(&q)==0);
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0);
    int fd=pair[0];
    assert(adopt(fd,&old)==0);
    assert(__silex_reactor_register_tcp_stream(q,old,11,3)==0);
    assert(__silex_net_tcp_close(old)==0 && close(pair[1])==0);
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0 && pair[0]==fd);
    assert(adopt(fd,&current)==0 && old!=current);
    assert(__silex_reactor_register_tcp_stream(q,old,77,1)==SX_EINVAL);
    assert(__silex_reactor_register_tcp_stream(q,current,42,1)==0);
    assert(__silex_reactor_deregister_tcp_stream(q,old)==SX_EINVAL);
    assert(__silex_reactor_register_tcp_stream(q,current,99,2)==SX_EEXIST);
    assert(write(pair[1],"x",1)==1);
    NetEvent ev;
    size_t n;
    assert(__silex_reactor_poll(q,2000,&ev,1,&n)==0 && n==1);
    assert(ev.token==42 && ev.readiness==1);
    assert(__silex_net_tcp_close(current)==0 && close(pair[1])==0);
    assert(__silex_reactor_close(q)==0);
#ifdef __APPLE__
    // Fill the table without needing 256 open descriptors.
    int queues[16], sockets[17][2], handles[17];
    for (int i=0;i<17;i++) assert(socketpair(AF_UNIX,SOCK_STREAM,0,sockets[i])==0);
    for (int i=0;i<17;i++) assert(adopt(sockets[i][0],&handles[i])==0);
    for (int i=0;i<16;i++) {
        assert(__silex_reactor_new(&queues[i])==0);
        for (int j=0;j<16;j++)
            assert(__silex_reactor_register_tcp_stream(queues[i],handles[j],42,1)==0);
    }
    assert(__silex_reactor_register_tcp_stream(queues[0],handles[16],43,1)==SX_EMFILE);
    assert(__silex_net_tcp_close(handles[0])==0);
    assert(__silex_reactor_register_tcp_stream(queues[0],handles[16],43,1)==0);
    assert(write(sockets[1][1],"y",1)==1);
    assert(__silex_reactor_poll(queues[0],2000,&ev,1,&n)==0 && n==1);
    assert(ev.token==42 && ev.readiness==1);
    for (int i=0;i<16;i++) assert(__silex_reactor_close(queues[i])==0);
#endif
    return 0;
}
"#
        ),
    )
    .unwrap();
    run_c_with(&source, &d.0.join("reuse"), &[&net]);
}

#[test]
fn localhost_resolver_denies_loopback() {
    let d = temp();
    d.grant(r#""Net[AllowHost(\"localhost:80\")]""#);
    d.source(
        r#"fn main(sink root:RootCap)->i32{
        let c:cap Net[AllowHost("localhost:80")]=cap_net(root);
        let host=b"localhost";
        let result=net_tcp_connect(c,host[..],80u16,2000u32);
        match sink result{Err(e)=>e-13i32,Ok(x)=>{let _=net_tcp_close(sink x);1i32}}
    }"#,
    );
    for release in [false, true] {
        run(&d, release, &[]);
    }
}

#[test]
fn tcp_connection_refused() {
    let d = temp();
    for release in [false, true] {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        local(
            &d,
            port,
            r"
        let result=net_tcp_connect(remote,host[..],port,2000u32);
        match sink result{Err(e)=>e-111i32,Ok(x)=>{let _=net_tcp_close(sink x);1i32}}
        ",
        );
        run(&d, release, &[]);
    }
}

#[test]
fn dependency_needs_both_registration_grants() {
    let d = temp();
    fs::create_dir_all(d.0.join("vendor/b")).unwrap();
    let p = r#"Net[Listen("127.0.0.1:80")]"#;
    let q = r#"Net[AllowHost("localhost:80")]"#;
    let both = format!("{p:?},{q:?}");
    d.source("import b.lib {register}; fn main(sink root:RootCap){}");
    fs::write(d.0.join("vendor/b/lib.sx"),format!("module b.lib pub fn register(inout r:Reactor[{p}],let s:TcpStream[{q}]){{let _=reactor_register_tcp_stream(inout r,s,1u64,1u32);}}")).unwrap();
    fs::write(d.0.join("silex.toml"),format!("[policy]\ncapabilities=[{both}]\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{both}]}}")).unwrap();
    for own in [format!("{p:?}"), format!("{q:?}"), both.clone()] {
        fs::write(
            d.0.join("vendor/b/silex.toml"),
            format!("[policy]\ncapabilities=[{own}]"),
        )
        .unwrap();
        d.run(&["lock", "."], "", None);
        for release in [false, true] {
            let mut args = vec!["build", "--locked", "--no-cache", "--emit=obj", "."];
            if release {
                args.push("--release");
            }
            d.run(&args, "", (own != both).then_some("E0503"));
        }
    }
}

#[test]
fn udp_validates_all_addresses_before_ipv4_selection() {
    let d = temp();
    let source = d.0.join("resolver.c");
    let resolver = r"
#include <netdb.h>
#include <assert.h>
static struct addrinfo *answer;
#define getaddrinfo(name, service, hints, result) ((void)(hints), *(result)=answer, 0)
#define freeaddrinfo(list) ((void)(list))
";
    let test = r#"
int main(void) {
    struct sockaddr_in6 v6 = {.sin6_family=AF_INET6};
    struct sockaddr_in v4 = {.sin_family=AF_INET};
    struct addrinfo a6 = {.ai_family=AF_INET6,.ai_addr=(struct sockaddr *)&v6,.ai_addrlen=sizeof v6};
    struct addrinfo a4 = {.ai_family=AF_INET,.ai_addr=(struct sockaddr *)&v4,.ai_addrlen=sizeof v4};
    int fd;
    answer=&a6;
    assert(inet_pton(AF_INET6,"2606:4700:4700::1111",&v6.sin6_addr)==1);
    assert(__silex_net_udp_connect(2,"test:80",7,"test",4,80,&fd)==SX_EINVAL);
    a6.ai_next=&a4;
    v4.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(__silex_net_udp_connect(1,NULL,0,"test",4,80,&fd)==0);
    struct sockaddr_storage peer;
    socklen_t len=sizeof peer;
    assert(getpeername(fd,(struct sockaddr *)&peer,&len)==0 && peer.ss_family==AF_INET);
    assert(close(fd)==0);
    answer=&a4;
    a4.ai_next=&a6;
    a6.ai_next=NULL;
    assert(inet_pton(AF_INET,"8.8.8.8",&v4.sin_addr)==1);
    assert(inet_pton(AF_INET6,"::1",&v6.sin6_addr)==1);
    assert(__silex_net_udp_connect(2,"test:80",7,"test",4,80,&fd)==SX_EACCES);
    return 0;
}
"#;
    fs::write(
        &source,
        format!("{resolver}\n{}\n{test}", silex_codegen_mlir::NET_RUNTIME),
    )
    .unwrap();
    run_c(&source, &d.0.join("resolver"));
}

#[test]
fn reserved_native_names_point_to_declaration() {
    let d = temp();
    d.grant("");
    for declaration in [
        "struct NetEvent{x:u32}",
        "enum NetAddrV4{A,B}",
        "type NetEvent = u32;",
    ] {
        d.source(&format!("{declaration} fn main(sink root:RootCap){{}}"));
        let report = d.run(&["build", "m.sx", "--emit=obj"], "", Some("E0202"));
        assert!(
            report.contains("reserved native type") && report.contains(r#""start_byte":9,"#),
            "{report}"
        );
    }
}
