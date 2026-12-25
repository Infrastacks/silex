#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::process::Command;
use wasi::{Temp, temp};

const BACKENDS: [&str; 2] = ["--dev", "--release"];
fn build(d: &Temp, backend: &str, err: Option<&str>) -> String {
    d.run(
        &["build", "m.sx", backend, "--emit=exe", "--out", "out"],
        "",
        err,
    )
}
fn run(d: &Temp) {
    for backend in BACKENDS {
        build(d, backend, None);
        let status = Command::new("sh")
            .current_dir(&d.0)
            .args(["-c", "ulimit -s 8176 && exec out/m"])
            .status()
            .unwrap();
        assert!(status.success(), "{backend} {status}");
    }
}
#[test]
fn wipe() {
    let d = temp();
    d.source(
        r"
 fn clear(inout b:MutSlice[u8]){secure_zero(inout b);}
 fn main(sink root:RootCap)->i32{
 var b=[9u8;4098];
 for n in 0usize..4097usize {
 if n==0usize || n==1usize || n==7usize || n==63usize || n==4096usize {
 clear(inout b[1usize..n+1usize]);
 if b[0]!=9u8 || b[n+1usize]!=9u8 {return 1i32;}
 for i in 1usize..n+1usize {if b[i]!=0u8{return 2i32;}}
 }
 }
 var x=[1u16;3];secure_zero(inout x[..]);
 var y=[1u32;3];secure_zero(inout y[..]);
 var z=[1usize;3];secure_zero(inout z[..]);
 if x[2]!=0u16 || y[2]!=0u32 || z[2]!=0usize{return 4i32;}
 var w=[1u64;8];
 secure_zero(inout w[..]);
 for i in 0usize..8usize {if w[i]!=0u64{return 3i32;}}
 0i32
 }",
    );
    run(&d);
}
#[test]
fn repeat() {
    let d = temp();
    d.source(
        r"
 fn make_1mib_buf()->[u8;1048576]{var b=[0u8;1048576]; b[0]=42u8; b}
 fn main(sink root:RootCap)->i32{
 let a=[make_1mib_buf();4];
 if a[3][0]!=42u8 || a[2][1048575]!=0u8{return 1i32;}
 0i32
 }",
    );
    run(&d);
}
#[test]
fn ranges() {
    let d = temp();
    let src = r"
 fn detect(let s:Slice[u8],inout m:MutSlice[u8]){m[0]=s[0];}
 fn main(sink root:RootCap)->i32{
 var shadow=[42u8;8];var mask=[0u8;8];
 var first=1usize;let n=7usize;
 detect(shadow[first..n],inout mask[first..n]);
 if mask[1]!=42u8{return 1i32;} 0i32
 }";
    d.source(src);
    run(&d);
    for backend in BACKENDS {
        for bad in [
            src.replace("inout mask", "inout shadow"),
            src.replace(
                "inout m:MutSlice[u8]){m[0]=s[0];}",
                "inout m:usize){m=0usize;}",
            )
            .replace("inout mask[first..n]", "inout first"),
            src.replace(
                "detect(shadow[first..n],inout mask[first..n]);",
                "let s1:Slice[u8]=shadow[..];let s2:MutSlice[u8]=shadow[..];detect(s1,inout s2);",
            ),
            format!(
                "struct A {{x:[u8;8]}} {}",
                src.replace(
                    "detect(shadow[first..n],inout mask[first..n]);",
                    "var a=A{x:shadow};detect(a.x[first..n],inout a.x[first..n]);"
                )
            ),
        ] {
            d.source(&bad);
            build(&d, backend, Some("E0203"));
        }
    }
}
#[test]
fn embedded_authority() {
    use silex_diag::{DiagBag, ErrorCode::*, FileId};
    let check = |lib: &str, user: &str, grant: bool, expected: Option<silex_diag::ErrorCode>| {
        let mut d = DiagBag::new();
        let std = silex_parser::parse_module(FileId(0), &format!("module std.x {lib}"), &mut d)
            .unwrap_or_else(|| panic!("{lib} {:?}", d.items()));
        let root =
            silex_parser::parse_module(FileId(1), &format!("module m {user}"), &mut d).unwrap();
        assert!(!d.has_errors(), "{lib} {:?}", d.items());
        let mut policy = silex_typeck::BuildPolicy::default();
        if grant {
            policy.capabilities.insert(silex_ast::CapKind::Declassify);
        }
        let p = silex_typeck::check_package_with_core(
            &[("m.sx".into(), root)],
            &[std],
            policy,
            false,
            silex_ast::TargetLayout::host(),
            &mut d,
        );
        assert_eq!(p.is_some(), expected.is_none(), "{lib} {:?}", d.items());
        if let Some(code) = expected {
            assert!(
                d.items().iter().any(|e| e.code == code),
                "{lib} {:?}",
                d.items()
            );
        }
    };
    let lib = "pub fn reveal(let x:u8@enclave,let d:cap Declassify)->u8{declassify(x,d)}";
    let root =
        "import std.x {reveal}; fn f(let x:u8@enclave,let d:cap Declassify)->u8{reveal(x,d)}";
    check(
        "pub fn marker(let _:cap Declassify){}",
        "import std.x {marker}; fn f(let d:cap Declassify){marker(d);}",
        true,
        None,
    );
    check(
        "pub fn generic[T](let token:T){}",
        "import std.x {generic}; fn f(let d:cap Declassify){generic(d);}",
        true,
        Some(E0201_SECOND_CLASS_FORBIDDEN),
    );
    check(lib, root, true, None);
    check(lib, root, false, Some(E0503_MANIFEST_CAP_DENIED));
    check(
        lib,
        &root.replace("reveal(x,d)", "reveal(x)"),
        true,
        Some(E0502_MISSING_CAP),
    );
    for bad in [
        "fn f(){declassify(1u8,trap());}",
        "fn f(let d:cap Declassify){declassify(1u8,trap());}",
        "fn f(let d:cap Declassify)->cap Declassify{d}",
        "fn f(sink d:cap Declassify){}",
    ] {
        check(bad, "", true, Some(E0503_MANIFEST_CAP_DENIED));
    }
    for ty in [
        "cap Net",
        r#"cap Fs[ReadOnly,Root("/")]"#,
        r#"cap Proc[Exec("/bin/a")]"#,
        "cap Rng",
        "cap Clock",
        "ThreadHandle[u8]",
        r#"FileHandle[ReadOnly,Root("/")]"#,
        r#"ProcessHandle[Proc[Exec("/bin/a")]]"#,
        r"TcpStream[Net]",
    ] {
        check(
            &format!("fn f(let h:{ty}){{}}"),
            "",
            true,
            Some(E0503_MANIFEST_CAP_DENIED),
        );
    }
}
#[test]
fn host_stack() {
    let d = temp();
    for backend in BACKENDS {
        d.source("fn main(sink root:RootCap){let a=[0u8;6291457];}");
        let report = build(&d, backend, None);
        assert!(
            report.contains("W0601_LARGE_HOST_STACK")
                && report.contains("\"warning_count\":1")
                && report.contains("\"host_stack\""),
            "{report}"
        );
        d.run(
            &[
                "build",
                "m.sx",
                backend,
                "--emit=exe",
                "--max-stack-bytes",
                "8192",
            ],
            "",
            Some("E0606"),
        );
        d.source("fn recurse(){recurse();} fn main(sink root:RootCap){recurse();}");
        assert!(build(&d, backend, None).contains("\"max_call_chain_bytes\":\"unbounded\""));
        d.grant("\"Thread\"");
        d.source("fn work(){let a=[0u8;1572865];} fn main(sink root:RootCap){let t=cap_thread(root);let h=thread_spawn(t,work);thread_join(sink h);}");
        let report = build(&d, backend, None);
        assert!(
            report.contains("W0601_LARGE_HOST_STACK") && report.contains("\"thread\":true"),
            "{report}"
        );
    }
}
#[test]
fn files() {
    let d = temp();
    let root = d.0.canonicalize().unwrap();
    let root = root.to_str().unwrap();
    d.grant(&format!("{},\"Declassify\"", wasi::RW.replace('/', root)));
    std::fs::write(d.0.join("secret"), b"abc").unwrap();
    let src = r#"
 fn main(sink root:RootCap)->i32{
 let c:cap Fs[ReadWrite,Root("ROOT")]=cap_fs(root);
 let d=cap_declassify(root);
 let path=b"secret";
 let r=fs_open(c,path[..],FS_OPEN_READ);
 var h=match sink r{Ok(x)=>sink x,Err(e)=>return e};
 var a:[u8;8]@enclave=[9u8;8];
 let n=match fs_read_enclave(inout h,inout a[..]){Ok(x)=>x,Err(_)=>0usize};
 let _=fs_close(sink h);
 let v=declassify(a[2],d);
 secure_zero(inout a[1usize..4usize]);
 if n!=3usize || v!=99u8 || declassify(a[2],d)!=0u8 {return 1i32;}
 let bad=fs_open(c,path[..],FS_OPEN_WRITE);
 var write_only=match sink bad{Ok(x)=>sink x,Err(e)=>return e};
 let failed=match fs_read_enclave(inout write_only,inout a[4usize..7usize]){Ok(_)=>false,Err(_)=>true};
 let _=fs_close(sink write_only);
 if !failed || declassify(a[4],d)!=0u8 || declassify(a[6],d)!=0u8 || declassify(a[7],d)!=9u8 {return 2i32;}
 0i32
 }"#
    .replace("ROOT", root);
    d.source(&src);
    run(&d);
    let verify = ["verify", "out/m", "--manifest", "silex.toml", "--json"];
    assert!(d.run(&verify, "", None).contains("\"verified\":true"));
    d.grant(&wasi::RW.replace('/', root));
    d.run(&verify, "", Some("E0607"));
    d.grant(&format!("{},\"Declassify\"", wasi::RW.replace('/', root)));
    for backend in BACKENDS {
        for bad in [
            src.replace("a:[u8;8]@enclave", "a:[u8;8]"),
            src.replace("fs_read_enclave", "fs_read"),
            src.replace("fs_read_enclave(inout h,inout", "fs_write(inout h,"),
        ] {
            d.source(&bad);
            build(&d, backend, Some("E0401"));
        }
    }
}

#[test]
fn assignment_and_repeat_evaluation() {
    let d = temp();
    d.source(
        r"
 struct Pair {a:u8,b:u8}
 struct Row {p:Pair, data:[u8;128]}
 fn make(inout n:usize)->Row{n=n+1usize;{Row{p:Pair{a:1u8,b:2u8},data:[7u8;128]}}}
 fn main(sink root:RootCap)->i32{
 var count=0usize;let rows=[make(inout count);4];
 var x=rows[2].p;x=Pair{a:x.b,b:x.a};
 if x.a!=2u8 || x.b!=1u8 || count!=1usize || rows[3].data[127]!=7u8{return 1i32;} 0i32
 }",
    );
    run(&d);
}
#[test]
fn sandbox_failure() {
    let d = temp();
    let driver = r"
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argv;
    const uint8_t policy[] = {1,2,0,0};
    return __silex_sandbox_init(policy, argc==1 ? sizeof policy : 1);
}
";
    std::fs::write(
        d.0.join("startup.c"),
        format!("{}\n{driver}", silex_codegen_mlir::SANDBOX_RUNTIME),
    )
    .unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args([
                "-D_GNU_SOURCE",
                "-DSILEX_STDIO",
                "-Wall",
                "-Wextra",
                "-Werror",
                "startup.c",
                "-o",
                "startup"
            ])
            .status()
            .unwrap()
            .success()
    );
    // Force a stale writable result on a full blocking pipe.
    let race = r"
#include <poll.h>
static int stale(struct pollfd *p, nfds_t n, int timeout) {
    (void)n; (void)timeout; p->revents=POLLOUT; return 1;
}
#define poll stale
";
    std::fs::write(
        d.0.join("race.c"),
        format!("{race}\n{}\n{driver}", silex_codegen_mlir::SANDBOX_RUNTIME),
    )
    .unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args(["-D_GNU_SOURCE", "-DSILEX_STDIO", "race.c", "-o", "race"])
            .status()
            .unwrap()
            .success()
    );
    let test = r"
import os, subprocess, signal
def check(args, fd):
    p = subprocess.run(['./startup']+args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=fd, timeout=3)
    assert p.returncode == 126, p
    return p.stderr
assert check([], subprocess.PIPE) == b'silex-sandbox: stage=fifo errno=22\n'
assert check(['bad'], subprocess.PIPE) == b'silex-sandbox: stage=policy errno=22\n'
for full in (True,False):
    r,w=os.pipe()
    if full:
        os.set_blocking(w,False)
        try:
            while True: os.write(w,b'x'*4096)
        except BlockingIOError: pass
        os.set_blocking(w,True)
    else:
        os.close(r)
    check([],w)
    if full:
        # Simulate another writer consuming all space after poll.
        signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGALRM])
        p=subprocess.run(['./race'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=w,timeout=3)
        assert p.returncode==126,p
    assert os.get_blocking(w)
    if full: os.close(r)
    os.close(w)
";
    assert!(
        Command::new("python3")
            .current_dir(&d.0)
            .args(["-c", test])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn no_dynamic_wipe_import() {
    let d = temp();
    d.source(r#"export "C" fn clear(inout buf:MutSlice[u8]){secure_zero(inout buf);}"#);
    for backend in BACKENDS {
        d.run(&["build", "m.sx", backend, "--emit=obj"], "", None);
        let o = Command::new("nm")
            .current_dir(&d.0)
            .args(["-u", "m.o"])
            .output()
            .unwrap();
        let symbols = String::from_utf8_lossy(&o.stdout);
        assert!(
            o.status.success() && !symbols.contains("memset") && !symbols.contains("bzero"),
            "{symbols}"
        );
    }
}

fn dead_local(helper: bool, wasm: bool) -> String {
    let entry = if wasm {
        r#"export "C" fn wipe()"#
    } else {
        "fn main(sink root:RootCap)"
    };
    let call = if helper { "clear" } else { "secure_zero" };
    let def = if helper {
        "fn clear(inout b:MutSlice[u8]){secure_zero(inout b);}"
    } else {
        ""
    };
    format!("{def} {entry}{{var b=[9u8;64];{call}(inout b[..]);}}")
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn linked_dead_local() {
    let d = temp();
    for helper in [false, true] {
        d.source(&dead_local(helper, false));
        for backend in ["--dev", "--release", "-O2"] {
            if backend == "-O2" {
                // The normal release profile is O3. Also link the same
                // release LLVM IR at O2 with an ordinary C entry point.
                d.source(&dead_local(helper, true));
                d.run(&["build", "m.sx", "--release", "--emit=llvm-ir"], "", None);
                std::fs::write(
                    d.0.join("entry.c"),
                    "extern void wipe(void); int main(void){wipe();}",
                )
                .unwrap();
                assert!(
                    Command::new("clang")
                        .current_dir(&d.0)
                        .args([
                            "-O2",
                            "-Wno-override-module",
                            "m.ll",
                            "entry.c",
                            "-o",
                            "out/m"
                        ])
                        .status()
                        .unwrap()
                        .success()
                );
            } else {
                build(&d, backend, None);
            }
            let o = Command::new("otool")
                .current_dir(&d.0)
                .args(["-tvV", "out/m"])
                .output()
                .unwrap();
            let asm = String::from_utf8_lossy(&o.stdout);
            assert!(o.status.success(), "{asm}");
            if backend == "--dev" {
                assert!(
                    asm.contains("stlrb")
                        && asm.contains("#0x40")
                        && asm.contains("#0x1")
                        && asm.contains("b.eq")
                        && (helper || asm.contains("#0x3f")),
                    "{asm}"
                );
            } else {
                let zeros = asm.split_once("movi.2d").unwrap().1;
                for dst in ["[sp]", "[sp, #0x10]", "[sp, #0x20]", "[sp, #0x30]"] {
                    assert!(zeros.contains(&format!("str\tq0, {dst}")), "{asm}");
                }
            }
        }
    }
}
#[test]
fn wasm_dead_local() {
    if Command::new("wasm-ld").arg("--version").output().is_err() {
        return;
    }
    let d = temp();
    for helper in [false, true] {
        d.source(&dead_local(helper, true));
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--emit=wasm",
                "--require-wasm-tools",
            ],
            "wasm32-unknown-unknown",
            None,
        );
        let bytes = std::fs::read(d.0.join("m.wasm")).unwrap();
        // i64.const 0 followed by i64.store, or a 64-byte memory.fill.
        let stores = bytes.windows(3).filter(|x| *x == [0x42, 0, 0x37]).count();
        assert!(
            stores == 8
                || bytes
                    .windows(7)
                    .any(|w| w == [0x41, 0, 0x41, 0xc0, 0, 0xfc, 0x0b]),
            "{stores}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn nested_seatbelt() {
    let d = temp();
    let driver = r#"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
int main(void) {
    // An already-confined launcher can reject the first call itself.
    // Suppress the outer launcher's own diagnostics only.
    int original = dup(2);
    int null_fd = open("/dev/null",O_WRONLY);
    if (original < 0 || null_fd < 0 || dup2(null_fd,2)<0) return 3;
    char *message = NULL;
    (void)sandbox_init("(version 1) (allow default)", 0, &message);
    if (message) sandbox_free_error(message);
    if (dup2(original,2)<0 || close(original) || close(null_fd)) return 4;
    const uint8_t policy[] = {1,0,0,0};
    return __silex_sandbox_init(policy,sizeof policy);
}
"#;
    std::fs::write(
        d.0.join("nested.c"),
        format!("{}\n{driver}", silex_codegen_mlir::SANDBOX_RUNTIME),
    )
    .unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args(["-Wall", "-Wextra", "-Werror", "nested.c", "-o", "nested"])
            .status()
            .unwrap()
            .success()
    );
    let out = Command::new(d.0.join("nested")).output().unwrap();
    assert_eq!(out.status.code(), Some(126));
    assert_eq!(out.stderr, b"silex-sandbox: stage=seatbelt errno=1\n");
}

#[test]
fn wipe_requires_exclusive_unsigned_slice() {
    let d = temp();
    for backend in BACKENDS {
        for (buf, code) in [
            ("var b=[1i32;4];secure_zero(inout b[..]);", "E0202"),
            ("let b=[1u8;4];secure_zero(inout b[..]);", "E0205"),
            ("var b=[1u8;4];secure_zero(b[..]);", "E0112"),
        ] {
            d.source(&format!("fn main(sink root:RootCap){{{buf}}}"));
            build(&d, backend, Some(code));
        }
    }
}
