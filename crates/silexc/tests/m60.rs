#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::{fs, process::Command};
use wasi::{RW, Temp, temp};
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
fn entry() {
    let d = temp();
    d.source("fn main(sink root:RootCap)->i32 { 42i32 }");
    for release in [false, true] {
        build(&d, release, &[], None);
        let exe = d.0.join("out/m");
        assert_eq!(
            fs::metadata(&exe).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(Command::new(exe).status().unwrap().code(), Some(42));
    }
}

fn source(d: &Temp, src: &str) {
    let root = d.0.canonicalize().unwrap();
    let root = root.to_str().unwrap();
    d.grant(&RW.replace('/', root));
    d.source(&src.replace("ROOT", root));
}
fn run(d: &Temp, release: bool, expected: i32) {
    build(d, release, &[], None);
    let exe = d.0.join("out/m");
    let bytes = fs::read(&exe).unwrap();
    for name in ["__silex_net_", "__silex_reactor_", "socket", "syscall"] {
        assert!(
            !bytes.windows(name.len()).any(|w| w == name.as_bytes()),
            "{name}"
        );
    }
    assert_eq!(Command::new(exe).status().unwrap().code(), Some(expected));
}
#[test]
fn roundtrip() {
    let d = temp();
    source(
        &d,
        r#"
linear struct Owned {h:FileHandle[ReadWrite,Root("ROOT")]}
trait Wrapped {fn sync(let self,inout owner:Owned)->Result[(),i32];}
impl Wrapped for Disk {fn sync(let self,inout owner:Owned)->Result[(),i32]{fs_sync(inout owner.h)}}
trait Flush {fn flush(let self,inout h:FileHandle[ReadWrite,Root("ROOT")])->Result[(),i32];}
struct Disk {}
impl Flush for Disk {fn flush(let self,inout h:FileHandle[ReadWrite,Root("ROOT")])->Result[(),i32]{fs_sync(inout h)}}
fn count(let r:Result[usize,i32])->usize{match r{Ok(n)=>n,Err(_)=>trap()}}
fn main(sink root:RootCap)->i32 {
 let fs:cap Fs[ReadWrite,Root("ROOT")]=cap_fs(root);
 let path=b"file"; let data=b"abc"; let z=b"z"; let r=fs_open(fs,path[..],FS_OPEN_CREATE|FS_OPEN_EXCL|FS_OPEN_READ|FS_OPEN_WRITE);
 var h=match sink r{Ok(x)=>sink x,Err(e)=>return e};
 let n=count(fs_write(inout h,data[..]));
 let p=count(fs_pwrite(inout h,1u64,z[..]));
 let disk=Disk{};
 let sync=disk.flush(inout h);
 var arr=[0u8;3];
 let buf:MutSlice[u8]=arr[..];
 let empty:MutSlice[u8]=buf[0usize..0usize];
 let zero=count(fs_read(inout h,inout empty));
 let eof=count(fs_read(inout h,inout buf));
 let got=count(fs_pread(inout h,0u64,inout buf));
 let close=fs_close(sink h);
 if zero!=0usize || n!=3usize || p!=1usize || eof!=0usize || got!=3usize || buf[1]!=122u8{return 88i32;}
 match sync{Err(e)=>e,Ok(_)=>match close{Err(e)=>e,Ok(_)=>0i32}}
}
test "pure" {if 1u32!=1u32{trap();}}
"#,
    );
    for release in [false, true] {
        run(&d, release, 0);
        assert_eq!(fs::read(d.0.join("file")).unwrap(), b"azc");
        fs::remove_file(d.0.join("file")).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        cmd.current_dir(&d.0)
            .env("TMPDIR", &d.0)
            .env("SILEX_CACHE_DIR", "")
            .args(["test", "--no-cache", "m.sx"]);
        if release {
            cmd.arg("--release");
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }
}

const MAIN: &str = "fn main(sink root:RootCap){}";
#[test]
fn rejects() {
    let d = temp();
    for (src, code) in [
        ("fn f(sink h:H){}", "E0301"),
        (
            "fn f(sink h:H,let done:bool){if done{let _=fs_close(sink h);}}",
            "E0301",
        ),
        (
            "fn f(sink h:H,sink j:H){var x=sink h;x=sink j;let _=fs_close(sink x);}",
            "E0303",
        ),
        ("fn f(sink h:H){let h=1u8;}", "E0306"),
        (
            r#"fn f(let c:cap Fs[ReadWrite,Root("ROOT")],let p:Slice[u8]){fs_open(c,p,1u32);}"#,
            "E0309",
        ),
        (
            r#"fn f(let c:cap Fs[ReadOnly,Root("ROOT")],let p:Slice[u8])->Result[H,i32]{fs_open(c,p,1u32+1u32)}"#,
            "E0510",
        ),
        (
            "fn f(sink h:H){let _=fs_close(sink h);let _=fs_close(sink h);}",
            "E0302",
        ),
        (
            "fn f(inout h:H,let b:Slice[u8]){let _=fs_write(inout h,b);}",
            "E0510",
        ),
        (
            "fn f(inout h:H,let b:Slice[u8]){let _=fs_pwrite(inout h,0u64,b);}",
            "E0510",
        ),
        ("fn f(inout h:H){let _=fs_sync(inout h);}", "E0510"),
        (
            r#"fn f(let c:cap Fs[ReadOnly,Root("ROOT")],let p:Slice[u8]){let _=fs_open(c,p,FS_OPEN_READ|FS_OPEN_WRITE);}"#,
            "E0510",
        ),
        ("fn f(sink h:H)->SECOND{sink h}", "E0510"),
        (
            "fn f(inout h:H,inout b:MutSlice[u8]@enclave){let _=fs_read(inout h,inout b);}",
            "E0401",
        ),
        (
            "fn f(inout h:H,let off:u64@enclave,inout b:MutSlice[u8]){let _=fs_pread(inout h,off,inout b);}",
            "E0401",
        ),
        (
            r#"fn f(let c:cap Fs[ReadOnly,Root("ROOT")],let p:Slice[u8]@enclave)->Result[H,i32]{fs_open(c,p,1u32)}"#,
            "E0401",
        ),
        (
            r#"fn f(let c:cap Fs[ReadOnly,Root("ROOT")],let p:Slice[u8],let flags:u32@enclave)->Result[H,i32]{fs_open(c,p,flags)}"#,
            "E0401",
        ),
        ("fn f(sink h:H@enclave)->H@enclave{sink h}", "E0401"),
        (
            r#"export "C" fn f(sink h:H){let _=fs_close(sink h);}"#,
            "E0601",
        ),
        ("struct Bad{h:H} fn f(sink b:Bad)->Bad{sink b}", "E0307"),
        ("fn f(sink h:[H;2])->[H;2]{sink h}", "E0310"),
        (
            r#"export "C" fn fstat(){} fn f(sink h:H){let _=fs_close(sink h);}"#,
            "E0505",
        ),
    ] {
        source(
            &d,
            &format!(
                "{} {MAIN}",
                src.replace('H', r#"FileHandle[ReadOnly,Root("ROOT")]"#)
                    .replace("SECOND", r#"FileHandle[ReadOnly,Root("ROOT/a")]"#)
            ),
        );
        for release in [false, true] {
            build(&d, release, &[], Some(code));
        }
    }
}
#[test]
fn targets_and_interposition() {
    let d = temp();
    for release in [false, true] {
        source(
            &d,
            &format!(
                r#"fn f(sink h:FileHandle[ReadWrite,Root("ROOT")]){{let _=fs_close(sink h);}} {MAIN}"#
            ),
        );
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
        source(
            &d,
            r#"fn f(sink h:FileHandle[ReadWrite,Root("ROOT")]){let _=fs_close(sink h);} export "C" fn fstat(){}"#,
        );
        for kind in ["--emit=obj", "--emit=lib"] {
            build(&d, release, &[kind], Some("E0505"));
        }
    }
}
#[test]
fn trusted_ffi_is_not_an_executable_input() {
    let d = temp();
    fs::write(
        d.0.join("silex.toml"),
        r#"[policy]
capabilities=["Unsafe"]
trusted_ffi_files=["m.sx"]
[[ffi_imports]]
symbol="host_cb"
caps=["Unsafe"]
params=["let u64@host"]
"#,
    )
    .unwrap();
    d.source(&format!(
        r#"extern "C" cap(Unsafe){{fn host_cb(let n:u64);}} {MAIN}"#
    ));
    for release in [false, true] {
        build(&d, release, &[], Some("E0607"));
    }
}
#[test]
fn confinement() {
    use std::os::unix::fs::symlink;
    let d = temp();
    fs::create_dir(d.0.join("sub")).unwrap();
    fs::write(d.0.join("sub/file"), b"ok").unwrap();
    fs::write(d.0.join("protected"), b"sentinel").unwrap();
    fs::hard_link(d.0.join("protected"), d.0.join("hard")).unwrap();
    symlink("sub", d.0.join("link")).unwrap();
    symlink("protected", d.0.join("leaf")).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(d.0.join("pipe"))
            .status()
            .unwrap()
            .success()
    );
    let mut src = String::from(
        r#"
fn attempt(let c:cap Fs[ReadWrite,Root("ROOT")],let name:Slice[u8],let flags:u32)->i32{
 let r=fs_open(c,name,flags);
 match sink r {Err(e)=>e,Ok(h)=>match fs_close(sink h){Ok(_)=>0i32,Err(e)=>e}}
}
fn ro(let c:cap Fs[ReadOnly,Root("ROOT/sub")],let name:Slice[u8],let flags:u32)->i32{
 let r=fs_open(c,name,flags);
 match sink r {Err(e)=>e,Ok(h)=>match fs_close(sink h){Ok(_)=>0i32,Err(e)=>e}}
}
fn err(let r:Result[usize,i32])->i32{match r{Err(e)=>e,Ok(_)=>0i32}}
fn main(sink root:RootCap)->i32{
 let fs:cap Fs[ReadWrite,Root("ROOT")]=cap_fs(root);
"#,
    );
    for (i, (path, flags, code)) in [
        ("../escape", 1, 22),
        ("/abs", 1, 22),
        ("a//b", 1, 22),
        (r"a\0b", 1, 22),
        ("a/", 1, 22),
        ("./a", 1, 22),
        (r"a\\b", 1, 22),
        ("link/file", 1, 40),
        ("leaf", 18, 40),
        ("pipe", 18, 1),
        ("hard", 18, 1),
        ("sub", 1, 1),
        ("missing", 1, 2),
        ("sub/file", 14, 17),
        ("sub/file", 0, 22),
        ("sub/file", 64, 22),
        ("sub/file", 5, 22),
        ("sub/file", 10, 22),
        ("sub/file", 50, 22),
        ("sub/file", 1, 0),
        ("sub/file", 18, 0),
    ]
    .iter()
    .enumerate()
    {
        write!(
            src,
            r#"let a{i}=b"{path}";if attempt(fs,a{i}[..],{flags}u32)!={code}i32{{return {}i32;}}"#,
            i + 1
        )
        .unwrap();
    }
    src.push_str(
        r#"
 let file=b"file";
 let read:cap Fs[ReadOnly,Root("ROOT/sub")]=cap_fs(root);
 if ro(read,file[..],2u32)!=13i32 || ro(read,file[..],1u32)!=0i32{return 80i32;}
 let child:cap Fs[ReadOnly,Root("ROOT/link")]=attenuate(fs);
 let r=fs_open(child,file[..],1u32);
 let code=match sink r{Err(e)=>e,Ok(h)=>{let _=fs_close(sink h);0i32}};
 if code!=40i32{return 81i32;}
 let write:cap Fs[ReadWrite,Root("ROOT/sub")]=cap_fs(root);
 let opened=fs_open(write,file[..],35u32);
 var h=match sink opened{Ok(x)=>sink x,Err(e)=>return e};
 var arr=[0u8;2];let buf:MutSlice[u8]=arr[..];
 let a=err(fs_pwrite(inout h,0u64,file[..]));
 let b=err(fs_pread(inout h,9223372036854775808u64,inout buf));
 let c=err(fs_pread(inout h,9223372036854775807u64,inout buf));
 let _=fs_close(sink h);
 if a!=22i32 || b!=75i32 || c!=75i32{return 82i32;}
 0i32
}"#,
    );
    source(&d, &src);
    for release in [false, true] {
        fs::write(d.0.join("sub/file"), b"ok").unwrap();
        run(&d, release, 0);
        assert_eq!(fs::read(d.0.join("protected")).unwrap(), b"sentinel");
        assert!(fs::read(d.0.join("sub/file")).unwrap().is_empty());
    }
}

#[test]
fn dependency_handle_grants() {
    let d = temp();
    fs::create_dir_all(d.0.join("vendor/b")).unwrap();
    let handle = r#"FileHandle[ReadWrite,Root("/")]"#;
    d.source(&format!(
        "import b.lib {{pass}}; fn use_it(sink h:{handle})->{handle}{{pass(sink h)}} {MAIN}"
    ));
    fs::write(
        d.0.join("vendor/b/lib.sx"),
        format!("module b.lib pub fn pass(sink h:{handle})->{handle}{{sink h}}"),
    )
    .unwrap();
    for (own, edge) in [("", RW), (RW, ""), (RW, RW)] {
        fs::write(
            d.0.join("vendor/b/silex.toml"),
            format!("[policy]\ncapabilities=[{own}]"),
        )
        .unwrap();
        fs::write(d.0.join("silex.toml"),format!("[policy]\ncapabilities=[{RW}]\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{edge}]}}")).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .args(["lock", "."])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        for release in [false, true] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
            cmd.current_dir(&d.0)
                .env("TMPDIR", &d.0)
                .env("SILEX_CACHE_DIR", "")
                .args([
                    "build",
                    "--locked",
                    "--no-cache",
                    "--diag=json",
                    "--emit=obj",
                    ".",
                ]);
            if release {
                cmd.arg("--release");
            }
            let o = cmd.output().unwrap();
            assert_eq!(o.status.success(), own == edge, "{o:?}");
            if own != edge {
                assert!(
                    String::from_utf8_lossy(&o.stdout).contains("E0503"),
                    "{o:?}"
                );
            }
        }
    }
}

#[test]
fn per_function_authorization() {
    use silex_codegen_mlir::native_verify::authorized_expected;
    use silex_diag::{DiagBag, FileId};
    use silex_ir::IrInst;
    let mut d = DiagBag::new();
    let module = silex_parser::parse_module(
        FileId(0),
        r#"module m
 fn a(sink h:FileHandle[ReadOnly,Root("/a")]){let _=fs_close(sink h);}
 fn b(sink h:FileHandle[ReadOnly,Root("/b")]){let _=fs_close(sink h);}
 "#,
        &mut d,
    )
    .unwrap();
    let policy = silex_typeck::BuildPolicy::parse(
        &format!("[policy]\ncapabilities=[{RW}]"),
        FileId(1),
        &mut d,
    )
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
    assert!(
        authorized_expected(&p, &ir)
            .unwrap()
            .externs
            .contains("__silex_fs_close")
    );
    let mut forged = ir.clone();
    for inst in forged
        .functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
    {
        if let IrInst::Fs(_, silex_ast::CapKind::Fs { root, .. }, _) = &mut inst.kind {
            *root = if root == "/a" { "/b" } else { "/a" }.into();
        }
    }
    assert!(silex_codegen_mlir::native_verify::checked_expected(&p, &forged, &mut d).is_none());
    assert!(
        d.items()
            .iter()
            .any(|diag| diag.code == silex_diag::ErrorCode::E0607_BINARY_VERIFY_FAILED)
    );
    p.package_policies
        .get_mut(&silex_typeck::PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&p, &ir).is_err());
}

fn elf_mutations(bytes: &[u8], target: &str) {
    use silex_codegen_mlir::native_verify::verify_native_executable;
    let word = |at| usize::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let uint = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let sections = word(40);
    let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap());
    let section = |kind| {
        (0..usize::from(count))
            .map(|i| sections + i * 64)
            .find(|at| uint(at + 4) == kind)
            .unwrap()
    };
    let mut short = bytes.to_vec();
    let size = section(11) + 32;
    short[size..size + 8].copy_from_slice(&(word(size) - 24).to_le_bytes());
    assert!(verify_native_executable(&short, target, true).is_err());
    let mut resolver = bytes.to_vec();
    let rela = section(4);
    let kind = word(rela + 24) + word(rela + 32) - 24 + 8;
    let irelative = if target.starts_with("aarch64") {
        1032u32
    } else {
        37
    };
    resolver[kind..kind + 4].copy_from_slice(&irelative.to_le_bytes());
    assert!(verify_native_executable(&resolver, target, true).is_err());
    let mut duplicate = bytes.to_vec();
    let init = word(section(14) + 16);
    let glob = if target.starts_with("aarch64") {
        1025
    } else {
        6
    };
    let location = (word(rela + 24)..word(rela + 24) + word(rela + 32))
        .step_by(24)
        .find(|off| uint(off + 8) == glob)
        .unwrap();
    duplicate[location..location + 8].copy_from_slice(&init.to_le_bytes());
    assert!(verify_native_executable(&duplicate, target, true).is_err());
    let mut rpath = bytes.to_vec();
    let tag = word(section(6) + 24);
    rpath[tag..tag + 8].copy_from_slice(&29u64.to_le_bytes());
    assert!(verify_native_executable(&rpath, target, true).is_err());
}
#[test]
fn executable_gate() {
    use silex_codegen_mlir::native_verify::verify_native_executable;
    let d = temp();
    source(
        &d,
        &format!(
            r#"fn f(sink h:FileHandle[ReadWrite,Root("ROOT")]){{let _=fs_close(sink h);}} {MAIN}"#
        ),
    );
    for release in [false, true] {
        build(&d, release, &[], None);
        let bytes = fs::read(d.0.join("out/m")).unwrap();
        let target = silex_ir::HOST;
        verify_native_executable(&bytes, target, true).unwrap();
        assert!(verify_native_executable(&bytes, target, false).is_err());
        if target.ends_with("linux-gnu") {
            elf_mutations(&bytes, target);
        }
        let mut bad = bytes.clone();
        let lib = if target.ends_with("darwin") {
            "/usr/lib/libSystem.B.dylib"
        } else {
            "libc.so.6"
        };
        let index = bytes
            .windows(lib.len())
            .position(|b| b == lib.as_bytes())
            .unwrap();
        bad[index] = b'!';
        assert!(verify_native_executable(&bad, target, true).is_err());
        let mut bad = bytes.clone();
        let mut found = false;
        for (index, part) in bytes.windows(7).enumerate() {
            if part == b"pwrite\0" {
                bad[index..index + 6].copy_from_slice(b"socket");
                found = true;
            }
        }
        assert!(found && verify_native_executable(&bad, target, true).is_err());
    }
}

#[test]
fn hardened_driver_and_link_failure() {
    let d = temp();
    source(
        &d,
        &format!(
            r#"fn f(sink h:FileHandle[ReadWrite,Root("ROOT")]){{let _=fs_close(sink h);}} {MAIN}"#
        ),
    );
    let wrapper = d.0.join("clang");
    fs::write(
        &wrapper,
        r#"#!/bin/sh
set -eu
test -z "${CPATH+x}${C_INCLUDE_PATH+x}${COMPILER_PATH+x}${LIBRARY_PATH+x}${SDKROOT+x}" || exit 81
case " $* " in
 *silex_rt_fs.c*)
  test ! -e fail || exit 82
  echo ok > compiled
 ;;
esac
PATH="${PATH#*:}" exec clang "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    for release in [false, true] {
        for fail in [false, true] {
            if fail {
                fs::write(d.0.join("fail"), "").unwrap();
            }
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
            cmd.current_dir(&d.0)
                .env("SILEX_CACHE_DIR", "")
                .env("TMPDIR", &d.0)
                .env(
                    "PATH",
                    format!("{}:{}", d.0.display(), std::env::var("PATH").unwrap()),
                )
                .args([
                    "build",
                    "--emit=exe",
                    "--no-cache",
                    "--diag=json",
                    "--out",
                    "out",
                    "m.sx",
                ]);
            for key in [
                "CPATH",
                "C_INCLUDE_PATH",
                "COMPILER_PATH",
                "LIBRARY_PATH",
                "SDKROOT",
            ] {
                cmd.env(key, "invalid");
            }
            if release {
                cmd.arg("--release");
            }
            let o = cmd.output().unwrap();
            assert_eq!(o.status.success(), !fail, "{o:?}");
            if fail {
                assert!(
                    String::from_utf8_lossy(&o.stdout).contains("E0608"),
                    "{o:?}"
                );
                fs::remove_file(d.0.join("fail")).unwrap();
            } else {
                assert!(d.0.join("compiled").is_file());
                fs::remove_file(d.0.join("compiled")).unwrap();
            }
            assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
        }
    }
}

#[test]
fn main_requires_and_exe_emit_rejected() {
    let d = temp();
    fs::write(d.0.join("silex.toml"), format!("[policy]\ncapabilities=[{RW}]")).unwrap();
    d.source("fn main(sink root: RootCap) -> i32 requires false { 0 }");
    for release in [false, true] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        cmd.current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args([
                "build",
                "--emit=exe",
                "--no-cache",
                "--diag=json",
                "--out",
                "out",
                "m.sx",
            ]);
        if release {
            cmd.arg("--release");
        }
        let o = cmd.output().unwrap();
        assert!(!o.status.success(), "{o:?}");
        assert!(
            String::from_utf8_lossy(&o.stdout).contains("E0704"),
            "{o:?}"
        );
    }

    d.source(MAIN);
    for emit in ["exe,lib", "exe,header", "exe,obj"] {
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args([
                "build",
                &format!("--emit={emit}"),
                "--no-cache",
                "--diag=json",
                "--out",
                "out",
                "m.sx",
            ])
            .output()
            .unwrap();
        assert!(!o.status.success(), "{o:?}");
        assert!(
            String::from_utf8_lossy(&o.stdout).contains("E0604"),
            "{o:?}"
        );
    }
}
