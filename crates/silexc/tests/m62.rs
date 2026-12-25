#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use wasi::{Temp, temp};

#[test]
fn isolation() {
    let d = temp();
    d.source("fn main(sink root:RootCap){}");
    run(&d, false, 0);
    let image = fs::read(d.0.join("out/m")).unwrap();
    for name in [
        "__silex_proc_",
        "__silex_sandbox_",
        "posix_spawn",
        "waitpid",
        "sandbox_init",
        "proc_pidinfo",
        "fexecve",
        "prctl",
    ] {
        assert!(
            !image.windows(name.len()).any(|w| w == name.as_bytes()),
            "{name}"
        );
    }
    d.grant(r#""Sandbox""#);
    d.source(r#"export "C" fn dup2(){} fn main(sink root:RootCap){}"#);
    d.run(&["check", "m.sx"], "", Some("E0505"));
}

fn run(d: &Temp, release: bool, expected: i32) {
    let mut args = vec!["build", "m.sx", "--emit=exe", "--out", "out", "--no-cache"];
    if release {
        args.push("--release");
    }
    d.run(&args, "", None);
    let path = d.0.join("out/m");
    assert_eq!(Command::new(path).status().unwrap().code(), Some(expected));
}
fn proc_source(d: &Temp, path: &str, body: &str) {
    let policy = format!("Proc[Exec({path:?})]");
    d.grant(&format!("{policy:?}"));
    d.source(&format!(
        "fn main(sink root:RootCap)->i32{{let c:cap {policy}=cap_proc(root); {body} }}"
    ));
}
// A checkout under /tmp is deliberately outside the trusted path set.
// Keep the same end-to-end assertions there with canonical system tools.
fn helper(d: &Temp, system: &str) -> (String, Option<Temp>) {
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .canonicalize()
        .unwrap();
    if base
        .ancestors()
        .any(|p| fs::metadata(p).unwrap().permissions().mode() & 0o022 != 0)
    {
        return (
            fs::canonicalize(system).unwrap().to_str().unwrap().into(),
            None,
        );
    }
    let path = base.join(d.0.file_name().unwrap());
    fs::create_dir(&path).unwrap();
    let src = path.join("child.c");
    fs::write(
        &src,
        r"#include <unistd.h>
int main(int argc,char **argv,char **env){
 if (*env || !argv[0] || argv[0][0]!='/') return 87;
 if(argc>1){sleep(30);return 88;}
 char b[3];int n=read(0,b,3);
 return n<0 || (n && write(1,b,n)!=n);
}",
    )
    .unwrap();
    let exe = path.join("child");
    assert!(
        Command::new("clang")
            .arg(src)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap()
            .success()
    );
    (exe.to_str().unwrap().into(), Some(Temp(path)))
}
#[test]
fn spawn() {
    let d = temp();
    let (path, _fixture) = helper(&d, "/usr/bin/true");
    proc_source(
        &d,
        &path,
        r#"
    let a=b"";let r=proc_spawn(c,a[..]);
    let h=match sink r{Ok(x)=>sink x,Err(e)=>return e};
    match proc_wait(sink h){Ok(x)=>if x.kind==0u8{x.code}else{90i32},Err(e)=>e}
    "#,
    );
    for release in [false, true] {
        run(&d, release, 0);
    }
}

#[test]
fn sandbox() {
    let d = temp();
    let root = d.0.canonicalize().unwrap();
    fs::write(root.join("file"), "abc").unwrap();
    let policy = format!("Fs[ReadOnly, Root({:?})]", root.to_str().unwrap());
    d.grant(&format!("\"Sandbox\",{policy:?}"));
    d.source(
        &r#"fn main(sink root:RootCap)->i32{
 let c:cap POLICY=cap_fs(root);
 let path=b"file"; let r=fs_open(c,path[..],FS_OPEN_READ);
 var h=match sink r{Ok(x)=>sink x,Err(e)=>return e};
 var arr=[0u8;3];let buf:MutSlice[u8]=arr[..];
 let n=match fs_read(inout h,inout buf){Ok(v)=>v,Err(_)=>0usize};
 let _=fs_close(sink h);
 if n==3usize && buf[2]==99u8{42i32}else{90i32}
 }"#
        .replace("POLICY", &policy),
    );
    for release in [false, true] {
        run(&d, release, 42);
    }
}

#[test]
fn kill() {
    let d = temp();
    let (path, _fixture) = helper(&d, "/bin/sleep");
    proc_source(
        &d,
        &path,
        r"
 let a=[51u8,48u8,0u8];let r=proc_spawn(c,a[..]);
 let h=match sink r{Ok(x)=>sink x,Err(e)=>return e};
 match proc_kill(sink h){Ok(x)=>if x.kind==1u8{x.code}else{80i32},Err(e)=>e}
 ",
    );
    for release in [false, true] {
        run(&d, release, 9);
    }
}

#[test]
fn pipes() {
    let d = temp();
    let (path, _fixture) = helper(&d, "/bin/cat");
    proc_source(
        &d,
        &path,
        r#"
 let p=proc_pipe(c); let a=match sink p{Ok(x)=>sink x,Err(e)=>return e};
 let PipePair{reader:input,writer:w}=sink a;
 let q=proc_pipe(c); let b=match sink q{Ok(x)=>sink x,Err(_)=>trap()};
 let PipePair{reader:r,writer:output}=sink b;
 let t=proc_pipe(c); let z=match sink t{Ok(x)=>sink x,Err(_)=>trap()};
 let PipePair{reader:err,writer:errors}=sink z;
 var wr=sink w;var rd=sink r;
 let args=b"";let child=proc_spawn_io(c,args[..],sink input,sink output,sink errors);
 let h=match sink child{Ok(x)=>sink x,Err(_)=>trap()};
 let data=b"abc";let sent=match pipe_write(inout wr,data[..]){Ok(n)=>n,Err(_)=>trap()};
 let _=pipe_write_close(sink wr);
 var arr=[0u8;3];let buf:MutSlice[u8]=arr[..];
 let got=match pipe_read(inout rd,inout buf){Ok(n)=>n,Err(_)=>trap()};
 let _=pipe_read_close(sink rd);let _=pipe_read_close(sink err);
 let exit=match proc_wait(sink h){Ok(x)=>x,Err(_)=>trap()};
 if sent==3u64 && got==3u64 && buf[0]==97u8 && buf[2]==99u8 && exit.kind==0u8{exit.code}else{89i32}
 "#,
    );
    for release in [false, true] {
        run(&d, release, 0);
    }
}

#[test]
fn handle_rejections() {
    let d = temp();
    let p = r#"Proc[Exec("/bin/a")]"#;
    d.grant(&format!("{p:?}"));
    for k in ["PipeRead", "PipeWrite", "ProcessHandle", "PipePair"] {
        d.source(&format!("fn f(sink h:{k}[{p}]){{}}"));
        d.run(&["check", "m.sx"], "", Some("E0301"));
        for space in ["enclave", "gpu", "dma_shared"] {
            d.source(&format!(
                "fn f(sink h:{k}[{p}]@{space})->{k}[{p}]@{space}{{sink h}}"
            ));
            d.run(&["check", "m.sx"], "", Some("E0401"));
        }
    }
    for (src, code) in [
        (
            r#"export "C" fn f(sink h:ProcessHandle[P]){let _=proc_wait(sink h);}"#,
            "E0601",
        ),
        (
            "fn f(sink h:PipeRead[P]){let _=pipe_read_close(sink h);let _=pipe_read_close(sink h);}",
            "E0302",
        ),
        (
            r#"export "C" fn waitpid(){} fn f(sink h:ProcessHandle[P]){let _=proc_wait(sink h);}"#,
            "E0505",
        ),
        (
            "fn f(let c:cap P,let a:Slice[u8]@enclave)->Result[ProcessHandle[P],i32]{proc_spawn(c,a)}",
            "E0401",
        ),
    ] {
        d.source(
            &src.replace("[P]", &format!("[{p}]"))
                .replace("cap P", &format!("cap {p}")),
        );
        d.run(&["check", "m.sx"], "", Some(code));
    }
}

#[test]
fn policy() {
    use silex_ast::{CapKind, policy_subsumes, valid_exec_path};
    for path in [
        "",
        "/",
        "relative",
        "//a",
        "/a/",
        "/a//b",
        "/../a",
        "/./x",
        "/a/..",
        "/a b",
        "/a\n",
        "/a\0",
        "/a\\b",
        "/a\"b",
        "/é",
        &format!("/{}", "a".repeat(256)),
    ] {
        assert!(!valid_exec_path(path), "{path:?}");
    }
    assert!(valid_exec_path(&format!("/{}", "a".repeat(255))));
    let a = CapKind::ProcExec("/bin/a".into());
    let b = CapKind::ProcExec("/bin/b".into());
    for k in [a.clone(), CapKind::Sandbox] {
        assert_eq!(CapKind::parse(&k.as_str()), Some(k.clone()));
        assert!(policy_subsumes(&k, &k));
        assert!(!k.wasi_allows(&k));
        assert!(!policy_subsumes(&k, &b));
    }
    let d = temp();
    d.source("fn main(sink root:RootCap){}");
    for invalid in [r#"Proc[Exec("a")]"#, r#"Proc[Exec("/a/../b")]"#] {
        d.grant(&format!("{invalid:?}"));
        d.run(&["check", "m.sx"], "", Some("E0509"));
    }
    for grant in [a.as_str(), "Sandbox".into()] {
        d.grant(&format!("{grant:?}"));
        d.run(&["check", "m.sx"], "", None);
        d.run(&["check", "m.sx"], "wasm32-wasip1", Some("E0604"));
        for cmd in [
            &["build", "m.sx", "--emit=lib"][..],
            &["build", "m.sx", "--emit=obj"],
            &["test", "m.sx"],
            &["check", "m.sx", "--freestanding"],
        ] {
            d.run(cmd, "", Some("E0604"));
        }
    }
}

#[test]
fn union() {
    let d = temp();
    fs::create_dir_all(d.0.join("vendor/b")).unwrap();
    d.source("import b.lib {f}; fn main(sink root:RootCap){f();}");
    fs::write(d.0.join("vendor/b/lib.sx"), "module b.lib pub fn f(){}").unwrap();
    let p = r#"Proc[Exec("/bin/a")]"#;
    let rw = r#"Fs[ReadWrite, Root("/data")]"#;
    for (root, dep) in [
        (p, rw),
        (rw, p),
        ("Sandbox", p),
        ("Sandbox", "Net"),
        ("Sandbox", r#"Net[AllowHost("a")]"#),
        ("Sandbox", r#"Net[Listen("127.0.0.1:80")]"#),
        ("Clock", "Sandbox"),
    ] {
        // Give the root both grants so this test reaches native compatibility checks.
        fs::write(d.0.join("silex.toml"),format!("[policy]\ncapabilities=[{root:?},{dep:?}]\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{dep:?}]}}")).unwrap();
        fs::write(
            d.0.join("vendor/b/silex.toml"),
            format!("[policy]\ncapabilities=[{dep:?}]"),
        )
        .unwrap();
        if dep == "Sandbox" {
            d.run(&["lock", "."], "", Some("E0503"));
        } else {
            d.run(&["lock", "."], "", None);
            d.run(&["build", "--locked", "--emit=exe", "."], "", Some("E0604"));
        }
    }
    // Root granting Sandbox on a dependency edge must fail with E0503 even if dep requests nothing.
    fs::write(d.0.join("silex.toml"), "[policy]\ncapabilities=[\"Clock\"]\n[dependencies]\nb={path=\"vendor/b\",capabilities=[\"Sandbox\"]}").unwrap();
    fs::write(d.0.join("vendor/b/silex.toml"), "[policy]\ncapabilities=[]").unwrap();
    d.run(&["lock", "."], "", Some("E0503"));
}

fn harness(d: &Temp, unit: &str, body: &str) -> std::path::PathBuf {
    let src = d.0.join("probe.c");
    let exe = d.0.join("probe");
    fs::write(&src, format!("{unit}\n#include <assert.h>\n{body}")).unwrap();
    let o = silex_codegen_mlir::clang_driver(None)
        .unwrap()
        .args([
            "-O2",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            if cfg!(target_os = "macos") {
                "-D_DARWIN_C_SOURCE"
            } else {
                "-D_GNU_SOURCE"
            },
        ])
        .arg(src)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    exe
}

#[test]
fn sandbox_kernel() {
    let d = temp();
    let exe = harness(
        &d,
        silex_codegen_mlir::SANDBOX_RUNTIME,
        r#"
int main(void) {
    uint8_t policy[] = {1,0,0,0};
    uint8_t bad[] = {1,0,1,0,1,2,0,'/','a'};
    assert(!validate(bad,sizeof bad));
    for(unsigned i=0;i<sizeof bad;i++) assert(validate(bad,i)==SX_EINVAL);
    for(unsigned i=0;i<sizeof bad;i++){
        uint8_t saved=bad[i]; bad[i]=i==8?0:99;
        assert(validate(bad,sizeof bad)==SX_EINVAL);bad[i]=saved;
    }
    assert(open("/etc/passwd",O_RDONLY)>=3);
    int high=fcntl(0,F_DUPFD,100);
    assert(high>=100);
    close(0);
    if(__silex_sandbox_init(policy,sizeof policy))return 126;
    if(fcntl(high,F_GETFD)!=-1 || errno!=EBADF)return 91;
    char c;
    if(read(0,&c,1)!=0 || write(1,"x",1)!=1 || write(2,"x",1)!=1)return 92;
#ifdef __linux__
    if(checked_open(AT_FDCWD,"/usr/bin/true",O_RDONLY)>=0 || errno!=EACCES)return 93;
    if(open("/etc/passwd",O_RDONLY)>=0 || errno!=EPERM)return 94;
#else
    if(open("/etc/passwd",O_RDONLY)>=0 || (errno!=EPERM && errno!=EACCES))return 95;
#endif
    return 0;
}"#,
    );
    let out = Command::new(exe).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

#[test]
fn process_runtime() {
    let d = temp();
    let exe = harness(
        &d,
        silex_codegen_mlir::PROC_RUNTIME,
        r#"
int main(int argc,char **argv){
    assert(argc==2);
    uint64_t h,n;
    ProcExit result;
    char many[65]={0};
    assert(__silex_proc_spawn(argv[1],"x",1,&h)==SX_EINVAL);
    assert(__silex_proc_spawn(argv[1],many,65,&h)==SX_E2BIG);
    assert(__silex_proc_spawn(argv[1],many,8193,&h)==SX_E2BIG);
    assert(__silex_proc_spawn(argv[1],NULL,0,&h)==0);
    assert(__silex_proc_wait(h,&result)==0 && !result.kind && !result.code);
    assert(!result.pad[0] && !result.pad[1] && !result.pad[2]);
    assert(__silex_proc_kill(h,&result)==SX_EINVAL);
    PipePair a,b,c;
    assert(!__silex_proc_pipe(&a) && !__silex_proc_pipe(&b) && !__silex_proc_pipe(&c));
    assert(__silex_proc_spawn_io(argv[1],"x",1,a.reader,b.writer,c.writer,&h)==SX_EINVAL);
    assert(fcntl(a.reader,F_GETFD)==-1 && fcntl(b.writer,F_GETFD)==-1 && fcntl(c.writer,F_GETFD)==-1);
    assert(!__silex_proc_pipe_read(b.reader,many,1,&n) && !n);
#ifdef __linux__
    signal(SIGPIPE,SIG_IGN);
#endif
    assert(__silex_proc_pipe_write(a.writer,many,1,&n)==SX_EPIPE);
    assert(!__silex_proc_pipe_read_close(b.reader) && !__silex_proc_pipe_read_close(c.reader));
    assert(!__silex_proc_pipe_write_close(a.writer));
    close(0); close(1); close(2);
    uint64_t next;
    assert(!__silex_proc_spawn(argv[1],NULL,0,&next) && next!=h);
    assert(__silex_proc_wait(h,&result)==SX_EINVAL);
    assert(!__silex_proc_wait(next,&result) && !result.kind && !result.code);
    return 0;
}"#,
    );
    let (path, _fixture) = helper(&d, "/usr/bin/true");
    assert!(Command::new(&exe).arg(&path).status().unwrap().success());
}

#[test]
fn untrusted_executables() {
    let d = temp();
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .canonicalize()
        .unwrap();
    let dir = Temp(base.join(d.0.file_name().unwrap()));
    fs::create_dir(&dir.0).unwrap();
    let bad = dir.0.join("bad");
    let body = r#"let a=b"";let r=proc_spawn(c,a[..]);match sink r{Err(e)=>e,Ok(x)=>{let _=proc_wait(sink x);99i32}}"#;
    let native = fs::read("/usr/bin/true").unwrap();
    // First confirm a clean 0755 native binary in this directory spawns (proving ancestors are trusted).
    let good = dir.0.join("good");
    fs::write(&good, &native).unwrap();
    fs::set_permissions(&good, fs::Permissions::from_mode(0o755)).unwrap();
    proc_source(&d, good.to_str().unwrap(), body);
    run(&d, false, 99);
    for (bytes, mode) in [
        (b"#!/bin/sh\n".as_slice(), 0o755),
        (b"foreign", 0o755),
        (&native[..], 0o775),
        (&native[..], 0o4755),
    ] {
        fs::write(&bad, bytes).unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(mode)).unwrap();
        proc_source(&d, bad.to_str().unwrap(), body);
        run(&d, false, 13);
    }
    let link = dir.0.join("link");
    std::os::unix::fs::symlink("/usr/bin/true", &link).unwrap();
    proc_source(&d, link.to_str().unwrap(), body);
    run(&d, false, 13);
    let world_writable = if cfg!(target_os = "macos") {
        "/private/tmp/never-trusted"
    } else {
        "/tmp/never-trusted"
    };
    proc_source(&d, world_writable, body);
    run(&d, false, 13);
}

#[test]
fn pair_shape() {
    let d = temp();
    d.source("fn f(){let p=PipePair{reader:1i32,writer:2i32};let PipePair{reader,writer}=sink p;}");
    d.run(&["check", "m.sx"], "", Some("E0202"));
}

#[test]
fn verifier() {
    use silex_codegen_mlir::native_verify::{
        authorized_expected, proc_import, sandbox_descriptor, sandbox_import,
    };
    use silex_diag::{DiagBag, FileId};
    use silex_ir::IrInst;
    use silex_typeck::PackageId;
    for name in [
        "syscall",
        "snprintf",
        "__snprintf_chk",
        "socket",
        "execve",
        "pthread_create",
    ] {
        assert!(!proc_import(name, silex_ir::HOST) && !sandbox_import(name, silex_ir::HOST));
    }
    assert!(!proc_import("open", silex_ir::HOST) && !sandbox_import("openat", silex_ir::HOST));
    assert!(proc_import("waitpid", silex_ir::HOST) && !sandbox_import("waitpid", silex_ir::HOST));
    assert_eq!(
        proc_import("openat", silex_ir::HOST),
        cfg!(target_os = "macos")
    );
    assert_eq!(
        sandbox_import("open", silex_ir::HOST),
        cfg!(target_os = "macos")
    );
    let mut d = DiagBag::new();
    let module=silex_parser::parse_module(FileId(0),r#"module m
 fn start(let c:cap Proc[Exec("/bin/a")],let argv:Slice[u8])->Result[ProcessHandle[Proc[Exec("/bin/a")]],i32]{proc_spawn(c,argv)}
 "#,&mut d).unwrap();
    let policy = silex_typeck::BuildPolicy::parse(
        r#"[policy]
capabilities=["Proc[Exec(\"/bin/a\")]"]"#,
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
    p.executable = true;
    let ir = silex_ir::lower_program(&p, &mut d).unwrap();
    assert!(
        authorized_expected(&p, &ir)
            .unwrap()
            .externs
            .contains("__silex_proc_spawn")
    );
    let mut forged = ir.clone();
    forged
        .rodata
        .iter_mut()
        .find(|v| v.as_slice() == b"/bin/a\0")
        .unwrap()[5] = b'b';
    assert!(authorized_expected(&p, &forged).is_err());
    let mut forged = ir.clone();
    for i in forged
        .functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
    {
        if let IrInst::Proc(_, policy, _) = &mut i.kind {
            *policy = silex_ast::CapKind::ProcExec("/bin/b".into());
        }
    }
    assert!(authorized_expected(&p, &forged).is_err());
    p.package_policies
        .get_mut(&PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&p, &ir).is_err());
    let m = p.package_policies.get_mut(&PackageId::Root).unwrap();
    m.capabilities.insert(silex_ast::CapKind::Sandbox);
    m.capabilities
        .insert(silex_ast::CapKind::fs(silex_ast::FsMode::ReadOnly, "/a".into()).unwrap());
    assert_eq!(
        sandbox_descriptor([&p]).unwrap(),
        [1, 0, 1, 0, 1, 2, 0, b'/', b'a']
    );
}

// Simulate a second writable mapping over the page containing the descriptor.
#[test]
fn linked_policy() {
    use silex_codegen_mlir::native_verify::{RuntimeUnits, verify_linked_program};
    let d = temp();
    d.grant(r#""Sandbox""#);
    d.source("fn main(sink root:RootCap){}");
    d.run(&["build", "m.sx", "--emit=exe", "--out", "out"], "", None);
    let mut bytes = fs::read(d.0.join("out/m")).unwrap();
    let verify = |data: &[u8], policy: &[u8]| {
        verify_linked_program(
            data,
            silex_ir::HOST,
            RuntimeUnits {
                sandbox: true,
                ..Default::default()
            },
            policy,
        )
    };
    let policy = [1, 0, 0, 0];
    verify(&bytes, &policy).unwrap();
    assert!(verify(&bytes, &[1, 0, 1, 0]).is_err());
    if cfg!(target_os = "macos") {
        let segment = bytes.windows(7).position(|w| w == b"__DATA\0").unwrap() - 8;
        let text = bytes.windows(7).position(|w| w == b"__TEXT\0").unwrap() - 8;
        bytes.copy_within(text + 24..text + 40, segment + 24);
    } else {
        let start = usize::from_le_bytes(bytes[32..40].try_into().unwrap());
        let count = usize::from(u16::from_le_bytes(bytes[56..58].try_into().unwrap()));
        let stack = bytes[start..start + count * 56]
            .chunks_exact_mut(56)
            .find(|h| h[..4] == 0x6474_e551u32.to_le_bytes())
            .unwrap();
        stack[..4].copy_from_slice(&1u32.to_le_bytes());
        stack[4..8].copy_from_slice(&6u32.to_le_bytes());
        stack[40..48].copy_from_slice(&0x4000_0000u64.to_le_bytes());
    }
    assert!(verify(&bytes, &policy).is_err());
}
