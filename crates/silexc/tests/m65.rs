#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use wasi::{Temp, temp};

fn build(d: &Temp, release: bool) {
    let mut args = vec!["build", "m.sx", "--emit=exe", "--out", "out", "--no-cache"];
    if release {
        args.push("--release");
    }
    d.run(&args, "", None);
}
#[test]
fn verify_plain() {
    let d = temp();
    d.grant("");
    d.source("fn main(sink root:RootCap){}");
    for release in [false, true] {
        build(&d, release);
        let result = d.run(
            &["verify", "out/m", "--manifest", "silex.toml", "--json"],
            "",
            None,
        );
        assert!(result.contains("\"verified\":true"));
    }
}

const WORKER: &str = r"
fn main(sink root:RootCap)->i32{
 let c:Cap[Stdio]=cap_stdio(root);
 let first=stdio_take(sink c);
 let p=match sink first{Ok(x)=>sink x,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink p;
 var input:Stdin=sink stdin;var output:Stdout=sink stdout;
 let again=cap_stdio(root);
 let second=stdio_take(sink again);
 let busy=match sink second{Ok(x)=>trap(),Err(e)=>e};
 var a=[0u8;1];let buf:MutSlice[u8]=a[..];
 let n=match stdin_read(inout input,inout buf){Ok(x)=>x,Err(_)=>trap()};
 let _=stdin_close(sink input);
 let b=[buf[0];1];
 let status=match stdout_write(inout output,b[..]){Ok(_)=>0i32,Err(e)=>e};
 let _=stdout_close(sink output);
 if busy==16i32 && n==1usize{status}else{91i32}
}";
#[test]
fn streams() {
    let d = temp();
    d.grant("\"Stdio\"");
    d.source("fn main(sink root:RootCap){}");
    d.run(&["check", "m.sx"], "", Some("E0604"));
    d.grant("\"Sandbox\",\"Stdio\"");
    for ty in ["Stdin", "Stdout", "StdioPair"] {
        d.source(&format!("fn f(sink h:{ty}){{}}"));
        d.run(&["check", "m.sx"], "", Some("E0301"));
    }
    for (ty, close) in [("Stdin", "stdin_close"), ("Stdout", "stdout_close")] {
        d.source(&format!(
            "fn f(sink h:{ty}){{let _={close}(sink h);let _={close}(sink h);}}"
        ));
        d.run(&["check", "m.sx"], "", Some("E0302"));
    }
    for src in [
        "fn f(inout h:Stdin,inout b:MutSlice[u8]@enclave){let _=stdin_read(inout h,inout b);}",
        "fn f(inout h:Stdout,let b:Slice[u8]@enclave){let _=stdout_write(inout h,b);}",
    ] {
        d.source(src);
        d.run(&["check", "m.sx"], "", Some("E0401"));
    }
    let dep = temp();
    let vendor = dep.0.join("vendor/b");
    fs::create_dir_all(&vendor).unwrap();
    dep.source("import b.lib {f}; fn main(sink root:RootCap){f();}");
    fs::write(
        dep.0.join("silex.toml"),
        r#"[policy]
capabilities=["Sandbox","Stdio"]
[dependencies]
b={path="vendor/b",capabilities=[]}"#,
    )
    .unwrap();
    fs::write(vendor.join("silex.toml"), "[policy]\ncapabilities=[]").unwrap();
    fs::write(
        vendor.join("lib.sx"),
        "module b.lib pub fn f(){} fn close(sink h:Stdin){let _=stdin_close(sink h);}",
    )
    .unwrap();
    dep.run(&["lock", "."], "", None);
    dep.run(&["check", "--locked", "."], "", Some("E0503"));
    d.source(WORKER);
    for release in [false, true] {
        build(&d, release);
        let exe = d.0.join("out/m");
        for (input, output) in [
            (Stdio::null(), Stdio::piped()),
            (Stdio::piped(), Stdio::null()),
        ] {
            assert_eq!(
                Command::new(&exe)
                    .stdin(input)
                    .stdout(output)
                    .status()
                    .unwrap()
                    .code(),
                Some(126)
            );
        }
        for closed in [false, true] {
            let mut child = Command::new(&exe)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            if closed {
                drop(child.stdout.take());
            }
            child.stdin.take().unwrap().write_all(b"Q").unwrap();
            let out = child.wait_with_output().unwrap();
            assert_eq!(out.status.code(), Some(if closed { 32 } else { 0 }));
            if !closed {
                assert_eq!(out.stdout, b"Q");
            }
        }
        let report = d.run(
            &["verify", "out/m", "--manifest", "silex.toml", "--json"],
            "",
            None,
        );
        assert!(report.contains("\"stdio\""));
        let bytes = fs::read(&exe).unwrap();
        assert!(bytes.windows(12).any(|b| b == b"SILEX-POLICY"));
    }
}

#[test]
fn arithmetic() {
    let d = temp();
    d.grant("\"Declassify\"");
    d.source(
        "fn mul(let x:u64,let y:u64)->u64{wrapping_mul_u64(x,y)}
fn secret(let x:u64@enclave,let y:u64@enclave)->u64@enclave{wrapping_mul_u64(x,y)}
fn main(sink root:RootCap)->i32{let d=cap_declassify(root);
let x=18446744073709551615u64;
if mul(x,x)==1u64 && declassify(secret(x,x),d)==1u64{0i32}else{1i32}}",
    );
    for release in [false, true] {
        build(&d, release);
        assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
    }
}

#[test]
fn worker_limits() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source("fn w(let x:u32)->u32{x} fn f[T](let c:cap Thread,let x:T)->u32{let h=thread_spawn(c,w,7u32);thread_join(sink h)}
fn main(sink root:RootCap)->i32{let t=cap_thread(root);if f(t,1u32)==7u32{0i32}else{1i32}}");
    for release in [false, true] {
        build(&d, release);
        assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
    }
    d.source("fn w[T](let x:T){} fn f(let c:cap Thread){let h=thread_spawn(c,w,1u32);thread_join(sink h);}");
    d.run(&["check", "m.sx"], "", Some("E0202"));
    d.source("fn w(let x:[u8;65537]){} fn f(let c:cap Thread,let x:[u8;65537]){let h=thread_spawn(c,w,x);thread_join(sink h);}");
    d.run(&["check", "m.sx"], "", Some("E0606"));
    d.source("fn w()->[u8;65537]{[0u8;65537]} fn f(let c:cap Thread){let h=thread_spawn(c,w);let x=thread_join(sink h);}");
    d.run(&["check", "m.sx"], "", Some("E0606"));
    d.source("fn w(let x:[u8;65536]){} fn f(let c:cap Thread,let x:[u8;65536]){let h=thread_spawn(c,w,x);thread_join(sink h);}");
    d.run(&["check", "m.sx"], "", None);
    assert!(silex_typeck::layout::valid_transfer(65536, 4096));
    assert!(!silex_typeck::layout::valid_transfer(1, 8192));
}

fn denied(d: &Temp, args: &[&str], code: &str) {
    for flag in ["--json", "--diag=json"] {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .arg("verify")
            .args(args)
            .arg(flag)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        let needle = if flag == "--json" {
            format!(r#""verified":false,"error_code":"{code}""#)
        } else {
            format!(r#""code":"{code}_"#)
        };
        assert!(text.contains(&needle), "{args:?} {text}");
    }
}
const VERIFY: &[&str] = &["out/m", "--manifest", "silex.toml"];
#[test]
fn pin_and_policy() {
    let d = temp();
    d.grant("\"Clock\",\"Net\"");
    d.source("fn main(sink root:RootCap){}");
    for release in [false, true] {
        build(&d, release);
        let report = d.run(
            &["verify", "out/m", "--manifest", "silex.toml", "--json"],
            "",
            None,
        );
        for key in [
            "\"sandbox_policy_sha256\":null",
            "structural_trusted_compiler",
            "\"linked_units\":[\"clock\"]",
            "\"authorized_units\":[\"clock\",\"net\",\"reactor\"]",
            "\"import_count\":",
        ] {
            assert!(report.contains(key), "{report}");
        }
        let hash = report
            .split_once("\"sha256\":\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        assert_eq!(hash.len(), 64);
        let pinned = d.run(
            &[
                "verify",
                "out/m",
                "--manifest",
                "silex.toml",
                "--expected-sha256",
                hash,
                "--json",
            ],
            "",
            None,
        );
        assert!(pinned.contains("digest_pinned_structural"));
        denied(&d, &["out/m"], "E0506");
        denied(
            &d,
            &[
                "out/m",
                "--manifest",
                "silex.toml",
                "--expected-sha256",
                &"0".repeat(64),
            ],
            "E0607",
        );
        for target in ["wasm32-wasip1", "thumbv7em-none-eabi"] {
            denied(
                &d,
                &["out/m", "--manifest", "silex.toml", "--target", target],
                "E0604",
            );
        }
        let mut b = fs::read(d.0.join("out/m")).unwrap();
        let i = b.windows(12).position(|s| s == b"SILEX-POLICY").unwrap();
        b[i] ^= 1;
        fs::write(d.0.join("out/m"), b).unwrap();
        denied(&d, VERIFY, "E0607");
    }
    for caps in [
        r#""Stdio""#,
        r#""Net","Sandbox""#,
        r#""Proc[Exec(\"/bin/a\")]","Fs[ReadWrite, Root(\"/data\")]""#,
    ] {
        d.grant(caps);
        denied(&d, VERIFY, "E0604");
    }
}
#[test]
fn locked_grants() {
    let d = temp();
    let vendor = d.0.join("vendor/b");
    fs::create_dir_all(&vendor).unwrap();
    fs::write(vendor.join("lib.sx"), "module b.lib pub fn f(){}").unwrap();
    d.source("import b.lib {f}; fn main(sink root:RootCap){f();}");
    let grants = |root: &str, dep: &str| {
        fs::write(d.0.join("silex.toml"),format!("[policy]\ncapabilities=[{root}]\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{dep}]}}")).unwrap();
        fs::write(
            vendor.join("silex.toml"),
            format!("[policy]\ncapabilities=[{dep}]"),
        )
        .unwrap();
    };
    for release in [false, true] {
        grants("\"Clock\"", "\"Clock\"");
        d.run(&["lock", "."], "", None);
        let mut args = vec![
            "build",
            "--locked",
            "--emit=exe",
            "--out",
            "out",
            "--no-cache",
            "--name",
            "m",
            ".",
        ];
        if release {
            args.push("--release");
        }
        d.run(&args, "", None);
        d.run(
            &["verify", "out/m", "--manifest", "silex.toml", "--json"],
            "",
            None,
        );
        denied(&d, &["out/m", "--manifest", "vendor/b/silex.toml"], "E0506");
        fs::remove_file(d.0.join("silex.lock")).unwrap();
        denied(&d, VERIFY, "E0506");
        d.run(&["lock", "."], "", None);
        grants("\"Clock\"", "");
        denied(&d, VERIFY, "E0506");
        d.run(&["lock", "."], "", None);
        denied(&d, VERIFY, "E0607");
    }
    for grant in ["\"Stdio\"", "\"Sandbox\""] {
        grants("", "");
        fs::write(
            vendor.join("silex.toml"),
            format!("[policy]\ncapabilities=[{grant}]"),
        )
        .unwrap();
        d.run(&["lock", "."], "", Some("E0503"));
        denied(&d, VERIFY, "E0506");
        grants("", grant);
        d.run(&["lock", "."], "", Some("E0503"));
        denied(&d, VERIFY, "E0506");
    }
}

fn put(b: &mut [u8], i: usize, v: u64) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes());
}
fn elf() -> Vec<u8> {
    let mut b = vec![0; 0x2000];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put(&mut b, 16, 3 | (62 << 16) | (1 << 32));
    put(&mut b, 32, 64);
    put(&mut b, 40, 0x800);
    put(&mut b, 52, 64 | (56 << 16) | (5 << 32) | (64 << 48));
    put(&mut b, 60, 4);
    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    b[0x200..0x200 + interp.len()].copy_from_slice(interp);
    for (i, (kind, flags, offset, size)) in [
        (1, 4, 0, 0x800),
        (1, 6, 0x1000, 0x1000),
        (2, 6, 0x1000, 0xc0),
        (3, 4, 0x200, interp.len() as u64),
        (0, 6, 0x900, 16),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 64 + 56 * i;
        for (n, x) in [kind | (flags << 32), offset, offset, 0, size, size, 1]
            .into_iter()
            .enumerate()
        {
            put(&mut b, at + 8 * n, x);
        }
    }
    let names = b"\0libc.so.6\0main\0silex_main\0silex_policy\0";
    b[0x400..0x400 + names.len()].copy_from_slice(names);
    b[0x300..0x30d].copy_from_slice(b"SILEX-POLICY\x01");
    for (j, (tag, value)) in [
        (1, 1),
        (0x6fff_fffb, 0x0800_0000),
        (5, 0x400),
        (10, names.len() as u64),
        (4, 0x500),
        (6, 0x540),
        (11, 24),
        (7, 0x600),
        (8, 24),
        (9, 24),
        (30, 0),
        (0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut b, 0x1000 + j * 16, tag);
        put(&mut b, 0x1008 + j * 16, value);
    }
    put(&mut b, 0x500, 1 | (1 << 32));
    put(&mut b, 0x600, 0x1200);
    put(&mut b, 0x608, 8);
    for (i, (kind, off, size)) in [
        (11, 0x540, 24),
        (3, 0x400, names.len() as u64),
        (2, 0x680, 96),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x840 + 64 * i;
        put(&mut b, at, kind << 32);
        put(&mut b, at + 24, off);
        put(&mut b, at + 32, size);
        put(&mut b, at + 40, 2);
        put(&mut b, at + 56, 24);
    }
    for (j, (name, kind, addr)) in [(11, 2, 0x210), (16, 2, 0x220), (27, 1, 0x300)]
        .into_iter()
        .enumerate()
    {
        let at = 0x698 + j * 24;
        put(&mut b, at, name | (kind << 32) | (1 << 48));
        put(&mut b, at + 8, addr);
    }
    put(&mut b, 0x6d8, 17);
    b
}
#[test]
fn cross_target_elf() {
    let d = temp();
    d.grant("");
    let path = d.0.join("image");
    let target = "x86_64-unknown-linux-gnu";
    let args = ["image", "--manifest", "silex.toml", "--target", target];
    let b = elf();
    fs::write(&path, &b).unwrap();
    d.run(
        &["verify", "image", "--manifest", "silex.toml", "--json"],
        target,
        None,
    );
    for (at, v) in [
        (0x10, 3 | (183 << 16) | (1 << 32)),
        (0x10a0, 22),
        (0x10a8, 4),
        (64 + 4 * 56, 1 | (6 << 32)),
        (64 + 2 * 56 + 16, 0x1010),
        (0x600, 0x300),
        (0x600, 0x2000),
        (64 + 56, 1 | (7 << 32)),
    ] {
        let mut bad = b.clone();
        put(&mut bad, at, v);
        fs::write(&path, bad).unwrap();
        denied(&d, &args, "E0607");
    }
    // Two disjoint loads share a page away from the policy descriptor.
    let mut shared = b.clone();
    for field in [32, 40] {
        put(&mut shared, 64 + 56 + field, 0x800);
    }
    put(&mut shared, 64 + 4 * 56, 1 | (6 << 32));
    put(&mut shared, 64 + 4 * 56 + 16, 0x1900);
    fs::write(&path, shared).unwrap();
    denied(&d, &args, "E0607");
    let mut bad = b;
    put(&mut bad, 64 + 4 * 56, 1 | (4 << 32));
    put(&mut bad, 64 + 4 * 56 + 16, 0x400);
    fs::write(&path, bad).unwrap();
    denied(&d, &args, "E0607");
}

#[test]
fn cross_target_macho() {
    let d = temp();
    d.grant("");
    let target = "aarch64-apple-darwin";
    let path = d.0.join("image");
    let mut b = vec![0; 0x500];
    put(&mut b, 0, 0xfeed_facf | (0x0100_000c << 32));
    put(&mut b, 8, 2 << 32);
    put(&mut b, 24, 0x0020_0000);
    let mut pos = 32;
    for (cmd, size) in [
        (0x19, 72),
        (2, 24),
        (0xc, 56),
        (0xe, 32),
        (0x8000_0028, 24),
        (0x8000_0034, 16),
    ] {
        put(&mut b, pos, cmd | (size << 32));
        match cmd {
            0x19 => {
                put(&mut b, pos + 32, 0x500);
                put(&mut b, pos + 48, 0x500);
                put(&mut b, pos + 56, 5 | (5 << 32));
            }
            2 => {
                put(&mut b, pos + 8, 0x200 | (3 << 32));
                put(&mut b, pos + 16, 0x240 | (64 << 32));
            }
            0xc | 0xe => {
                let (off, name) = if cmd == 0xc {
                    (24, "/usr/lib/libSystem.B.dylib")
                } else {
                    (12, "/usr/lib/dyld")
                };
                put(&mut b, pos + 8, off as u64);
                b[pos + off..pos + off + name.len()].copy_from_slice(name.as_bytes());
            }
            0x8000_0034 => put(&mut b, pos + 8, 0x400 | (40 << 32)),
            _ => {}
        }
        pos += usize::try_from(size).unwrap();
    }
    put(&mut b, 16, 6 | (((pos - 32) as u64) << 32));
    let names = b"\0_main\0_silex_main\0_silex_policy\0";
    b[0x240..0x240 + names.len()].copy_from_slice(names);
    for (i, name) in [1, 7, 19].into_iter().enumerate() {
        put(&mut b, 0x200 + i * 16, name | (0xf << 32));
        put(&mut b, 0x208 + i * 16, 0x300);
    }
    b[0x300..0x30d].copy_from_slice(b"SILEX-POLICY\x01");
    put(&mut b, 0x400, 28 << 32);
    put(&mut b, 0x408, 0x24 | (0x24 << 32));
    put(&mut b, 0x410, 1 << 32);
    put(&mut b, 0x41c, 1);
    fs::write(&path, &b).unwrap();
    d.run(
        &["verify", "image", "--manifest", "silex.toml", "--json"],
        target,
        None,
    );
    for (cmd, size) in [(0x8000_0034, 16), (0x8000_0022, 48)] {
        let mut bad = b.clone();
        put(&mut bad, 16, 7 | ((pos as u64 - 32 + size) << 32));
        put(&mut bad, pos, cmd | (size << 32));
        if cmd == 0x8000_0034 {
            bad.copy_within(pos - 16..pos, pos);
        }
        fs::write(&path, bad).unwrap();
        denied(
            &d,
            &["image", "--manifest", "silex.toml", "--target", target],
            "E0607",
        );
    }
}

const PARENT: &str = r#"
fn main(sink root:RootCap)->i32{
 let c:cap POLICY=cap_proc(root);
 let p=proc_pipe(c);let a=match sink p{Ok(x)=>sink x,Err(e)=>return e};
 let PipePair{reader:input,writer:w}=sink a;
 let q=proc_pipe(c);let b=match sink q{Ok(x)=>sink x,Err(_)=>trap()};
 let PipePair{reader:r,writer:output}=sink b;
 let t=proc_pipe(c);let z=match sink t{Ok(x)=>sink x,Err(_)=>trap()};
 let PipePair{reader:err,writer:errors}=sink z;
 var wr=sink w;var rd=sink r;
 let args=b"";let child=proc_spawn_io(c,args[..],sink input,sink output,sink errors);
 let h=match sink child{Ok(x)=>sink x,Err(e)=>{
 let _=pipe_read_close(sink rd);let _=pipe_read_close(sink err);let _=pipe_write_close(sink wr);return e;}};
 var arr=[0u8;1];let buf:MutSlice[u8]=arr[..];
 let timeout=match pipe_read_timeout(inout rd,inout buf,10u32){Ok(_)=>0i32,Err(e)=>e};
 BODY
 let _=pipe_read_close(sink rd);let _=pipe_read_close(sink err);
 if timeout==110i32{status}else{92i32}
}"#;
fn parent(
    d: &Temp,
    child: &std::path::Path,
    body: &str,
    release: bool,
) -> (i32, std::time::Duration) {
    let cap = format!("Proc[Exec({:?})]", child.to_str().unwrap());
    d.grant(&format!("{cap:?}"));
    d.source(&PARENT.replace("POLICY", &cap).replace("BODY", body));
    build(d, release);
    let start = std::time::Instant::now();
    let status = Command::new(d.0.join("out/m"))
        .status()
        .unwrap()
        .code()
        .unwrap();
    (status, start.elapsed())
}
#[test]
fn deadlines() {
    let d = temp();
    let cat = fs::canonicalize("/bin/cat").unwrap();
    for release in [false, true] {
        let (status, elapsed) = parent(
            &d,
            &cat,
            r"
 let status=match proc_wait_timeout(sink h,15u32){Ok(_)=>90i32,Err(e)=>e};
 let _=pipe_write_close(sink wr);
",
            release,
        );
        assert_eq!(status, 110);
        assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
        assert_eq!(parent(&d, &cat, ECHO, release).0, 0);
    }
}
const ECHO: &str = r#"
 let data=b"Q";let _=pipe_write(inout wr,data[..]);
 let _=pipe_write_close(sink wr);
 let got=match pipe_read_timeout(inout rd,inout buf,3000u32){Ok(n)=>n,Err(_)=>0usize};
 let status=match proc_wait_timeout(sink h,3000u32){Ok(x)=>if x.kind==0u8 && got==1usize && buf[0]==81u8{x.code}else{89i32},Err(e)=>e};
"#;
#[test]
fn staged_worker() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let p = temp();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/m65-tests");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&base)
        .unwrap();
    let path = base.canonicalize().unwrap().join(p.0.file_name().unwrap());
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let worker = Temp(path);
    worker.grant("\"Sandbox\",\"Stdio\"");
    worker.source(WORKER);
    for release in [false, true] {
        build(&worker, release);
        let exe = worker.0.join("out/m");
        let (result, _) = parent(&p, &exe, ECHO, release);
        let untrusted = exe
            .parent()
            .unwrap()
            .ancestors()
            .any(|dir| fs::metadata(dir).unwrap().permissions().mode() & 0o002 != 0);
        assert_eq!(result, if untrusted { 13 } else { 0 }, "{}", exe.display());
    }
}

#[test]
fn pipe_read_flags_and_wait_reaping() {
    let d = temp();
    let source = d.0.join("reap.c");
    fs::write(
        &source,
        format!(
            r"#include <poll.h>
#include <unistd.h>
#include <assert.h>
#include <fcntl.h>
static int drain;
static int test_poll(struct pollfd *p, nfds_t n, int ms) {{
    int rc = poll(p,n,ms);
    if (drain && rc > 0) {{
        char c=0;
        assert(fcntl(p->fd,F_GETFL,0) & O_NONBLOCK);
        assert(read(p->fd,&c,1)==1);
        drain=0;
    }}
    return rc;
}}
#define poll test_poll
{}
{}",
            silex_codegen_mlir::PROC_RUNTIME,
            r"
#include <assert.h>
int main(void){
 int f[2];
 assert(pipe(f)==0);
 int flags=fcntl(f[0],F_GETFL,0);
 char c=0;
 uint64_t n;
 assert(write(f[1],&c,1)==1);
 drain=1;
 assert(__silex_proc_pipe_read_timeout(f[0],&c,1,10,&n)==110 && !drain);
 assert(fcntl(f[0],F_GETFL,0)==flags);
 assert(write(f[1],&c,1)==1);
 assert(!__silex_proc_pipe_read_timeout(f[0],&c,1,0,&n) && n==1);
 assert(fcntl(f[0],F_GETFL,0)==flags);
 close(f[1]);
 assert(!__silex_proc_pipe_read_timeout(f[0],&c,1,0,&n) && !n);
 assert(fcntl(f[0],F_GETFL,0)==flags);
 assert(fcntl(f[0],F_SETFL,flags | O_NONBLOCK)==0);
 assert(!__silex_proc_pipe_read_timeout(f[0],&c,1,0,&n) && !n);
 assert(fcntl(f[0],F_GETFL,0)==(flags | O_NONBLOCK));
 close(f[0]);
 for(unsigned i=1;i<=3;i++){
    pid_t pid=fork();
    assert(pid>=0);
    if(!pid){
        if(i==1)_exit(41);
        if(i==2)kill(getpid(),SIGKILL);
        for(;;)pause();
    }
    slots[0]=(Slot){i,pid};
    uint64_t h=(uint64_t)i<<32;
    ProcExit out;
    int e=__silex_proc_wait_timeout(h,i==3?10:3000,&out);
    if(i==3)assert(e==110);
    else assert(!e && out.kind==i-1 && out.code==(i==1?41:SIGKILL));
    assert(__silex_proc_wait_timeout(h,0,&out)==22);
    assert(waitpid(pid,NULL,WNOHANG)==-1 && errno==ECHILD);
 }
}"
        ),
    )
    .unwrap();
    let exe = d.0.join("reap");
    let status = silex_codegen_mlir::clang_driver(None)
        .unwrap()
        .args([
            "-O2",
            "-std=c11",
            if cfg!(target_os = "macos") {
                "-D_DARWIN_C_SOURCE"
            } else {
                "-D_GNU_SOURCE"
            },
        ])
        .arg(source)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(Command::new(exe).status().unwrap().success());
}

#[test]
fn sandbox_tampering() {
    let d = temp();
    let grant = r#"Fs[ReadOnly, Root("/m65-policy-test")]"#;
    d.grant(&format!("\"Sandbox\",{grant:?}"));
    d.source("fn main(sink root:RootCap){}");
    for release in [false, true] {
        build(&d, release);
        let path = d.0.join("out/m");
        let bytes = fs::read(&path).unwrap();
        let report = d.run(
            &["verify", "out/m", "--manifest", "silex.toml", "--json"],
            "",
            None,
        );
        assert!(report.contains("\"sandbox_policy_sha256\":\""));
        for marker in [
            b"\x01\x00\x01\x00\x01\x10\x00/m65-policy-test".as_slice(),
            b"__silex_sandbox_init",
            b"dup2\0",
        ] {
            let at = bytes
                .windows(marker.len())
                .position(|s| s == marker)
                .unwrap();
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            fs::write(&path, bad).unwrap();
            denied(&d, VERIFY, "E0607");
        }
        if cfg!(target_os = "macos") {
            let word =
                |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let mut pos = 32;
            let mut index = 0;
            let mut text = None;
            let mut fix = None;
            for _ in 0..word(16) {
                match word(pos) {
                    0x19 => {
                        if bytes[pos + 8..].starts_with(b"__TEXT\0") {
                            text = Some((pos, index));
                        }
                        index += 1;
                    }
                    0x8000_0034 => {
                        fix = Some(pos);
                    }
                    _ => {}
                }
                pos += word(pos + 4);
            }
            let (segment, index) = text.unwrap();
            let mut offsets = vec![4, segment + 56, segment + 60];
            if let Some(command) = fix {
                let start = word(command + 8);
                offsets.push(start + word(start + 4) + 4 + 4 * index);
            }
            for offset in offsets {
                let mut bad = bytes.clone();
                bad[offset] ^= 2;
                fs::write(&path, bad).unwrap();
                denied(&d, VERIFY, "E0607");
            }
        }
    }
}

#[test]
fn multiply_instructions() {
    let d = temp();
    d.source(r#"export "C" fn product(let a:u64,let b:u64)->u64{wrapping_mul_u64(a,b)}"#);
    for profile in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                profile,
                "--emit=obj,ir",
                "--out",
                "out",
                "--no-cache",
            ],
            "",
            None,
        );
        let ir = fs::read_to_string(d.0.join("out/m.sx.ir")).unwrap();
        assert!(
            ir.contains("Binary(\"mul\"") && !ir.contains("Trap"),
            "{ir}"
        );
        let (tool, flag) = if cfg!(target_os = "macos") {
            ("otool", "-tv")
        } else {
            ("objdump", "-d")
        };
        let out = Command::new(tool)
            .arg(flag)
            .arg(d.0.join("out/m.o"))
            .output()
            .unwrap();
        assert!(out.status.success());
        let asm = String::from_utf8(out.stdout).unwrap();
        let mut product = false;
        for op in asm.lines().filter_map(|line| {
            line.split('\t').find_map(|part| {
                let word = part.split_whitespace().next()?;
                (word.starts_with("imul")
                    || word == "mul"
                    || word.starts_with('j')
                    || word.starts_with("b.")
                    || matches!(
                        word,
                        "cbnz" | "cbz" | "tbnz" | "tbz" | "brk" | "ud2" | "call" | "bl"
                    ))
                .then_some(word)
            })
        }) {
            assert!(op.starts_with("imul") || op == "mul", "{asm}");
            product = true;
        }
        assert!(product, "{asm}");
    }
}
