#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

const GRANT: &str = r#""Fs[ReadOnly, Root(\"/\")]""#;
const LOAD: &str = r#"
fn load(inout h:FileHandle[ReadOnly,Root("/")],inout dst:MutSlice[u8]@enclave)->Result[usize,i32]{
    fs_read_enclave_strict(inout h,inout dst)
}"#;

#[test]
fn strict_contract() {
    let d = wasi::temp();
    let reject = |args: &[&str], target: &str, code: &str| {
        let json = d.run(args, target, Some(code));
        assert!(
            json.contains("\"schema_version\":1,")
                && json.contains(&format!("\"code\":\"{code}\"")),
            "{json}"
        );
    };
    d.grant(GRANT);
    d.source(LOAD);
    d.run(&["check", "m.sx"], "", None);
    for space in ["host", "dma_shared", "gpu"] {
        d.source(&LOAD.replace("@enclave", &format!("@{space}")));
        reject(&["check", "m.sx"], "", "E0401_SPACE_MISMATCH");
    }
    d.grant(wasi::RW);
    d.source(&LOAD.replace("ReadOnly", "ReadWrite"));
    reject(&["check", "m.sx"], "", "E0510_FS_CAP_MISMATCH");
    d.source(LOAD);
    d.grant("");
    reject(&["check", "m.sx"], "", "E0503_MANIFEST_CAP_DENIED");
    d.grant(GRANT);
    for target in ["x86_64-unknown-none-elf", "wasm32-wasip1"] {
        let mut args = vec!["build", "m.sx", "--release", "--emit=obj"];
        if target.starts_with("x86") {
            args.push("--freestanding");
        }
        reject(&args, target, "E0604_UNSUPPORTED_TARGET");
    }
}

use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn strict_files() {
    let d = wasi::temp();
    let root = d.0.canonicalize().unwrap();
    let root = root.to_str().unwrap();
    fs::create_dir(d.0.join("sync")).unwrap();
    d.grant(&format!(
        "{},{},\"Declassify\"",
        GRANT.replace('/', root),
        wasi::RW.replace('/', &format!("{root}/sync"))
    ));
    d.source(
        &r#"
fn main(sink root:RootCap)->i32{
 let c:cap Fs[ReadOnly,Root("ROOT")]=cap_fs(root);
 let sync:cap Fs[ReadWrite,Root("ROOT/sync")]=cap_fs(root);
 let d=cap_declassify(root);
 let path=b"secret";
 let opened=fs_open(c,path[..],FS_OPEN_READ);
 var h=match sink opened{Ok(x)=>sink x,Err(_)=>return 101i32};
 let ready=b"ready";
 let signal=fs_open(sync,ready[..],FS_OPEN_CREATE|FS_OPEN_WRITE);
 match sink signal{Ok(x)=>{let _=fs_close(sink x);},Err(_)=>{let _=fs_close(sink h);return 102i32;}}
 let go=b"go";
 var waiting=true;
 while waiting {
    let gate=fs_open(sync,go[..],FS_OPEN_READ);
    match sink gate{Ok(x)=>{let _=fs_close(sink x);waiting=false;},Err(_)=>{}}
 }
 var a:[u8;8]@enclave=[165u8;8];
 let status=match fs_read_enclave_strict(inout h,inout a[..]){
    Ok(n)=>if n==3usize {0i32} else {103i32},Err(e)=>e
 };
 if status!=0i32 {
    let _=fs_close(sink h);
    for i in 0usize..8usize {if declassify(a[i],d)!=0u8{return 104i32;}}
    return status;
 }
 var b:[u8;3]@enclave=[165u8;3];
 let n=match fs_read_enclave_strict(inout h,inout b[..]){Ok(x)=>x,Err(_)=>0usize};
 let z=match fs_read_enclave_strict(inout h,inout b[0usize..0usize]){Ok(_)=>0i32,Err(e)=>e};
 let closed=match fs_close(sink h){Ok(_)=>true,Err(_)=>false};
 if !closed || n!=3usize || z!=27i32 {return 105i32;}
 let expected=b"abc";
 for i in 0usize..3usize {
   if declassify(a[i],d)!=expected[i] || declassify(b[i],d)!=expected[i] {return 106i32;}
 }
 for i in 3usize..8usize {if declassify(a[i],d)!=0u8{return 107i32;}}
 0i32
}"#
        .replace("ROOT", root),
    );
    let path = d.0.join("secret");
    let ready = d.0.join("sync/ready");
    let go = d.0.join("sync/go");
    for backend in ["--dev", "--release"] {
        d.run(
            &["build", "m.sx", backend, "--emit=exe", "--out", "out"],
            "",
            None,
        );
        assert!(
            d.run(
                &["verify", "out/m", "--manifest", "silex.toml", "--json"],
                "",
                None
            )
            .contains("\"verified\":true")
        );
        if backend == "--release" {
            check_stores(&d, "out/m");
        }
        let run = |data: &[u8], mode, after_open: Option<u32>, link, expected| {
            let mut file = fs::File::create(&path).unwrap();
            std::io::Write::write_all(&mut file, data).unwrap();
            file.set_permissions(fs::Permissions::from_mode(mode))
                .unwrap();
            let alias = d.0.join("alias");
            if link {
                fs::hard_link(&path, &alias).unwrap();
            }
            let mut child = Command::new("out/m").current_dir(&d.0).spawn().unwrap();
            let start = std::time::Instant::now();
            while !ready.exists() {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "open failed for {mode:o}"
                );
                if start.elapsed().as_secs() > 10 {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("timeout waiting for open");
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            if let Some(new_mode) = after_open {
                file.set_permissions(fs::Permissions::from_mode(new_mode))
                    .unwrap();
            }
            fs::write(&go, []).unwrap();
            assert_eq!(
                child.wait().unwrap().code(),
                Some(expected),
                "{backend} {mode:o} {after_open:?}"
            );
            for p in [&ready, &go, &path] {
                fs::remove_file(p).unwrap();
            }
            if link {
                fs::remove_file(alias).unwrap();
            }
        };
        for mode in [0o600, 0o400] {
            run(b"abc", mode, None, false, 0);
        }
        for mode in [0o640, 0o604, 0o620, 0o602, 0o700, 0o660] {
            run(b"abc", mode, None, false, 1);
        }
        for mode in [0o200, 0, 0o640] {
            run(b"abc", 0o600, Some(mode), false, 1);
        }
        run(b"abc", 0o600, None, true, 1);
        run(b"", 0o600, None, false, 22);
        run(b"123456789", 0o600, None, false, 27);
    }
}

include!("common/strict_read.rs");
#[test]
fn strict_read_dirties_a_clean_slot() {
    dirty_slot();
}

#[test]
fn strict_forged_ir() {
    use silex_codegen_mlir::native_verify::authorized_expected;
    use silex_diag::{DiagBag, FileId};
    use silex_ir::IrInst;
    use silex_typeck::intrinsics::FsOp;
    let mut diag = DiagBag::new();
    let source = r#"module m
fn load(inout h:FileHandle[ReadOnly,Root("/a")],inout dst:MutSlice[u8]@enclave)->Result[usize,i32]{
    fs_read_enclave_strict(inout h,inout dst)
}"#;
    let module = silex_parser::parse_module(FileId(0), source, &mut diag).unwrap();
    let policy = silex_typeck::BuildPolicy::parse(
        r#"[policy]
capabilities=["Fs[ReadOnly, Root(\"/a\")]"]"#,
        FileId(1),
        &mut diag,
    )
    .unwrap();
    let mut program = silex_typeck::check_package_for_target(
        &[("m.sx".into(), module)],
        policy,
        false,
        silex_ast::TargetLayout::default(),
        &mut diag,
    )
    .unwrap()
    .pop()
    .unwrap();
    let ir = silex_ir::lower_program(&program, &mut diag).unwrap();
    silex_ir::verify_ir(&ir).unwrap();
    let expected = authorized_expected(&program, &ir).unwrap();
    assert!(expected.externs.contains("__silex_fs_read_enclave_strict"));

    // Forged IR: ReadWrite handle policy must be rejected by verify_ir.
    let mut forged_rw = ir.clone();
    let cap = forged_rw
        .functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
        .find_map(|i| match &mut i.kind {
            IrInst::Fs(FsOp::ReadEnclaveStrict, cap, _) => Some(cap),
            _ => None,
        })
        .unwrap();
    *cap = silex_ast::CapKind::Fs {
        mode: silex_ast::FsMode::ReadWrite,
        root: "/a".into(),
    };
    assert!(silex_ir::verify_ir(&forged_rw).is_err());

    // Forged IR: host-space destination slice must be rejected by verify_ir.
    let mut forged_space = ir.clone();
    let dst_arg = forged_space
        .functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
        .find_map(|i| match &mut i.kind {
            IrInst::Fs(FsOp::ReadEnclaveStrict, _, args) => Some(&mut args[1]),
            _ => None,
        })
        .unwrap();
    dst_arg.space = silex_ir::MemorySpace::Host;
    assert!(silex_ir::verify_ir(&forged_space).is_err());

    // Revoked manifest grant must be rejected by authorized_expected.
    program
        .package_policies
        .get_mut(&silex_typeck::PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&program, &ir).is_err());
}

#[test]
fn optimized_wipe_stores() {
    let d = wasi::temp();
    fs::write(d.0.join("runtime.c"), silex_codegen_mlir::FS_RUNTIME).unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args(["-O3", "-fno-unroll-loops", "-c", "runtime.c", "-o", "runtime.o"])
            .status()
            .unwrap()
            .success()
    );
    let stores = count_stores(&d, "runtime.o");
    assert_eq!(
        stores, 2,
        "expected exact failure and tail volatile byte stores with -fno-unroll-loops"
    );
}
fn check_stores(d: &wasi::Temp, path: &str) {
    let stores = count_stores(d, path);
    assert!(
        stores >= 2,
        "expected failure and tail byte stores, got {stores}"
    );
}
fn count_stores(d: &wasi::Temp, path: &str) -> usize {
    let output = Command::new("objdump")
        .current_dir(&d.0)
        .args(["-d", path])
        .output()
        .unwrap();
    assert!(output.status.success());
    let asm = String::from_utf8(output.stdout).unwrap();
    let body = asm
        .split_once("__silex_fs_read_enclave_strict>:")
        .unwrap()
        .1
        .lines()
        .take_while(|l| !l.ends_with(">:"))
        .collect::<Vec<_>>();
    body.iter()
        .filter(|l| {
            (l.contains("strb") && l.contains("wzr"))
                || (l.contains("movb") && l.contains("$0") && l.contains('('))
        })
        .count()
}

#[test]
fn strict_faults() {
    let output = run_faults(&fault_source(silex_codegen_mlir::FS_RUNTIME));
    assert!(output.status.success(), "{output:?}");
}
