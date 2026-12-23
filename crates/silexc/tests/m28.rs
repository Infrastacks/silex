#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_silexc");
const TARGETS: [&str; 2] = ["wasm32-unknown-unknown", "wasm32-wasip1"];
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> Temp {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!(
            "silex-m28-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&p).unwrap();
    Temp(p)
}
const CLOCK: &str = r#"export "C" fn clock(let c:cap Clock,let id:u32)->u64{
 match wasi_clock_time_get(c,id){Ok(t)=>t,Err(e)=>1000u64+(e as u64)}
}"#;
const RANDOM: &str = r#"export "C" fn random(let r:cap Rng,inout buf:MutSlice[u8]@host)->usize{
 match wasi_random_get(r,inout buf){Ok(n)=>n,Err(e)=>1000usize+(e as usize)}
}"#;
impl Temp {
    fn source(&self, s: &str) {
        fs::write(self.0.join("m.sx"), format!("module m {s}")).unwrap();
    }
    fn grant(&self, caps: &str) {
        fs::write(
            self.0.join("silex.toml"),
            format!(
                "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[policy]\ncapabilities = [{caps}]\n"
            ),
        )
        .unwrap();
    }
    fn run(&self, args: &[&str], target: &str, error: Option<&str>) -> String {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(&self.0)
            .env("TMPDIR", &self.0)
            .args(args)
            .arg("--diag=json");
        if !target.is_empty() {
            cmd.args(["--target", target]);
        }
        let o = cmd.output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(o.status.success(), error.is_none(), "{cmd:?} {text}");
        if let Some(e) = error {
            assert!(text.contains(e), "{e} {text}");
        }
        text
    }
}
const BOTH: &str = r#""Clock", "Rng""#;
#[test]
fn authority() {
    let d = temp();
    d.source(&format!("{CLOCK} {RANDOM}"));
    let args = ["build", "m.sx", "--emit=llvm-ir,caps"];
    let denied = Some("E0503_MANIFEST_CAP_DENIED");
    d.run(&args, TARGETS[1], denied);
    d.grant("");
    d.run(&args, TARGETS[1], denied);
    for args in [
        &["check", "m.sx"][..],
        &["inspect", "--json", "m.sx"],
        &["check", "."],
        &["inspect", "--json", "."],
        &["build", ".", "--emit=llvm-ir"],
    ] {
        d.run(args, TARGETS[1], denied);
    }
    d.grant(BOTH);
    d.run(&args, TARGETS[1], None);
    let caps = fs::read_to_string(d.0.join("m.caps.json"))
        .unwrap()
        .replace(' ', "");
    let inspect = d.run(&["inspect", "--json", "."], TARGETS[1], None);
    for (name, cap) in [("clock", "Clock"), ("random", "Rng")] {
        assert!(caps.contains(&format!(r#""{name}":["{cap}"]"#)), "{caps}");
        assert!(
            inspect.contains(&format!(r#""capabilities":["{cap}"]"#)),
            "{inspect}"
        );
    }
}
#[test]
fn llvm_imports() {
    for (src, clock, random) in [
        (CLOCK, true, false),
        (RANDOM, false, true),
        (r#"export "C" fn f(){}"#, false, false),
    ] {
        let d = temp();
        d.source(src);
        d.grant(BOTH);
        d.run(&["build", "m.sx", "--emit=llvm-ir"], TARGETS[1], None);
        let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
        assert_eq!(
            ll.matches(r#""wasm-import-module"="wasi_snapshot_preview1""#)
                .count(),
            usize::from(clock || random)
        );
        assert_eq!(ll.contains(r#""wasm-import-name"="clock_time_get""#), clock);
        assert_eq!(ll.contains(r#""wasm-import-name"="random_get""#), random);
        if clock {
            for line in [
                "alloca i64, align 8",
                "store i64 %ts, ptr %dst, align 1",
                r#"@__silex_clock(i32 %id, i32 %payload) nounwind "target-cpu"="mvp" "target-features"="+bulk-memory""#,
                "icmp ugt i32 %id, 3",
                "ret i32 28",
                "i64 0, i32 %addr",
                "icmp eq i32 %errno, 0",
                "br i1 %ok, label %read, label %done\nread:\n  %ts = load i64",
            ] {
                assert!(ll.contains(line), "{line}");
            }
        }
    }
}
#[test]
fn restrictions() {
    let d = temp();
    d.grant(BOTH);
    let unsupported = Some("E0604_UNSUPPORTED_TARGET");
    for src in [CLOCK, RANDOM] {
        d.source(src);
        for target in [TARGETS[0], "", "thumbv7em-none-eabihf"] {
            d.run(&["check", "m.sx"], target, unsupported);
        }
    }
    d.source(r#"fn f(let c:cap Fs[ReadOnly,Root("/data")]){}"#);
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0503"));
    d.run(&["check", "m.sx"], TARGETS[0], unsupported);
    for ty in [
        "cap Net",
        "cap Mmio",
        "cap Crypto",
        "cap Gpu",
        "cap Alloc",
        "RootCap",
        "cap Unsafe",
        "cap Declassify",
        "MmioRegion",
    ] {
        d.source(&format!("fn f(let c:{ty}){{}}"));
        d.run(&["check", "m.sx"], TARGETS[1], unsupported);
    }
    for space in ["@enclave", "@dma_shared"] {
        d.source(&RANDOM.replace("@host", space));
        d.run(&["check", "m.sx"], TARGETS[1], unsupported);
    }
    for src in [
        "fn generic[T](let c:cap Clock,let x:T){}",
        "trait A{fn f(let x:Self,let r:cap Rng);}",
        "type Hidden = cap Clock;",
    ] {
        d.source(src);
        d.run(&["check", "m.sx"], TARGETS[0], unsupported);
    }
    d.source("import helper {read}; fn f(){}");
    fs::write(
        d.0.join("helper.sx"),
        "module helper pub fn read(let c:cap Clock){}",
    )
    .unwrap();
    d.run(&["check", "."], TARGETS[0], unsupported);
    for src in [
        r#"export "C" fn f(let c:cap Clock)->cap Clock{c}"#,
        r#"struct X{c:cap Clock} export "C" fn f(let x:X)->X{x}"#,
        r#"export "C" fn f(inout c:cap Clock){}"#,
        r#"export "C" fn f(sink c:cap Rng){}"#,
    ] {
        d.source(src);
        d.run(
            &["check", "m.sx"],
            TARGETS[1],
            Some("E0601_ABI_FORBIDDEN_TYPE"),
        );
    }
}
#[test]
fn vendored_clock() {
    let d = temp();
    d.source(
        r#"import b.lib {clock}; export "C" fn read(let c:cap Clock,let id:u32)->u64{clock(c,id)}"#,
    );
    fs::create_dir_all(d.0.join("vendor/b")).unwrap();
    fs::write(
        d.0.join("vendor/b/lib.sx"),
        format!("module b.lib {}", CLOCK.replace(r#"export "C""#, "pub")),
    )
    .unwrap();
    fs::write(
        d.0.join("vendor/b/silex.toml"),
        r#"[policy]
capabilities=["Clock"]"#,
    )
    .unwrap();
    for grant in ["", r#""Clock""#] {
        fs::write(
            d.0.join("silex.toml"),
            format!(
                r#"[policy]
capabilities=["Clock"]
[dependencies]
b={{path="vendor/b",capabilities=[{grant}]}}"#
            ),
        )
        .unwrap();
        d.run(&["lock", "."], "", None);
        d.run(
            &["build", "--locked", ".", "--emit=llvm-ir"],
            TARGETS[1],
            grant.is_empty().then_some("E0503_MANIFEST_CAP_DENIED"),
        );
    }
    if wasm_tools(false) {
        d.run(&["build", "--locked", ".", "--emit=wasm"], TARGETS[1], None);
    }
}

#[test]
fn unused_clock() {
    let d = temp();
    d.grant(r#""Clock""#);
    d.source(r#"export "C" fn unused(let c:cap Clock){}"#);
    d.run(&["build", "m.sx", "--emit=llvm-ir"], TARGETS[1], None);
    assert!(
        !fs::read_to_string(d.0.join("m.ll"))
            .unwrap()
            .contains("wasm-import")
    );
    if wasm_tools(false) {
        d.run(&["build", "m.sx", "--emit=wasm"], TARGETS[1], None);
        silex_codegen_mlir::wasm_verify::verify_wasm_module(
            &fs::read(d.0.join("m.wasm")).unwrap(),
            &[("unused".into(), (vec![], vec![]))].into(),
        )
        .unwrap();
    }
}

#[test]
fn contracts() {
    let d = temp();
    d.grant(BOTH);
    d.source(&format!(
        "{} {}",
        CLOCK
            .replace(r#"export "C" "#, "")
            .replace("->u64{", "->u64 requires id<4 ensures result>=0 {"),
        RANDOM.replace(r#"export "C" "#, "").replace(
            "->usize{",
            "->usize requires buf.len<1000 ensures result>=0 {"
        )
    ));
    d.run(&["build", "m.sx", "--emit=llvm-ir"], TARGETS[1], None);
    let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
    for name in ["clock_time_get", "random_get"] {
        assert!(ll.contains(&format!(r#""wasm-import-name"="{name}""#)));
    }
}

fn wasm_tools(node: bool) -> bool {
    for (tool, args) in [
        ("node", &["--version"][..]),
        ("wasm-ld", &["--version"]),
        (
            "clang",
            &[
                "--target=wasm32-wasip1",
                "-x",
                "c",
                "-c",
                "/dev/null",
                "-o",
                "/dev/null",
            ],
        ),
    ] {
        if tool == "node" && !node {
            continue;
        }
        if !Command::new(tool)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
        {
            assert_ne!(
                std::env::var("SILEX_REQUIRE_WASM_TOOLS").as_deref(),
                Ok("1"),
                "{tool} unavailable"
            );
            eprintln!("skipping WASM execution because {tool} is unavailable");
            return false;
        }
    }
    true
}
#[test]
fn node_host() {
    if !wasm_tools(true) {
        return;
    }
    let d = temp();
    d.grant(BOTH);
    d.source(&format!("{CLOCK} {RANDOM}"));
    d.run(
        &["build", ".", "--name", "m", "--emit=wasm"],
        TARGETS[1],
        None,
    );
    let out = Command::new("node")
        .current_dir(&d.0)
        .args([
            "-e",
            r"
const assert=require('node:assert/strict');
let calls=0,errno=0;
const ts=0x123456789abcdefn;
const mod=new WebAssembly.Module(require('fs').readFileSync('m.wasm'));
assert.deepEqual(WebAssembly.Module.imports(mod).sort((a,b)=>a.name.localeCompare(b.name)),
 ['clock_time_get','random_get'].map(name=>({module:'wasi_snapshot_preview1',name,kind:'function'})));
const {exports:x}=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:{
clock_time_get(id,precision,p){
 assert.equal(id,calls++%4);assert.equal(precision,0n);assert.equal(p%8,0);
 if(!errno)new DataView(x.memory.buffer).setBigUint64(p,ts,true);
 return errno;
},
random_get(p,n){
 assert.equal(p,1024);assert.ok(n===0||n===5);
 new Uint8Array(x.memory.buffer,p,n).fill(errno?17:42);
 return errno;
}
}});
assert.equal(x.clock(4),1028n);assert.equal(x.clock(-1),1028n);assert.equal(calls,0);
for(let id=0;id<4;id++)assert.equal(x.clock(id),ts);
assert.equal(calls,4);
const bytes=new Uint8Array(x.memory.buffer,1023,7);
assert.equal(x.random(1024,0),0);assert.deepEqual([...bytes],[0,0,0,0,0,0,0]);
assert.equal(x.random(1024,5),5);assert.deepEqual([...bytes],[0,42,42,42,42,42,0]);
errno=37;
assert.equal(x.clock(0),1037n);assert.equal(calls,5);
assert.equal(x.random(1024,5),1037);assert.deepEqual([...bytes],[0,17,17,17,17,17,0]);
",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn authority_requires_source_grant_and_matching_ir() {
    use silex_codegen_mlir::wasm_verify::{Imports, allowed_imports};
    use silex_diag::{DiagBag, FileId};
    use silex_typeck::{BuildPolicy, PackageId};
    let mut d = DiagBag::new();
    let module =
        silex_parser::parse_module(FileId(0), &format!("module m {CLOCK}"), &mut d).unwrap();
    let layout = silex_ast::TargetLayout::from_triple(Some(TARGETS[1])).unwrap();
    let policy = BuildPolicy::parse(
        &format!("[policy]\ncapabilities = [{BOTH}]"),
        FileId(1),
        &mut d,
    )
    .unwrap();
    let mut p = silex_typeck::check_package_for_target(
        &[("m.sx".into(), module)],
        policy,
        false,
        layout,
        &mut d,
    )
    .unwrap()
    .pop()
    .unwrap();
    let ir = silex_ir::lower_program(&p, &mut d).unwrap();
    assert_eq!(allowed_imports(&p, &ir), Imports::from(["clock_time_get"]));
    let mut wrong = ir.clone();
    for inst in wrong
        .functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
    {
        if let silex_ir::IrInst::WasiClockTimeGet(a, b) = inst.kind {
            inst.kind = silex_ir::IrInst::WasiRandomGet(a, b);
        }
    }
    assert!(allowed_imports(&p, &wrong).is_empty());
    assert!(silex_codegen_mlir::checked_wasm_imports(&p, &wrong, &mut d).is_none());
    wrong.target_layout = silex_ast::TargetLayout::from_triple(Some(TARGETS[0])).unwrap();
    wrong.source_triple = wrong.target_layout.triple;
    assert!(
        silex_ir::verify_ir(&wrong)
            .unwrap_err()
            .join(" ")
            .contains("E0604_UNSUPPORTED_TARGET")
    );
    p.package_policies
        .get_mut(&PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(allowed_imports(&p, &ir).is_empty());

    // The current unit has its own policy. Only the root grants dependency access.
    let dep = PackageId::Dep {
        key: "b".into(),
        lock_digest: "test".into(),
    };
    p.mono_fns[0].defining_package = dep.clone();
    p.package_policies.insert(dep, p.policy.clone());
    let root = BuildPolicy::parse(
        r#"[dependencies]
b={path="vendor/b",capabilities=["Clock"]}"#,
        FileId(2),
        &mut DiagBag::new(),
    )
    .unwrap();
    p.package_policies.insert(PackageId::Root, root);
    assert_eq!(
        silex_codegen_mlir::checked_wasm_imports(&p, &ir, &mut d),
        Some(Imports::from(["clock_time_get"]))
    );
}
