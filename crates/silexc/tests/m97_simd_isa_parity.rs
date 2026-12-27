#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
const X: &str = "x86_64-unknown-linux-gnu";
use silex_codegen_mlir::{CPU_RUNTIME, CpuProfile, startup_flags};
use std::{fs, process::Command};
const A: &str = "aarch64-unknown-linux-gnu";
const B: &str = "x86_64-unknown-none-elf";
const V: &str = "x86-64-v3";
const D: &str = "armv8-dotprod";
const DOT: &str = r#"export "C" fn dot(let a:Slice[i8],let b:Slice[i8],inout o:MutSlice[i32]) {
let x=simd_load_i8x16(a,0usize); let y=simd_load_i8x16(b,0usize);
let acc=simd_load_i32x4(o[..],0usize);
simd_store_i32x4(inout o[..],0usize,simd_dot_acc_i8x16(x,y,acc));
}"#;

#[test]
fn profiles() {
    let t = wasi::temp();
    t.source("fn f() {}");
    t.grant("");
    let s = t.run(
        &["inspect", "--json", "m.sx", "--cpu-profile=x86-64-v3"],
        X,
        None,
    );
    assert!(s.contains("\"cpu_profile\":\"x86-64-v3\""), "{s}");
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?} {out:?}");
    String::from_utf8(out.stdout).unwrap()
}
fn dump(t: &wasi::Temp, path: &str) -> String {
    for tool in ["llvm-objdump", "objdump"] {
        if let Ok(o) = Command::new(tool)
            .current_dir(&t.0)
            .args(["-drt", "--no-show-raw-insn", path])
            .output()
            && o.status.success()
        {
            return String::from_utf8(o.stdout).unwrap();
        }
    }
    panic!("need objdump with x86 and ARM support")
}
fn ops(asm: &str) -> impl Iterator<Item = &str> {
    asm.lines().filter_map(|l| {
        let (pc, rest) = l.split_once(':')?;
        u64::from_str_radix(pc.trim(), 16).ok()?;
        rest.split_whitespace().next()
    })
}
fn baseline(asm: &str) {
    assert!(
        !ops(asm).any(|op| op.starts_with('v')
            || matches!(
                op,
                "andn" | "bzhi" | "pdep" | "pext" | "mulx" | "shlx" | "shrx" | "sarx" | "rorx"
            )),
        "{asm}"
    );
}
#[test]
fn invalid_and_manifest() {
    let t = wasi::temp();
    t.source("fn main(sink root:RootCap){}");
    let error = Some("E0604_UNSUPPORTED_TARGET");
    for (profile, target, wrong) in [(V, X, A), (D, A, X)] {
        let flag = format!("--cpu-profile={profile}");
        for bad in [
            wrong,
            "wasm32-wasip1",
            "wasm32-unknown-unknown",
            "riscv32imac-unknown-none-elf",
            "thumbv7em-none-eabihf",
            "aarch64-unknown-none-elf",
            B,
        ] {
            t.run(&["build", "m.sx", "--release", &flag], bad, error);
        }
        for arg in ["--dev", "--freestanding"] {
            let mut args = vec!["build", "m.sx", &flag, arg];
            if arg == "--freestanding" {
                args.push("--release");
            }
            t.run(&args, target, error);
        }
        t.run(
            &[
                "build",
                "m.sx",
                &flag,
                "--release",
                "--freestanding",
                "--emit=exe",
                "--boot-format=pvh",
            ],
            B,
            error,
        );
    }
    t.run(
        &["build", "m.sx", "--release", "--cpu-profile=avx512"],
        X,
        error,
    );
    let manifest = |name: &str| {
        fs::write(
            t.0.join("silex.toml"),
            format!("[package]\nname=\"m\"\nversion=\"1.0.0\"\n[build]\ncpu_profile=\"{name}\"\n"),
        )
        .unwrap();
    };
    manifest("unknown");
    t.run(&["inspect", "--json", "m.sx"], X, error);
    manifest(V);
    t.run(&["lock", "."], "", None);
    assert!(
        t.run(&["inspect", "--json", "m.sx"], X, None)
            .contains("\"cpu_profile\":\"x86-64-v3\"")
    );
    assert!(
        t.run(
            &["inspect", "--json", "m.sx", "--cpu-profile=baseline"],
            A,
            None
        )
        .contains("\"cpu_profile\":\"baseline\"")
    );
}
#[test]
fn cached_objects() {
    let t = wasi::temp();
    t.source(&format!(
        r#"{DOT}
export "C" fn increment(let n:u32)->u32 {{
    let counter=atomic_u32_new(n);
    atomic_fetch_add(counter,1u32,AcqRel)
}}"#
    ));
    let cache_dir = t.0.canonicalize().unwrap().join("cache");
    let cache_arg = cache_dir.to_string_lossy().into_owned();
    // Ambient SILEX_CACHE_DIR (even absolute) must still be ignored by `build --release`.
    let ambient = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&t.0)
        .env("SILEX_CACHE_DIR", &cache_dir)
        .env("TMPDIR", &t.0)
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .env_remove("LD_LIBRARY_PATH")
        .args([
            "build",
            "m.sx",
            "--release",
            "--stats",
            "--emit=obj",
            "--out",
            "out_ambient",
            "--target",
            X,
            "--cpu-profile=baseline",
        ])
        .output()
        .unwrap();
    assert!(
        ambient.status.success() && !cache_dir.exists(),
        "ambient absolute SILEX_CACHE_DIR must be ignored by release build: {ambient:?}"
    );
    for (target, fast) in [(X, V), (A, D)] {
        for (profile, status) in [
            ("baseline", "miss"),
            (fast, "miss"),
            ("baseline", "hit"),
            (fast, "hit"),
        ] {
            let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&t.0)
                .env("SILEX_CACHE_DIR", "")
                .env("TMPDIR", &t.0)
                .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
                .env_remove("LD_LIBRARY_PATH")
                .args([
                    "build",
                    "m.sx",
                    "--release",
                    "--stats",
                    "--cache-dir",
                    &cache_arg,
                    "--emit=obj",
                    "--out",
                    "out",
                    "--target",
                    target,
                    &format!("--cpu-profile={profile}"),
                ])
                .output()
                .unwrap();
            assert!(
                o.status.success()
                    && String::from_utf8_lossy(&o.stderr).contains(&format!("cache: {status}")),
                "{o:?}"
            );
            let asm = dump(&t, "out/m.o");
            if target == X {
                if profile == V {
                    assert!(asm.contains("vpmaddwd"), "{asm}");
                } else {
                    baseline(&asm);
                    assert!(asm.contains("pmaddwd"), "{asm}");
                }
            } else {
                assert_eq!(asm.contains("sdot"), profile == D, "{asm}");
                assert!(
                    !ops(&asm).any(|s| ["cas", "ldadd", "swp"].iter().any(|p| s.starts_with(p)))
                );
            }
        }
    }
}
#[test]
fn pvh() {
    let t = wasi::temp();
    t.source(
        &[
            DOT,
            "fn main(sink root:RootCap)->i32{
let n=atomic_u32_new(1u32);
var a=[0i8;16]; var b=[0i8;16]; var o=[0i32;4];
for i in 0..16 {a[i]=atomic_load(n,Relaxed) as i8; b[i]=atomic_load(n,Relaxed) as i8;}
dot(a[..],b[..],inout o[..]);o[0]+o[1]+o[2]+o[3]
}
",
        ]
        .concat(),
    );
    for emit in ["--emit=obj", "--emit=exe"] {
        let mut args = vec![
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            emit,
            "--out",
            "out",
        ];
        if emit == "--emit=exe" {
            args.push("--boot-format=pvh");
        }
        t.run(&args, B, None);
    }
    let asm = dump(&t, "out/m.o");
    baseline(&asm);
    assert!(asm.contains("pmaddwd"), "{asm}");
    let image = fs::read(t.0.join("out/m")).unwrap();
    assert!(
        image
            .windows(3)
            .filter(|w| *w == [0x66, 0x0f, 0xf5])
            .count()
            >= 2
    );
}
#[test]
fn guards() {
    let t = wasi::temp();
    fs::write(t.0.join("cpu.c"), CPU_RUNTIME).unwrap();
    fs::write(
        t.0.join("probe.c"),
        r#"
#include "cpu.c"
int main(void) {
uint32_t a[]={7,0x80000001u,0x38d83201,0x07008000,0x128,0x21,6};
#define OK silex_cpu_x86_64_v3_features_ok(a[0],a[1],a[2],a[3],a[4],a[5],a[6])
if (!OK) return 1;
for(int i=0;i<7;i++) {
 uint32_t save=a[i];
 for(unsigned j=0;j<32;j++) if(save & (1u<<j)){
 a[i]=save ^ (1u<<j);
 if(OK) return 2+i;
 a[i]=save;
 }
}
return silex_cpu_armv8_dotprod_hwcap_ok(~(1UL<<20)) || !silex_cpu_armv8_dotprod_hwcap_ok(1UL<<20);
}"#,
    )
    .unwrap();
    run(Command::new("clang")
        .current_dir(&t.0)
        .args(["probe.c", "-o", "probe"]));
    run(&mut Command::new(t.0.join("probe")));
    for (target, profile) in [(X, CpuProfile::X86_64V3), (A, CpuProfile::Armv8Dotprod)] {
        run(Command::new("clang")
            .current_dir(&t.0)
            .args(["-target", target, "-ffreestanding", "-O2", "-c", "cpu.c"])
            .args(startup_flags(profile)));
        let asm = dump(&t, "cpu.o");
        let startup = silex_codegen_mlir::entry_startup(
            profile,
            target,
            "copy_args();",
            "__silex_sandbox_init();",
        );
        assert!(
            startup.find("__silex_cpu_guard_").unwrap()
                < startup.find("__silex_sandbox_init").unwrap()
        );
        assert!(startup.find("();").unwrap() < startup.find("copy_args").unwrap());
        assert!(
            !silex_codegen_mlir::entry_startup(profile, "aarch64-apple-darwin", "", "")
                .contains("guard")
        );
        let wrapper = format!(
            "extern void copy_args(void),__silex_sandbox_init(void); int main(void){{{startup}return 0;}}"
        );
        fs::write(t.0.join("entry.c"), wrapper).unwrap();
        run(Command::new("clang")
            .current_dir(&t.0)
            .args(["-target", target, "-ffreestanding", "-O2", "-c", "entry.c"])
            .args(startup_flags(profile)));
        let entry = dump(&t, "entry.o");
        assert!(
            entry.rfind("__silex_cpu_guard_").unwrap()
                < entry.rfind("__silex_sandbox_init").unwrap(),
            "{entry}"
        );
        if target == X {
            baseline(&entry);
            baseline(&asm);
            assert!(asm.contains("xgetbv"));
        } else {
            assert!(asm.contains("getauxval"));
            assert!(!asm.contains("sdot"));
        }
    }
}

#[test]
fn constant_time_helpers() {
    let t = wasi::temp();
    t.source(
        r#"
export "C" fn eq(let a:u64,let b:u64)->u8{ct_eq_u64(a,b)}
export "C" fn pick(let c:u8,let a:u64,let b:u64)->u64{ct_select_u64(c,a,b)}
export "C" fn bytes(let a:Slice[u8],let b:Slice[u8])->u8{ct_eq_bytes(a,b)}
"#,
    );
    for (target, profile) in [(X, "baseline"), (X, V), (A, "baseline"), (A, D)] {
        t.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--emit=obj",
                "--out",
                "out",
                &format!("--cpu-profile={profile}"),
            ],
            target,
            None,
        );
        let asm = dump(&t, "out/m.o");
        for name in ["eq_u64", "select_u64", "eq_bytes"] {
            let body = asm
                .split_once(&format!("<__silex_ct_{name}>:"))
                .unwrap()
                .1
                .split("\n\n")
                .next()
                .unwrap();
            let mut branches = vec![];
            let mut flags = String::new();
            for line in body.lines().filter(|l| !l.trim().is_empty()) {
                let mut words = line.split_once(':').unwrap().1.split_whitespace();
                let op = words.next().unwrap();
                let args = words
                    .take_while(|s| !s.starts_with('<'))
                    .collect::<String>();
                assert!(
                    !op.contains("div")
                        && !op.starts_with("call")
                        && !op.starts_with("loop")
                        && !matches!(op, "b" | "bl" | "br" | "blr"),
                    "{body}"
                );
                if op.starts_with('j')
                    || op.starts_with("b.")
                    || op.starts_with("cb")
                    || matches!(op, "tbz" | "tbnz")
                {
                    assert_eq!(name, "eq_bytes", "{body}");
                    branches.push((
                        op,
                        if op == "cbz" {
                            args.split(',').next().unwrap().to_owned()
                        } else {
                            flags.clone()
                        },
                    ));
                } else if target == X || matches!(op, "cmp" | "subs" | "adds" | "ands" | "tst") {
                    flags = format!("{}{args}", op.trim_end_matches('q'));
                }
            }
            if name == "eq_bytes" {
                // M93 permits only mismatch, zero length and the public length countdown.
                assert_eq!(branches.len(), 3, "{body}");
                let checks = if target == X {
                    [
                        ("jne", "cmp%rcx,%rsi"),
                        ("je", "test%rsi,%rsi"),
                        ("jne", "dec%rsi"),
                    ]
                } else {
                    [
                        ("b.ne", "cmpx1,x3"),
                        ("cbz", "x1"),
                        ("b.ne", "subsx1,x1,#0x1"),
                    ]
                };
                for ((op, condition), (expected, input)) in branches.iter().zip(checks) {
                    assert_eq!(*op, expected, "{body}");
                    assert_eq!(
                        condition
                            .replace("#1", "#0x1")
                            .replace("cmp%rsi,%rcx", "cmp%rcx,%rsi"),
                        input,
                        "{body}"
                    );
                }
            }
        }
    }
}
#[test]
fn lane_and_matmul_oracle() {
    let t = wasi::temp();
    let q8 = include_str!("../../../benchmarks/systems/q8_matmul.sx");
    let q4 = include_str!("../../../benchmarks/systems/q4_matmul.sx");
    t.source(
        &[
            DOT,
            q8.split_once('\n').unwrap().1,
            q4.split_once('\n').unwrap().1,
        ]
        .join("\n"),
    );
    let oracle = r"
#include <stdint.h>
#include <stddef.h>
extern void dot(int8_t*,size_t,int8_t*,size_t,uint32_t*,size_t);
extern void q8_matmul(int8_t*,size_t,int8_t*,size_t,int32_t*,size_t,size_t,size_t,size_t);
extern void q4_matmul(int8_t*,size_t,uint8_t*,size_t,uint16_t*,size_t,uint32_t*,size_t,size_t,size_t,size_t);
int main(void) {
    /* startup */
    const int cases[][2]={{-128,-128},{127,127},{-128,127}};
    for (int k=0;k<3;k++) for (int i=0;i<16;i++) {
        int8_t a[16]={0}, b[16]={0};
        a[i]=cases[k][0]; b[i]=cases[k][1];
        uint32_t out[4], want[4];
        for(int j=0;j<4;j++) out[j]=want[j]=k==2?0x80000000u+j:0x7fffffffu-j;
        want[i/4]+=(uint32_t)(a[i]*b[i]);
        dot(a,16,b,16,out,4);
        for(int j=0;j<4;j++) if(out[j]!=want[j]) return 10+j;
    }
    int8_t a[64],b[160]; uint8_t w[80]; uint16_t scale[5];
    int32_t out[10]; uint32_t bits[10];
    for(int i=0;i<64;i++) a[i]=i*11-127;
    for(int i=0;i<160;i++) b[i]=i*7+21;
    for(int i=0;i<80;i++) w[i]=i*31;
    for(int i=0;i<5;i++) scale[i]=0x3f80;
    q8_matmul(a,64,b,160,out,10,2,5,2);
    q4_matmul(a,64,w,80,scale,5,bits,10,2,5,2);
    for(int i=0;i<10;i++){
        int s=0,q=0;
        for(int j=0;j<32;j++){
            int x=a[i/5*32+j], k=i%5*32+j;
            s+=x*b[k]; q+=x*(((w[k/2]>>(4*(k%2)))&15)-8);
        }
        union {float f;uint32_t u;} expected={.f=(float)q};
        if(out[i]!=s || bits[i]!=expected.u) return 20+i;
    }
    return 0;
}
";
    let tuned = if cfg!(target_arch = "x86_64") {
        CpuProfile::X86_64V3
    } else {
        CpuProfile::Armv8Dotprod
    };
    for (mode, profile) in [
        ("--dev", CpuProfile::Baseline),
        ("--release", CpuProfile::Baseline),
        ("--release", tuned),
    ] {
        let startup = silex_codegen_mlir::entry_startup(profile, silex_ir::HOST, "", "");
        fs::write(
            t.0.join("oracle.c"),
            oracle.replace("/* startup */", &startup),
        )
        .unwrap();
        t.run(
            &[
                "build",
                "m.sx",
                mode,
                "--emit=obj",
                "--out",
                "out",
                &format!("--cpu-profile={profile}"),
            ],
            "",
            None,
        );
        let mut clang = Command::new("clang");
        clang.current_dir(&t.0);
        if !startup.is_empty() {
            fs::write(t.0.join("cpu.c"), CPU_RUNTIME).unwrap();
            clang.args(startup_flags(profile)).arg("cpu.c");
        }
        run(clang.args(["oracle.c", "out/m.o", "-o", "oracle"]));
        let result = Command::new(t.0.join("oracle")).output().unwrap();
        if result.status.code() == Some(126) && !startup.is_empty() {
            assert!(String::from_utf8_lossy(&result.stderr).contains("Silex requires"));
        } else {
            assert!(result.status.success(), "{mode} {profile} {result:?}");
        }
    }
}
#[test]
fn hosted_profile() {
    let t = wasi::temp();
    t.grant("");
    t.source("fn main(sink root:RootCap)->i32{0i32}");
    let profile = if cfg!(target_arch = "x86_64") { V } else { D };
    let flag = format!("--cpu-profile={profile}");
    let report = t.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--emit=exe",
            "--out",
            "out",
            &flag,
        ],
        "",
        None,
    );
    assert!(report.contains(&format!(r#""cpu_profile":"{profile}""#)));
    t.run(
        &["verify", "out/m", "--manifest", "silex.toml", &flag],
        "",
        None,
    );
    t.run(
        &["verify", "out/m", "--manifest", "silex.toml"],
        "",
        Some("E0607"),
    );
    let out = Command::new(t.0.join("out/m")).output().unwrap();
    if !out.status.success() {
        assert_eq!(out.status.code(), Some(126));
        assert!(String::from_utf8_lossy(&out.stderr).contains("Silex requires"));
    }
}

#[test]
fn guard_imports_are_scoped() {
    use silex_codegen_mlir::native_verify::guard_import;
    for name in ["write", "_exit", "getauxval"] {
        for target in [X, A, "aarch64-apple-darwin"] {
            assert!(!guard_import(CpuProfile::Baseline, target, name));
            assert_eq!(
                guard_import(CpuProfile::X86_64V3, target, name),
                target == X && name != "getauxval"
            );
            assert_eq!(
                guard_import(CpuProfile::Armv8Dotprod, target, name),
                target == A
            );
        }
    }
    if cfg!(target_os = "linux") {
        let t = wasi::temp();
        let (profile, name) = if cfg!(target_arch = "x86_64") {
            (V, "write")
        } else {
            (D, "getauxval")
        };
        t.source(&format!(
            r#"export "C" fn {name}()->u64{{1048576u64}} fn main(sink root:RootCap){{}}"#
        ));
        let flag = format!("--cpu-profile={profile}");
        for cmd in ["build", "test"] {
            let mut args = vec![cmd, "m.sx", "--release", &flag];
            if cmd == "build" {
                args.push("--emit=exe");
            }
            t.run(&args, "", Some("E0505"));
        }
    }
}
