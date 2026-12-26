use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
fn fixture(name: &str, source: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("silex-m13-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[policy]\ncapabilities = [\"Gpu\",\"Gpu[Confidential]\"]\n",
    )
    .unwrap();
    fs::write(dir.join("a.sx"), source).unwrap();
    dir
}
fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
    cmd.current_dir(dir);
    cmd
}
fn ok(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?} {out:?}");
    String::from_utf8(out.stdout).unwrap()
}
fn failed(out: Output) -> String {
    assert!(!out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}
#[test]
fn canonical_only() {
    let dir = fixture("targets", "module a");
    for mode in ["--dev", "--release"] {
        for t in [
            "i686-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "arm64-apple-darwin",
            "wasm32",
            "aarch64-unknown-linux-gnu_ilp32",
            "x86_64-unknown-linux-gnux32",
            "aarch64-linux-gnu",
            "typo",
        ] {
            let json = failed(
                cli(&dir)
                    .args([
                        "build",
                        "missing.sx",
                        mode,
                        "--diag=json",
                        &format!("--target={t}"),
                    ])
                    .output()
                    .unwrap(),
            );
            assert!(
                json.starts_with("{\"schema_version\":1,")
                    && json.contains("\"error_count\":1")
                    && json.contains("\"code\":\"E0604_UNSUPPORTED_TARGET\"")
                    && json.contains("\"kind\":\"abi\""),
                "{json}"
            );
        }
    }
}
#[test]
fn clang_abi_and_native() {
    let types = [
        ("flag", "bool", "true"),
        ("s8", "i8", "-119"),
        ("s16", "i16", "-29000"),
        ("u8v", "u8", "237"),
        ("u16v", "u16", "64532"),
    ];
    let mut source = "module a\n".to_string();
    let mut caller = "#include \"a.h\"\nint main(void){\n".to_string();
    for (name, ty, val) in types {
        use std::fmt::Write;
        writeln!(source, "export \"C\" fn {name}(let x:{ty})->{ty}{{x}}").unwrap();
        writeln!(caller, "if({name}({val}) != {val}) return 1;").unwrap();
    }
    caller.push_str("return 0;}\n");
    let dir = fixture("abi", &source);
    fs::write(dir.join("main.c"), caller).unwrap();
    for target in silex_ir::TARGETS {
        for mode in ["--dev", "--release"] {
            let flag = format!("--target={target}");
            ok(cli(&dir).args(["build", "a.sx", mode, &flag, "--emit=h,obj,llvm-ir"]));
            let oracle = ok(Command::new("clang").current_dir(&dir).args([
                &flag,
                "-ffreestanding",
                "-S",
                "-emit-llvm",
                "main.c",
                "-o",
                "-",
            ]));
            let ll = fs::read_to_string(dir.join("a.ll")).unwrap();
            assert!(!ll.contains("target datalayout"));
            for (name, _, _) in types {
                let symbol = format!("@{name}(");
                let signature = |text: &str, prefix: &str| {
                    let line = text
                        .lines()
                        .find(|l| l.starts_with(prefix) && l.contains(&symbol))
                        .unwrap();
                    let (ret, arg) = line.split_once(&symbol).unwrap();
                    [ret, arg].map(|s| [s.contains("zeroext"), s.contains("signext")])
                };
                assert_eq!(
                    signature(&oracle, "declare"),
                    signature(&ll, "define"),
                    "{target} {name}"
                );
            }
            if target == silex_ir::HOST {
                ok(Command::new("clang")
                    .current_dir(&dir)
                    .args(["main.c", "a.o", "-o", "driver"]));
                ok(&mut Command::new(dir.join("driver")));
            }
        }
    }
}
#[test]
fn stack_probes_and_early_exit_wipes() {
    // m12_comptime_ct::native_and_disassembly checks all three CT helpers on this matrix.
    let dir = fixture(
        "probe",
        r#"module a
export "C" fn probe(let early:bool)->u32{var a:Arena[65536]@enclave=Arena::new();if early{return 1u32;} 2u32}"#,
    );
    for target in silex_ir::TARGETS {
        for mode in ["--dev", "--release"] {
            ok(cli(&dir).args([
                "build",
                "a.sx",
                mode,
                &format!("--target={target}"),
                "--emit=obj,llvm-ir,ir",
            ]));
            let ir = fs::read_to_string(dir.join("a.sx.ir")).unwrap();
            let exits = ir
                .split("bb")
                .filter(|b| b.contains("Some(Return"))
                .collect::<Vec<_>>();
            assert_eq!(exits.len(), 2);
            assert!(
                exits
                    .iter()
                    .all(|b| b.contains("VolatileZeroize") && b.contains("len: 65552"))
            );
            let ll = fs::read_to_string(dir.join("a.ll")).unwrap();
            assert!(
                ll.contains("\"probe-stack\"=\"inline-asm\"")
                    && ll.matches("i64 65552, i1 true").count() >= 2
            );
            let host_target = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                "aarch64-apple-darwin"
            } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
                "aarch64-unknown-linux-gnu"
            } else {
                "x86_64-unknown-linux-gnu"
            };
            let Some(asm) = ["llvm-objdump", "objdump"].into_iter().find_map(|tool| {
                Command::new(tool)
                    .current_dir(&dir)
                    .args(["-dr", "a.o"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            }) else {
                assert_ne!(target, host_target, "objdump required for host target");
                continue;
            };
            let asm = String::from_utf8(asm.stdout).unwrap();
            assert!(
                asm.contains("0x1000") || asm.contains("4096") || asm.contains("lsl #12"),
                "{asm}"
            );
            if mode == "--dev" {
                let count = if target.starts_with("aarch64") {
                    asm.matches("stlrb").count()
                } else {
                    asm.matches("movb").count() + asm.matches("mfence").count()
                };
                // Separate wipe loops survive at each return and on the invalid bool trap.
                assert!(count >= 3, "{asm}");
            } else {
                // LLVM can merge both returns, inline the cold trap wipe as rep stosb, and
                // dead-store-eliminate the non-volatile initial zeroing before the volatile wipe.
                // Count at least the shared return wipe and the trap wipe (>= 2).
                assert!(
                    asm.matches("memset").count()
                        + asm.matches("bzero").count()
                        + asm.matches("stosb").count()
                        >= 2,
                    "{asm}"
                );
            }
            if target.starts_with("aarch64") {
                assert!(
                    (asm.contains("wzr, [sp, x16]") && asm.contains("b.gt"))
                        || (asm.contains("xzr, [sp]") && asm.contains("b.ne")),
                    "{asm}"
                );
            } else {
                assert!(asm.contains("(%rsp)") && asm.contains("jne"), "{asm}");
            }
        }
    }
}
const SIM: &str = r"module a
kernel fn inc(inout x:MutSlice[u8]@gpu){
 let i=gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();
 x[i]=x[i]+1u8;
}
fn sim_test_inc(inout src:MutSlice[u8],inout public_x:MutSlice[u8]@gpu,let g:cap Gpu){
 var local:[u8;8]=[0u8;8]; let dst:MutSlice[u8]=local[..];
 src[7]=41u8;
 copy_to_gpu(src,inout public_x,g);
 gpu_launch(inc,2usize,4usize,g,inout public_x);
 copy_from_gpu(public_x,inout dst,g);
 if dst[7]!=42u8 || dst[0]!=1u8 || dst[4]!=1u8 {let a=dst[9];}
}";
#[test]
fn sequential_roundtrip() {
    let dir = fixture("public", SIM);
    fs::write(dir.join("b.sx"), SIM.replace("module a", "module b")).unwrap();
    let json = ok(cli(&dir).args(["test", ".", "--gpu=sim", "--diag=json"]));
    assert!(json.contains("\"passed\":2"), "{json}");
    let constant = SIM
        .replace("module a", "module a const DATA:[u8;8]=[1u8;8];")
        .replace("inout src:MutSlice[u8],", "")
        .replace("src[7]=41u8;", "let src:Slice[u8]=DATA[..];")
        .replace("42u8", "2u8")
        .replace("!=1u8", "!=2u8");
    let dir = fixture("constant", &constant);
    assert!(ok(cli(&dir).args(["test", "a.sx", "--gpu=sim"])).contains("1 passed"));
    let secret = SIM
        .replace("public_", "secret_")
        .replace("cap Gpu", "cap Gpu[Confidential]")
        .replace("MutSlice[u8],", "MutSlice[u8]@enclave,")
        .replace("local:[u8;8]", "local:[u8;8]@enclave")
        .replace("dst:MutSlice[u8]=", "dst:MutSlice[u8]@enclave=");
    let dir = fixture("secret", &secret);
    assert!(ok(cli(&dir).args(["test", "a.sx", "--gpu=sim"])).contains("1 passed"));
}
#[test]
fn dispatch_rejections() {
    let mixed="module a
 kernel fn mix(let x:Slice[u8]@gpu,inout y:MutSlice[u8]@gpu){if gpu_block_id_x()==0 && gpu_thread_id_x()==0{y[0]=x[0];}}
 fn sim_test_mix(let secret_x:Slice[u8]@gpu,inout public_y:MutSlice[u8]@gpu,let g:cap Gpu[Confidential]){
 gpu_launch(mix,1usize,1usize,g,secret_x,inout public_y);}";
    let dir = fixture("bad", mixed);
    for src in [
        mixed.into(),
        mixed.replace("[Confidential]", ""),
        SIM.replace("2usize", "3usize"),
        SIM.replace("2usize", "0usize"),
        SIM.replace("public_", "secret_"),
        SIM.replace("42u8", "41u8"),
    ] {
        fs::write(dir.join("a.sx"), src).unwrap();
        let json = failed(
            cli(&dir)
                .args(["test", "a.sx", "--gpu=sim", "--diag=json"])
                .output()
                .unwrap(),
        );
        assert!(json.contains("\"failed\":1"), "{json}");
    }
    for (cmd, flag) in [("build", "--gpu=sim"), ("test", "--gpu=other")] {
        assert!(
            failed(
                cli(&dir)
                    .args([cmd, "a.sx", flag, "--diag=json"])
                    .output()
                    .unwrap()
            )
            .contains("E0605")
        );
    }
}
#[test]
fn validators() {
    let dir = fixture("tools", include_str!("fixtures/vector.sx"));
    for cmd in ["build", "test"] {
        for (format, tool) in [
            ("mlir", "mlir-opt"),
            ("ptx", "ptxas"),
            ("spv", "spirv-val"),
            ("", "mlir-opt"),
        ] {
            let mut command = cli(&dir);
            command
                .env("PATH", &dir)
                .args([cmd, "a.sx", "--require-gpu-tools", "--diag=json"]);
            if !format.is_empty() {
                command.arg(format!("--emit={format}"));
            }
            let json = failed(command.output().unwrap());
            assert!(json.contains("E0605") && json.contains(tool), "{json}");
        }
    }
    let out = cli(&dir)
        .env("PATH", &dir)
        .args(["build", "a.sx", "--emit=mlir,ptx,spv"])
        .output()
        .unwrap();
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stderr)
                .matches("validation skipped")
                .count()
                == 3
    );
}
#[test]
fn validator_failure_is_fatal() {
    use std::os::unix::fs::PermissionsExt;
    let dir = fixture("broken", include_str!("fixtures/vector.sx"));
    let script = dir.join("ptxas");
    fs::write(
        &script,
        "#!/bin/sh\nif [ \"$1\" = --version ]; then exit 0; fi\necho rejected >&2\nexit 3\n",
    )
    .unwrap();
    fs::set_permissions(script, fs::Permissions::from_mode(0o700)).unwrap();
    let json = failed(
        cli(&dir)
            .env("PATH", &dir)
            .args([
                "build",
                "a.sx",
                "--emit=ptx",
                "--require-gpu-tools",
                "--diag=json",
            ])
            .output()
            .unwrap(),
    );
    assert!(
        json.contains("E0605")
            && json.contains("ptxas validation failed")
            && json.contains("rejected"),
        "{json}"
    );
}
#[test]
fn c_runtime_checks_and_wipes() {
    let dir = fixture("runtime", "module a");
    let c = [
        r#"
#include <stdlib.h>
#include <unistd.h>
static void *first, *second;
static volatile unsigned char *stack_secret;
static void observe(void *p) {
    if (*stack_secret) _exit(92);
    if (p == first || p == second) {
        for (int i=0; i<8; ++i) if (((volatile unsigned char*)p)[i]) _exit(90);
        if (write(1, "wipe", 4) != 4) _exit(91);
    }
    free(p);
}
#define free observe
"#,
        include_str!("../../../include/silex_gpu_rt.h"),
        include_str!("../src/sim.c"),
        r"
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    unsigned char local[8] = {42};
    stack_secret = local;
    silex_sim_push(local, sizeof local, 1);
    first = silex_sim_alloc_gpu(8, true);
    second = silex_sim_alloc_gpu(8, true);
    memset(first, 43, 8);
    memset(second, 99, 8);
    uintptr_t p = (uintptr_t)first;
    uintptr_t pub = (uintptr_t)silex_sim_alloc_gpu(8, false);
    uintptr_t host = (uintptr_t)silex_sim_fixture(8, 0, 0);
    static unsigned char data[8] = {1};
    silex_sim_constant(data, sizeof data);
    switch (atoi(argv[1])) {
        case 0: silex_sim_check(p+1, 7, 1, 1); silex_sim_teardown(); return 0;
        case 1: silex_sim_check(p+1, 8, 1, 1); break;
        case 2: silex_sim_check(UINTPTR_MAX-1, 8, 1, 1); break;
        case 3: silex_sim_check(host, 8, 1, 0); break;
        case 4: silex_sim_check(p, 8, 1, 0); break;
        case 5: silex_sim_check(p, 8, 1, 1); silex_sim_check(pub, 8, 1, 1); break;
        case 6: silex_sim_copy_from_gpu(p, host, 8, 1, 0); break;
        case 7: silex_sim_copy_from_gpu(p, host, 8, 1, 1); break;
        case 8: silex_sim_copy_to_gpu(host, p, 8, 0, 0); break;
        case 9: silex_sim_free_gpu(first); silex_sim_check(p, 8, 1, 1); break;
        case 10: silex_sim_launch(SIZE_MAX, 2); break;
        case 11: silex_sim_launch(1, 0); break;
        case 12: silex_sim_check(p, SIZE_MAX, 8, 1); break;
        case 13: silex_sim_check(1, 8, 1, 0); break;
        case 14: silex_sim_copy_from_gpu(p, host, 8, 0, 0); break;
        case 15: silex_sim_launch(1, 1025); break;
        case 16: silex_sim_push(first, 4, 0); break;
        case 17: silex_sim_constant((void *)(p+1), 2); break;
        case 18: silex_sim_copy_to_gpu((uintptr_t)local, pub, 8, 0, 1); break;
        case 19: silex_sim_copy_to_gpu((uintptr_t)local, pub, 8, 1, 1); break;
        case 20: silex_sim_copy_to_gpu(host, p, 8, 1, 1); break;
        case 21: silex_sim_copy_to_gpu((uintptr_t)data, p, 8, 1, 1); break;
        case 22: silex_sim_copy_to_gpu((uintptr_t)data+1, p, 8, 1, 0); break;
    }
    return 88;
}
",
    ]
    .concat();
    fs::write(dir.join("runtime.c"), c).unwrap();
    ok(Command::new("clang").current_dir(&dir).args([
        "-std=c99",
        "-O3",
        "-Wall",
        "-Werror",
        "runtime.c",
        "-o",
        "runtime",
    ]));
    for n in 0..=22 {
        let out = Command::new(dir.join("runtime"))
            .arg(n.to_string())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(if n == 0 { 0 } else { 97 }),
            "case {n}"
        );
        assert_eq!(out.stdout, b"wipewipe", "case {n}");
    }
}

#[test]
fn reject_invalid_test_entries() {
    for (name, src, sim) in [
        (
            "wide",
            "type WideBuf = MutSlice[u8] where self.len == 1184; fn sim_test_wide(inout buf:WideBuf){}",
            true,
        ),
        (
            "cap-space",
            "fn sim_test_cap(let g:cap Gpu@enclave){}",
            true,
        ),
        ("generic", "fn sim_test_gen[T](let x:T){}", true),
        ("fork", "export \"C\" fn fork(){}", false),
        ("flush", "export \"C\" fn fflush(){}", true),
    ] {
        let dir = fixture(name, &format!("module a {src}"));
        let mut cmd = cli(&dir);
        cmd.args(["test", "a.sx", "--diag=json"]);
        if sim {
            cmd.arg("--gpu=sim");
        }
        let json = failed(cmd.output().unwrap());
        assert!(json.contains("E0605_CODEGEN_ERROR"), "{name} {json}");
    }
}

#[test]
fn discover_only_root_sim_tests() {
    let dir = fixture("roots", "module a pub fn sim_test_once(){}");
    fs::write(
        dir.join("b.sx"),
        "module b import a {sim_test_once} fn helper(){sim_test_once();}",
    )
    .unwrap();
    let json = ok(cli(&dir)
        .env("CCC_OVERRIDE_OPTIONS", "+-invalid-runner-option")
        .args(["test", ".", "--gpu=sim", "--diag=json"]));
    assert_eq!(json.matches("sim_test_once").count(), 1, "{json}");
}

#[test]
fn confidential_uploads() {
    let source = SIM
        .replace("public_", "secret_")
        .replace("cap Gpu", "cap Gpu[Confidential]")
        .replace("local:[u8;8]", "local:[u8;8]@enclave")
        .replace("dst:MutSlice[u8]=", "dst:MutSlice[u8]@enclave=");
    let dir = fixture("raise", &source);
    assert!(ok(cli(&dir).args(["test", "a.sx", "--gpu=sim"])).contains("1 passed"));
    let constant = source
        .replace("module a", "module a const DATA:[u8;8]=[41u8;8];")
        .replace("inout src:MutSlice[u8],", "")
        .replace("src[7]=41u8;", "let src:Slice[u8]=DATA[..];")
        .replace("!=1u8", "!=42u8");
    fs::write(dir.join("a.sx"), constant).unwrap();
    assert!(ok(cli(&dir).args(["test", "a.sx", "--gpu=sim"])).contains("1 passed"));
}

#[test]
fn host_validation() {
    let dir = fixture("host-validation", "module a fn host(){}");
    for (format, expected) in [("ptx", "kernel"), ("spv", "kernel"), ("mlir", "mlir-opt")] {
        let mut cmd = cli(&dir);
        cmd.env("PATH", &dir)
            .args(["test", "a.sx", "--diag=json", &format!("--emit={format}")]);
        if format == "mlir" {
            cmd.arg("--require-gpu-tools");
        }
        let json = failed(cmd.output().unwrap());
        assert!(json.contains("E0605") && json.contains(expected), "{json}");
    }
}
