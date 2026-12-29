#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use silex_codegen_mlir::{CPU_RUNTIME, CpuProfile, entry_startup, native_verify, startup_flags};
use std::{fs, process::Command};
const PROFILE: CpuProfile = CpuProfile::X86_64Avx512Vnni;
const V3: &str = "--cpu-profile=x86-64-v3";
const DOT: &str = r#"export "C" fn dot(let a:Slice[i8],let b:Slice[i8],inout o:MutSlice[i32]) {
    let x=simd_load_i8x16(a,0usize);
    let y=simd_load_i8x16(b,0usize);
    let acc=simd_load_i32x4(o[..],0usize);
    let r=simd_dot_acc_i8x16(x,y,acc);
    simd_store_i32x4(inout o[..],0usize,r);
    simd_store_i32x4(inout o[..],4usize,simd_add_i32x4(r,acc));
}"#;
const INTRINSIC: &str = "llvm.x86.avx512.vpdpbusd.128";

const X: &str = "x86_64-unknown-linux-gnu";
const FLAG: &str = "--cpu-profile=x86-64-avx512-vnni";

#[test]
fn profiles() {
    let t = wasi::temp();
    t.source("fn main(sink root:RootCap){}");
    t.grant("");
    let expected = r#""cpu_profile":"x86-64-avx512-vnni""#;
    assert!(
        t.run(&["inspect", "--json", "m.sx", FLAG], X, None)
            .contains(expected)
    );
    t.run(&["check", "m.sx", FLAG, "--no-cache"], X, None);
    let error = Some("E0604_UNSUPPORTED_TARGET");
    for target in [
        "aarch64-apple-darwin",
        "aarch64-unknown-linux-gnu",
        "wasm32-wasip1",
        "wasm32-unknown-unknown",
    ] {
        assert!(
            t.run(
                &["build", "m.sx", "--release", FLAG, "--no-cache"],
                target,
                error,
            )
            .contains("CPU profile")
        );
    }
    assert!(
        t.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                FLAG,
                "--no-cache",
            ],
            "x86_64-unknown-none-elf",
            error,
        )
        .contains("CPU profile")
    );
    t.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            FLAG,
            "--no-cache",
        ],
        X,
        error,
    );
    for boot in ["--boot-format=pvh", "--boot-format=igvm"] {
        let mut args = vec![
            "build",
            "m.sx",
            "--release",
            FLAG,
            "--freestanding",
            "--emit=exe",
            boot,
            "--no-cache",
        ];
        if boot.ends_with("igvm") {
            args.push("--boot-tee=sev-snp");
        }
        t.run(&args, "x86_64-unknown-none-elf", error);
    }
    t.run(&["build", "m.sx", "--dev", FLAG, "--no-cache"], X, error);
    t.run(&["test", "m.sx", "--dev", FLAG, "--no-cache"], "", error);
    t.source(DOT);
    let cli_ir = build(&t, FLAG);
    fs::write(
        t.0.join("silex.toml"),
        "[package]\nname=\"m\"\nversion=\"1.0.0\"\n[build]\ncpu_profile=\"x86-64-avx512-vnni\"\n",
    )
    .unwrap();
    assert!(
        t.run(&["inspect", "--json", "m.sx"], X, None)
            .contains(expected)
    );
    t.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--emit=llvm-ir",
            "--out",
            "manifest",
            "--no-cache",
        ],
        X,
        None,
    );
    assert_eq!(
        fs::read_to_string(t.0.join("manifest/m.ll")).unwrap(),
        cli_ir
    );
}

fn run(cmd: &mut Command) -> String {
    let o = cmd.output().unwrap();
    assert!(o.status.success(), "{cmd:?} {o:?}");
    String::from_utf8(o.stdout).unwrap()
}
fn dump(t: &wasi::Temp, file: &str, flags: &str) -> String {
    const XCODE_OBJDUMP: &str = "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/llvm-objdump";
    let mut cmd = if cfg!(target_os = "macos")
        && let Ok(path) = Command::new("xcrun")
            .args(["--find", "llvm-objdump"])
            .output()
        && path.status.success()
    {
        Command::new(String::from_utf8(path.stdout).unwrap().trim())
    } else if cfg!(target_os = "macos") && std::path::Path::new(XCODE_OBJDUMP).is_file() {
        Command::new(XCODE_OBJDUMP)
    } else {
        Command::new("llvm-objdump")
    };
    run(cmd.current_dir(&t.0).args([flags, file]))
}
#[test]
fn features_and_probe_order() {
    let t = wasi::temp();
    fs::write(t.0.join("cpu.c"), CPU_RUNTIME).unwrap();
    fs::write(
        t.0.join("probe.c"),
        r#"
#include "cpu.c"
#include <assert.h>
// max basic, max extended, extended ECX, leaf 1 ECX/EDX, leaf 7 EBX/ECX, XCR0
static unsigned f[]={7,0x80000001u,0x21,0x38d83201,0x07008000,0xc0030128,0x800,0xe6};
static unsigned reads, step;
static uint64_t xcr(void){ assert(step==5); reads++; return f[7]; }
static silex_cpuid_regs query(unsigned leaf,unsigned sub){
    static const unsigned order[]={0,0x80000000u,0x80000001u,1,7};
    assert(sub==0 && step<5 && leaf==order[step++]);
    switch(leaf){
    case 0: return (silex_cpuid_regs){.eax=f[0]};
    case 0x80000000u: return (silex_cpuid_regs){.eax=f[1]};
    case 0x80000001u: return (silex_cpuid_regs){.ecx=f[2]};
    case 1: return (silex_cpuid_regs){.ecx=f[3],.edx=f[4]};
    default: return (silex_cpuid_regs){.ebx=f[5],.ecx=f[6]};
    }
}
static void check(int expected, unsigned queries, unsigned xgets){
    reads=step=0;
    assert(silex_cpu_x86_64_avx512_vnni_features_ok(
        f[0],f[1],f[3],f[4],f[5],f[6],f[2],f[7])==expected);
    assert(silex_cpu_avx512_vnni_probe(query,xcr)==expected);
    assert(step==queries && reads==xgets);
}
int main(void){
    static const unsigned stops[]={1,2,3,4,4,5,5,5};
    check(1,5,1);
    for(unsigned i=0;i<8;i++) for(unsigned bit=0;bit<32;bit++) if(f[i]&BIT(bit)){
        f[i]^=BIT(bit);
        check(0,stops[i],i==7);
        f[i]^=BIT(bit);
    }
    f[7]=~0u;
    check(1,5,1);
}
"#,
    )
    .unwrap();
    run(Command::new("clang").current_dir(&t.0).args([
        "-std=c11", "-Wall", "-Wextra", "-Werror", "probe.c", "-o", "probe",
    ]));
    run(&mut Command::new(t.0.join("probe")));
}

fn build(t: &wasi::Temp, flag: &str) -> String {
    t.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--no-cache",
            "--emit=llvm-ir,obj",
            "--out",
            "out",
            flag,
        ],
        X,
        None,
    );
    fs::read_to_string(t.0.join("out/m.ll")).unwrap()
}

#[test]
fn kernels() {
    let t = wasi::temp();
    for (name, src) in [
        (
            "q8",
            include_str!("../../../benchmarks/systems/q8_matmul.sx"),
        ),
        (
            "q4",
            include_str!("../../../benchmarks/systems/q4_matmul.sx"),
        ),
        ("dot", DOT),
    ] {
        t.source(if name == "dot" {
            src
        } else {
            src.split_once('\n').unwrap().1
        });
        let ir = build(&t, FLAG);
        assert!(ir.contains(&format!("call <4 x i32> @{INTRINSIC}(")));
        let asm = dump(&t, "out/m.o", "-d");
        let line = asm
            .lines()
            .find(|l| l.split_whitespace().any(|w| w == "vpdpbusd"))
            .unwrap();
        assert!(line.contains("xmm"), "{name} {line}");
        fs::write(t.0.join(format!("{name}.ll")), portable_ir(&ir)).unwrap();
    }
    fs::write(
        t.0.join("oracle.c"),
        r"
#include <stddef.h>
#include <stdint.h>
extern void dot(int8_t*,size_t,int8_t*,size_t,uint32_t*,size_t);
extern void q8_matmul(int8_t*,size_t,int8_t*,size_t,uint32_t*,size_t,size_t,size_t,size_t);
extern void q4_matmul(int8_t*,size_t,uint8_t*,size_t,uint16_t*,size_t,uint32_t*,size_t,size_t,size_t,size_t);
static int matrix(void) {
    // Two blocks per row, one four-column group and one tail column.
    int8_t a[64], b[160];
    uint8_t w[80];
    uint16_t scales[5]={0x3f80,0x3f80,0x3f80,0x3f80,0x3f80};
    uint32_t q8[10]={0}, q4[10]={0};
    for(int i=0;i<64;i++) a[i]=(i*73%256)-128;
    for(int i=0;i<160;i++) b[i]=127-(i*41%256);
    for(int i=0;i<80;i++) w[i]=(uint8_t)(i*97+15);
    q8_matmul(a,64,b,160,q8,10,2,5,2);
    q4_matmul(a,64,w,80,scales,5,q4,10,2,5,2);
    for(int i=0;i<10;i++){
        int sum8=0,sum4=0;
        for(int k=0;k<32;k++){
            int x=a[i/5*32+k], j=i%5*32+k;
            sum8+=x*b[j];
            sum4+=x*(((w[j/2]>>(4*(j%2)))&15)-8);
        }
        union { float f; uint32_t bits; } expected = { (float)sum4 };
        if(q8[i]!=(uint32_t)sum8 || q4[i]!=expected.bits) return 20+i;
    }
    return 0;
}
int main(void) {
    int8_t a[16]={-128,-128,-128,-128, 1,0,0,0, -128,127,-1,2, 3,-7,9,12};
    int8_t b[16]={-128,-128,-128,-128, 1,0,0,0, 127,-128,3,-4, 7,8,-9,10};
    for (int n=0;n<17;n++) {
        uint32_t acc[4]={0,INT32_MAX,0x80000000u,31},out[8]={0};
        for(int j=0;j<4;j++)out[j]=acc[j];
        dot(a,16,b,16,out,8);
        for(int j=0;j<4;j++) {
            uint32_t sum=acc[j];
            for(int k=4*j;k<4*j+4;k++)sum+=(uint32_t)(a[k]*b[k]);
            if(out[j]!=sum || out[4+j]!=sum+acc[j])return 10+j;
        }
        for(int i=0;i<16;i++){a[i]=i==n?-128:0; b[i]=127;}
    }
    return matrix();
}
",
    )
    .unwrap();
    run(Command::new("clang").current_dir(&t.0).args([
        "-O2", "oracle.c", "q8.ll", "q4.ll", "dot.ll", "-o", "oracle",
    ]));
    run(&mut Command::new(t.0.join("oracle")));
}

#[test]
fn constant_time_helpers() {
    let t = wasi::temp();
    t.source(
        r#"
export "C" fn eq(let a:u64,let b:u64)->u8{ct_eq_u64(a,b)}
export "C" fn pick(let c:u8,let a:u64,let b:u64)->u64{ct_select_u64(c,a,b)}
export "C" fn eq_slice(let a:Slice[u8],let b:Slice[u8])->u8{ct_eq_bytes(a,b)}
"#,
    );
    build(&t, FLAG);
    let asm = dump(&t, "out/m.o", "-d");
    for name in ["eq_u64", "select_u64"] {
        let body = body(&asm, &format!("__silex_ct_{name}"));
        let ops: Vec<_> = instructions(body).map(|(_, op)| op).collect();
        assert!(
            ops.len() > 1 && ops.iter().any(|o| o.starts_with("ret")),
            "{body}"
        );
        assert!(
            !ops.iter().any(|o| o.starts_with('j')
                || o.starts_with("loop")
                || o.starts_with("call")
                || o.contains("div")
                || *o == "<unknown>"),
            "{body}"
        );
    }
    let eq_body = body(&asm, "__silex_ct_eq_bytes");
    let mut branches = vec![];
    let mut flags = String::new();
    for line in eq_body.lines().filter(|l| !l.trim().is_empty()) {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        let mut words = rest
            .split_whitespace()
            .skip_while(|s| s.len() == 2 && u8::from_str_radix(s, 16).is_ok());
        let Some(op) = words.next() else {
            continue;
        };
        let args = words
            .take_while(|s| !s.starts_with('<'))
            .collect::<String>();
        assert!(
            !op.contains("div")
                && !op.starts_with("call")
                && !op.starts_with("loop")
                && op != "<unknown>",
            "{eq_body}"
        );
        if op.starts_with('j') {
            branches.push((op, flags.clone()));
        } else {
            flags = format!("{}{args}", op.trim_end_matches('q'));
        }
    }
    // M93/M97 permit only length mismatch, zero length, and the public length countdown.
    assert_eq!(branches.len(), 3, "{eq_body}");
    for ((op, condition), (expected, input)) in branches.iter().zip([
        ("jne", "cmp%rcx,%rsi"),
        ("je", "test%rsi,%rsi"),
        ("jne", "dec%rsi"),
    ]) {
        assert_eq!(*op, expected, "{eq_body}");
        assert_eq!(
            condition.replace("cmp%rsi,%rcx", "cmp%rcx,%rsi"),
            input,
            "{eq_body}"
        );
    }
}
fn body<'a>(asm: &'a str, name: &str) -> &'a str {
    asm.split_once(&format!("<{name}>:"))
        .unwrap()
        .1
        .split("\n\n")
        .next()
        .unwrap()
}
fn instructions(body: &str) -> impl Iterator<Item = (&str, &str)> {
    body.lines().filter_map(|line| {
        let (address, rest) = line.split_once(':')?;
        u64::from_str_radix(address.trim(), 16).ok()?;
        let mut words = rest.split_whitespace();
        let first = words.next()?;
        u8::from_str_radix(first, 16).ok()?;
        Some((
            first,
            words.find(|s| s.len() != 2 || u8::from_str_radix(s, 16).is_err())?,
        ))
    })
}

// Link a Linux PIE for offline verification even when the host has no Linux
// sysroot. Only the two libc imports are stubs. Never execute this fixture.
#[test]
fn startup_and_verification() {
    let t = wasi::temp();
    t.grant("");
    t.source("fn main(sink root:RootCap)->i32{0i32}");
    let sysroot = run(Command::new("rustc").args(["--print", "sysroot"]));
    let host = run(Command::new("rustc").arg("-vV"));
    let host = host.lines().find_map(|s| s.strip_prefix("host: ")).unwrap();
    let linker = format!("{}/lib/rustlib/{host}/bin/rust-lld", sysroot.trim());
    let link = |args: &[&str]| {
        run(Command::new(&linker)
            .current_dir(&t.0)
            .args(["-flavor", "gnu", "-m", "elf_x86_64", "--hash-style=sysv"])
            .args(args))
    };
    let compile = |file: &str, p| {
        run(Command::new("clang")
            .current_dir(&t.0)
            .args(["-target", X, "-ffreestanding", "-fPIC", "-O2", "-c", file])
            .args(startup_flags(p)))
    };
    fs::write(
        t.0.join("imports.c"),
        "void write(void){} void _exit(void){}",
    )
    .unwrap();
    compile("imports.c", CpuProfile::Baseline);
    link(&[
        "-shared",
        "-soname",
        "libc.so.6",
        "imports.o",
        "-o",
        "imports.so",
    ]);
    fs::write(t.0.join("cpu.c"), CPU_RUNTIME).unwrap();
    fs::write(
        t.0.join("calls.c"),
        "void copy_args(void){} int silex_main(void){return 0;}",
    )
    .unwrap();
    compile("calls.c", CpuProfile::Baseline);
    let policy = native_verify::policy_descriptor_from_policies([(
        &silex_typeck::PackageId::Root,
        &silex_typeck::BuildPolicy::default(),
    )])
    .unwrap();
    let policy = policy
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(native_verify::profile_flags(PROFILE), 1 << 13);
    assert_eq!(
        native_verify::cpu_guard(PROFILE, X),
        Some("__silex_cpu_guard_x86_64_avx512_vnni")
    );
    compile("cpu.c", PROFILE);
    let startup = entry_startup(PROFILE, X, "copy_args();", "");
    for flags in [
        1 << 13,
        (1 << 12) | (1 << 13),
        1 << 12,
        1 << 10,
        0,
        1 << 14,
        (1 << 13) | (1 << 14),
    ] {
        fs::write(
            t.0.join("entry.c"),
            format!(
                r#"
__attribute__((section("__sx_units"))) const unsigned long silex_units[5]={{{flags}}};
__attribute__((section("__sx_policy"))) const unsigned char silex_policy[]={{{policy}}};
extern void copy_args(void);
extern int silex_main(void);
int main(void){{{startup}return silex_main();}}
"#
            ),
        )
        .unwrap();
        compile("entry.c", PROFILE);
        link(&[
            "-pie",
            "--dynamic-linker",
            "/lib64/ld-linux-x86-64.so.2",
            "-e",
            "main",
            "entry.o",
            "calls.o",
            "cpu.o",
            "imports.so",
            "-o",
            "image",
        ]);
        let verify = |f, error| {
            t.run(
                &[
                    "verify",
                    "image",
                    "--manifest",
                    "silex.toml",
                    "--json",
                    "--no-cache",
                    f,
                ],
                X,
                error,
            )
        };
        let error = Some(r#""error_code":"E0607""#);
        if flags != 1 << 13 {
            verify(FLAG, error);
            if flags == 1 << 10 {
                // Correct v3 bit, but the image still links the AVX-512 guard.
                assert!(verify(V3, error).contains("incorrect native runtime units"));
            }
            continue;
        }
        let guard = native_verify::cpu_guard(PROFILE, X).unwrap();
        let symbols = dump(&t, "image", "-t");
        assert_eq!(
            symbols.matches("__silex_cpu_guard_").count(),
            1,
            "{symbols}"
        );
        let asm = dump(&t, "image", "-d");
        let main = body(&asm, "main");
        let probe = body(&asm, guard);
        assert!(
            probe.contains("xgetbv") && probe.contains("cpuid"),
            "{probe}"
        );
        assert!(
            main.find(guard).unwrap() < main.find("<copy_args>").unwrap()
                && main.find("<copy_args>").unwrap() < main.find("<silex_main>").unwrap(),
            "{main}"
        );
        for routine in [main, probe] {
            assert!(instructions(routine).count() > 1);
            for (byte, op) in instructions(routine) {
                assert!(
                    !matches!(byte, "c4" | "c5" | "62")
                        && !op.starts_with('v')
                        && op != "<unknown>",
                    "{routine}"
                );
            }
        }
        // On a native Linux host also exercise the compiler's complete link path.
        if silex_ir::HOST == X {
            t.run(
                &[
                    "build",
                    "m.sx",
                    "--release",
                    "--emit=exe",
                    "--out",
                    "out",
                    FLAG,
                    "--no-cache",
                ],
                X,
                None,
            );
            t.run(
                &["verify", "out/m", "--manifest", "silex.toml", FLAG],
                X,
                None,
            );
            t.run(
                &["verify", "out/m", "--manifest", "silex.toml", V3],
                X,
                Some("E0607"),
            );
            let out = Command::new(t.0.join("out/m")).output().unwrap();
            if !out.status.success() {
                assert_eq!(out.status.code(), Some(126));
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(stderr.contains("Silex requires x86-64-v3"), "{stderr}");
                assert!(stderr.contains("AVX-512 VNNI"), "{stderr}");
            }
        }
        assert!(verify(FLAG, None).contains(&format!(r#""cpu_profile":"{PROFILE}""#)));
        assert!(verify(V3, Some("E0607")).contains("incorrect CPU profile"));
    }
}

// Replace only the target intrinsic with its lane semantics. Keep the
// compiler's loads, casts, accumulator, reductions and stores intact.
fn portable_ir(ir: &str) -> String {
    use std::fmt::Write;
    let name = INTRINSIC;
    let declaration = ir
        .lines()
        .find(|l| l.starts_with("declare ") && l.contains(name))
        .unwrap();
    let mut ir = ir.replace(declaration, "").replace(name, "model");
    assert!(ir.contains("call ") && ir.contains("@model("));
    ir.push_str(
        r"
define internal <4 x i32> @model(<4 x i32> %acc, <4 x i32> %a, <4 x i32> %b) {
  %x = bitcast <4 x i32> %a to <16 x i8>
  %y = bitcast <4 x i32> %b to <16 x i8>
  %xw = zext <16 x i8> %x to <16 x i32>
  %yw = sext <16 x i8> %y to <16 x i32>
  %p = mul <16 x i32> %xw, %yw
",
    );
    let mut sum = "%acc".to_owned();
    let vec = "<4 x i32>";
    let (group, lanes) = (4, 4);
    for i in 0..group {
        let mask = (0..lanes)
            .map(|j| format!("i32 {}", j * group + i))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            ir,
            "  %g{i} = shufflevector <16 x i32> %p, <16 x i32> poison, {vec} <{mask}>"
        )
        .unwrap();
        writeln!(ir, "  %s{i} = add {vec} {sum}, %g{i}").unwrap();
        sum = format!("%s{i}");
    }
    writeln!(ir, "  ret {vec} {sum}\n}}").unwrap();
    ir
}
#[test]
fn old_clang_diagnostic() {
    use std::os::unix::fs::PermissionsExt;
    let t = wasi::temp();
    t.source(DOT);
    let clang = t.0.join("clang");
    fs::write(&clang, "#!/bin/sh\necho 'clang version 17.0.0'\n").unwrap();
    fs::set_permissions(&clang, fs::Permissions::from_mode(0o700)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&t.0)
        .env("PATH", &t.0)
        .env("TMPDIR", &t.0)
        .args([
            "build",
            "m.sx",
            "--release",
            "--target",
            X,
            FLAG,
            "--emit=obj",
            "--no-cache",
            "--diag=json",
        ])
        .output()
        .unwrap();
    let diag = String::from_utf8_lossy(&result.stdout);
    assert!(
        !result.status.success()
            && diag.contains(r#""code":"E0603_CODEGEN_ERROR""#)
            && diag.contains("requires clang 18"),
        "{result:?}"
    );
}
