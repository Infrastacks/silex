#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

use std::{fmt::Write, fs, process::Command};
use wasi::{Temp, temp};

fn run(cmd: &mut Command) -> String {
    let o = cmd.output().unwrap();
    assert!(o.status.success(), "{cmd:?}: {o:?}");
    String::from_utf8(o.stdout).unwrap()
}

fn cli(d: &Temp) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_silexc"));
    c.current_dir(&d.0)
        .env("SILEX_CACHE_DIR", "")
        .env("TMPDIR", &d.0);
    c
}

#[test]
fn sandbox_executable() {
    let d = temp();
    d.grant(r#""Sandbox""#);
    d.source("fn main(sink root:RootCap){}");
    for mode in ["--dev", "--release"] {
        // The native build checks verify_runtime_imports before linking.
        run(cli(&d).args([
            "build",
            "m.sx",
            mode,
            "--no-cache",
            "--emit=exe",
            "--out",
            "out",
        ]));
        let report = run(cli(&d).args(["verify", "out/m", "--manifest", "silex.toml", "--json"]));
        assert!(report.contains(r#""sandbox_policy_sha256":""#), "{report}");
        run(&mut Command::new(d.0.join("out/m")));
    }
}

#[test]
fn dump_protection_before_confinement() {
    let d = temp();
    let src = include_str!("../../silex-codegen-mlir/src/silex_rt_sandbox.c");
    // Observe the kernel state at the last point where Linux permits these queries.
    let (before, after) = src.split_once("e = confine(p);").unwrap();
    let probe = r"
    struct rlimit actual;
    if (getrlimit(RLIMIT_CORE, &actual) || actual.rlim_cur || actual.rlim_max) _exit(21);
#ifdef __linux__
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) _exit(22);
#endif
    ";
    let main = r"
int main(void) {
    struct rlimit initial = {1, 1};
    if (setrlimit(RLIMIT_CORE, &initial)) return 11;
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)) return 12;
#endif
    const uint8_t policy[] = {1, 0, 0, 0};
    return __silex_sandbox_init(policy, sizeof policy);
}
";
    fs::write(
        d.0.join("probe.c"),
        format!("{before}{probe}e = confine(p);{after}{main}"),
    )
    .unwrap();
    run(Command::new("cc")
        .current_dir(&d.0)
        .arg(concat!(
            "-I",
            env!("CARGO_MANIFEST_DIR"),
            "/../silex-codegen-mlir/src"
        ))
        .args(["-D_GNU_SOURCE", "probe.c", "-o", "probe"]));
    let o = Command::new(d.0.join("probe")).output().unwrap();
    assert!(
        o.status.success(),
        "11/12: setup failed, 21: RLIMIT_CORE, 22: dumpable: {o:?}"
    );
}

#[derive(Debug)]
struct Inst<'a> {
    pc: u64,
    op: &'a str,
    args: String,
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap()
}

fn instructions<'a>(asm: &'a str, name: &str) -> Vec<Inst<'a>> {
    // Mach-O may print ltmp0 instead of the first function's name.
    let symbol = asm
        .lines()
        .find(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.contains(&"F")
                && fields
                    .last()
                    .is_some_and(|s| *s == name || s.strip_prefix('_') == Some(name))
        })
        .unwrap_or_else(|| panic!("missing {name}: {asm}"));
    let start = hex(symbol.split_whitespace().next().unwrap());
    let mut lines = asm.lines();
    assert!(
        lines
            .any(|line| line.ends_with(">:")
                && hex(line.split_whitespace().next().unwrap()) == start),
        "{name}: {asm}"
    );
    let body: Vec<_> = lines
        .take_while(|l| !l.ends_with(">:"))
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let (addr, text) = line.split_once(':').unwrap();
            let mut words = text.split_whitespace();
            let op = words.next().unwrap();
            // Relocations, unknown opcodes and data directives are not instructions.
            assert!(op.as_bytes()[0].is_ascii_lowercase(), "{name}: {line}");
            Inst {
                pc: hex(addr),
                op,
                args: words
                    .take_while(|w| !w.starts_with(['<', ';']) && !w.starts_with("//"))
                    .collect(),
            }
        })
        .collect();
    assert_eq!(body.first().map(|i| i.pc), Some(start), "{name}");
    assert!(
        body.iter().any(|i| matches!(i.op, "ret" | "retq")),
        "{name}: {body:?}"
    );
    body
}

// AT&T syntax puts the destination last. Include partial-register writes.
fn x86_writes(i: &Inst<'_>, reg: &str) -> bool {
    if matches!(i.op.trim_end_matches('q'), "cmp" | "test") {
        return false;
    }
    let dst = i.args.rsplit(',').next().unwrap();
    match reg {
        "%rsi" => matches!(dst, "%rsi" | "%esi" | "%si" | "%sil"),
        "%rcx" => matches!(dst, "%rcx" | "%ecx" | "%cx" | "%cl" | "%ch"),
        "%rax" => matches!(dst, "%rax" | "%eax" | "%ax" | "%al" | "%ah"),
        "%rdx" => matches!(dst, "%rdx" | "%edx" | "%dx" | "%dl" | "%dh"),
        "%rdi" => matches!(dst, "%rdi" | "%edi" | "%di" | "%dil"),
        _ => {
            assert!(
                reg.strip_prefix("%r")
                    .unwrap()
                    .parse::<u8>()
                    .is_ok_and(|n| (8..16).contains(&n))
            );
            dst.trim_end_matches(['d', 'w', 'b']) == reg
        }
    }
}

fn check_bytes(body: &[Inst<'_>], branches: &[usize], arm: bool) {
    // Accept only the two public entry tests and one counted back edge.
    let &[mismatch, empty, back] = branches else {
        panic!("{body:?}")
    };
    let target = |i: usize| {
        let addr = hex(body[i].args.rsplit(',').next().unwrap());
        body.iter()
            .position(|ins| ins.pc == addr)
            .unwrap_or_else(|| panic!("external branch: {body:?}"))
    };
    let first = target(back);
    assert!(
        empty < first && first < back && target(empty) > back && target(mismatch) > back,
        "{body:?}"
    );
    let prev = |i: usize| {
        (
            body[i - 1].op.trim_end_matches('q'),
            body[i - 1].args.as_str(),
        )
    };
    let loop_body = &body[first..back];
    let has = |prefix: &str| loop_body.iter().any(|i| i.op.starts_with(prefix));
    if arm {
        assert_eq!(prev(mismatch), ("cmp", "x1,x3"));
        assert_eq!(body[empty].op, "cbz");
        assert!(body[empty].args.starts_with("x1,"));
        assert_eq!((body[mismatch].op, body[back].op), ("b.ne", "b.ne"));
        // Linux arm64 can schedule flag-preserving operations between
        // the decrement and b.ne. No other flag producer is permitted.
        assert_eq!(loop_body.iter().filter(|i| i.op == "subs").count(), 1);
        assert!(
            has("eor") && has("orr") && loop_body.iter().filter(|i| i.op == "ldrb").count() == 2,
            "{body:?}"
        );
        // A pre/post-indexed load also writes its base register. Require
        // one load from each slice pointer, never from the counter.
        for base in ["[x0", "[x2"] {
            assert!(
                loop_body.iter().any(|i| i.op == "ldrb"
                    && i.args
                        .split_once(',')
                        .and_then(|(_, address)| address.strip_prefix(base))
                        .is_some_and(|rest| rest.starts_with([']', ',']))),
                "{body:?}"
            );
        }
        for (pos, i) in body[..back].iter().enumerate() {
            if i.op == "subs" {
                assert!(
                    pos >= first && matches!(i.args.as_str(), "x1,x1,#0x1" | "x1,x1,#1"),
                    "{i:?}"
                );
            } else if pos < first {
                assert!(
                    matches!(i.op, "cmp" | "b.ne" | "cbz" | "mov" | "nop"),
                    "{i:?}"
                );
            } else {
                assert!(
                    matches!(i.op, "ldrb" | "eor" | "and" | "orr" | "mov" | "add"),
                    "{i:?}"
                );
            }
            if !matches!(i.op, "cmp" | "cbz") {
                let dst = i.args.split(',').next().unwrap();
                assert!(!matches!(dst, "x1" | "w1") || i.op == "subs", "{i:?}");
                assert!(pos >= mismatch || !matches!(dst, "x3" | "w3"), "{i:?}");
            }
        }
    } else {
        assert!(matches!(prev(mismatch), ("cmp", "%rcx,%rsi" | "%rsi,%rcx")));
        assert_eq!(prev(empty), ("test", "%rsi,%rsi"));
        assert_eq!(
            (body[mismatch].op, body[empty].op, body[back].op),
            ("jne", "je", "jne")
        );
        // Limit this data-flow check to instructions with explicit
        // destinations. Reject implicit counter writes and hidden prefixes.
        let allowed = "cmp cmpq test testq jne je mov movq movl movzb movzbl movzbq movzx
            xor xorb xorl xorq or orl orq inc incq dec decq add addq and andl andq nop nopl nopw";
        for i in &body[..back] {
            assert!(
                allowed.split_whitespace().any(|op| op == i.op)
                    || (matches!(i.op, "data16" | "cs") && i.args.contains("nop")),
                "{i:?}"
            );
        }
        assert!(has("xor") && has("or") && (has("movzb") || has("movzx")));
        let (op, args) = prev(back);
        if (op, args) != ("dec", "%rsi") {
            // Some LLVM versions use a zero-based index instead of counting down.
            assert_eq!(op, "cmp");
            let index = args
                .strip_prefix("%rsi,")
                .or_else(|| args.strip_suffix(",%rsi"))
                .unwrap();
            assert!(index.starts_with("%r"));
            let writes: Vec<_> = body[..back]
                .iter()
                .enumerate()
                .filter(|(_, i)| x86_writes(i, index))
                .collect();
            let &[(zero, init), (inc, step)] = writes.as_slice() else {
                panic!("{body:?}")
            };
            let (src, dst) = init.args.split_once(',').unwrap();
            assert!(
                zero < first
                    && init.op.starts_with("xor")
                    && src == dst
                    && (dst == index || dst.starts_with("%e") || dst.ends_with('d')),
                "{body:?}"
            );
            assert!(
                inc >= first && step.op.trim_end_matches('q') == "inc" && step.args == index,
                "{body:?}"
            );
        }
        assert!(
            !body[..mismatch].iter().any(|i| x86_writes(i, "%rcx")),
            "{body:?}"
        );
        assert!(
            !body[..back - 1].iter().any(|i| x86_writes(i, "%rsi")),
            "{body:?}"
        );
    }
}

#[test]
fn reject_secret_branch_inputs() {
    // Exercise the indexed x86 loop even on LLVM versions that count down.
    let check = |arm, source: &str| {
        let asm = format!("0 l F .text bytes\n0 <bytes>:\n{source}");
        let body = instructions(&asm, "bytes");
        let branches: Vec<_> = body
            .iter()
            .enumerate()
            .filter_map(|(n, i)| matches!(i.op, "b.ne" | "cbz" | "jne" | "je").then_some(n))
            .collect();
        check_bytes(&body, &branches, arm);
    };
    let x86 = "0: xorl %eax,%eax
1: cmpq %rcx,%rsi
2: jne f
3: testq %rsi,%rsi
4: je f
5: nop
6: movzbl (%rdx,%rax),%ecx
7: xorb (%rdi,%rax),%cl
8: orq %rcx,%r8
9: incq %rax
a: cmpq %rax,%rsi
b: jne 6
f: retq";
    let arm = "0: mov x8,xzr
1: cmp x1,x3
2: b.ne f
3: cbz x1,f
4: ldrb w9,[x0],#1
5: subs x1,x1,#1
6: ldrb w10,[x2],#1
7: eor w9,w10,w9
8: orr x8,x8,x9
9: b.ne 4
f: ret";
    check(false, x86);
    check(true, arm);
    for (source, from, to) in [
        (x86, "nop", "movq (%rdi),%rax"),
        (x86, "%cl", "%al"),
        (x86, "1: cmpq", "0a: movl (%rdi),%ecx\n1: cmpq"),
        (arm, "mov x8,xzr", "ldrb w3,[x0]"),
        (arm, "[x0],#1", "[x1],#1"),
        (arm, "[x0],#1", "[x1,#1]!"),
        (arm, "orr x8", "orr w1"),
        (arm, "orr x8,x8,x9", "cmp x8,x9"),
    ] {
        let bad = source.replace(from, to);
        assert!(
            std::panic::catch_unwind(|| check(source == arm, &bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn release_ct_helpers() {
    let d = temp();
    d.source(
        r#"
export "C" fn eq(let a:u64,let b:u64)->u8{ct_eq_u64(a,b)}
export "C" fn pick(let c:u8,let a:u64,let b:u64)->u64{ct_select_u64(c,a,b)}
export "C" fn bytes(let a:Slice[u8],let b:Slice[u8])->u8{ct_eq_bytes(a,b)}
"#,
    );
    for out in ["host", "bare"] {
        let mut c = cli(&d);
        c.args([
            "build",
            "m.sx",
            "--release",
            "--no-cache",
            "--emit=obj",
            "--out",
            out,
        ]);
        if out == "bare" {
            c.args(["--target", "x86_64-unknown-none-elf", "--freestanding"]);
        }
        run(&mut c);
        let dump = ["llvm-objdump", "objdump"]
            .into_iter()
            .find_map(|tool| {
                Command::new(tool)
                    .current_dir(d.0.join(out))
                    .args(["-drt", "--no-show-raw-insn", "m.o"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            })
            .expect("need objdump with host and x86-64 support");
        let asm = String::from_utf8(dump.stdout).unwrap();
        let arm = out == "host" && cfg!(target_arch = "aarch64");
        for name in [
            "__silex_ct_eq_u64",
            "__silex_ct_select_u64",
            "__silex_ct_eq_bytes",
        ] {
            let body = instructions(&asm, name);
            let mut branches = vec![];
            for (pos, i) in body.iter().enumerate() {
                let op = i.op;
                assert!(
                    !op.contains("div")
                        && !i.args.contains("jmp")
                        && !i.args.contains("call")
                        && !op.starts_with("bc.")
                        && !["call", "jmp", "loop", "lcall", "ljmp", "bl", "br"]
                            .iter()
                            .any(|p| op.starts_with(p))
                        && op != "b",
                    "{out} {name}: {i:?}"
                );
                if op.starts_with('j')
                    || op.starts_with("b.")
                    || op.starts_with("cb")
                    || matches!(op, "tbz" | "tbnz")
                {
                    branches.push(pos);
                }
            }
            if name.ends_with("bytes") {
                check_bytes(&body, &branches, arm);
            } else {
                assert!(branches.is_empty(), "{out} {name}: {body:?}");
            }
        }
    }
}

// Keep the two kernels identical except for the contract. Only the refined
// call is guarded. Invalid reference inputs must trap at the actual load.
fn windows(ty: &str, width: usize, init: &str, setup: &str, step: &str, result: &str) -> String {
    let stride = width * 2;
    let max = usize::MAX / stride;
    let guard = format!("n <= {max}usize && base <= s.len && n * {stride} <= s.len - base");
    let step = step.replace("INDEX", &format!("base + k * {stride} + {width}"));
    let mut src = String::new();
    for (name, contract) in [
        ("refined", format!("requires {guard}")),
        ("reference", String::new()),
    ] {
        write!(
            src,
            r"
fn {name}(let s:Slice[{ty}],let base:usize,let n:usize)->i32 {contract} {{
    {setup}
    for k in 0..n {{ {step} }}
    {result}
}}
"
        )
        .unwrap();
    }
    write!(
        src,
        r#"
export "C" fn evaluate(let checked:bool,let len:usize,let base:usize,let n:usize)->i32 {{
    var data=[{init};8192];
    for i in 0..len {{ data[i]={value}; }}
    let s=data[..len];
    if checked {{ return reference(s,base,n); }}
    if {guard} {{ return refined(s,base,n); }}
    trap()
}}
"#,
        value = match ty {
            "bf16" => "bf16_from_bits(16256u16 + ((i % 127usize) as u16))",
            "u8" => "((i * 37usize + 11usize) % 256usize) as u8",
            _ => "((i % 113usize) as i8) - 53i8",
        }
    )
    .unwrap();
    src
}

fn check_ir(ir: &str) {
    for (id, checked) in [(0, false), (1, true)] {
        let function = ir
            .split_once(&format!("define internal fastcc i32 @sx.{id}("))
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        // Q4 initializes a fixed input vector before the counted loop.
        let (pre, test) = function.rsplit_once("icmp ult i64").unwrap();
        let header = pre.lines().rev().find_map(|l| l.strip_suffix(':')).unwrap();
        let (_, dest) = test.split_once(", label %").unwrap();
        let (entry, rest) = dest.split_once(", label %").unwrap();
        let exit = rest.lines().next().unwrap();
        let body = rest
            .split_once(&format!("\n{entry}:\n"))
            .unwrap()
            .1
            .split_once(&format!("\n{exit}:\n"))
            .unwrap()
            .0;
        assert!(body.ends_with(&format!("br label %{header}")), "{body}");
        let (index, _) = body
            .split_once(" = load <")
            .unwrap_or_else(|| panic!("{body}"));
        if checked {
            let bounds = index.split_once("icmp ugt i64").unwrap().1;
            assert!(bounds.contains("label %trap,"), "{body}");
        } else {
            assert!(!body.contains("label %trap,"), "{body}");
        }
    }
}

const DRIVER: &str = r"
#include <stddef.h>
#include <stdlib.h>
extern int evaluate(_Bool, size_t, size_t, size_t);
int main(int argc, char **argv) {
    size_t stride = atoi(argv[1]);
    if (argc == 3) {
        // Last window short by one element, after two valid iterations.
        evaluate(atoi(argv[2]), 7 + 3 * stride - 1, 7, 3);
        return 2;
    }
    size_t cases[][3] = {
        {0,0,0}, {9,9,0}, {stride,0,1}, {stride+1,1,1},
        {3*stride+9,7,3}, {8192,8192-5*stride,5}, {8191,3,127}
    };
    for (size_t i=0; i<sizeof cases/sizeof cases[0]; ++i) {
        size_t *p = cases[i];
        int a=evaluate(0,p[0],p[1],p[2]), b=evaluate(1,p[0],p[1],p[2]);
        if (a!=b || (i==2 && !a)) return 10+i;
    }
    return 0;
}
";

#[test]
fn scaled_windows() {
    use std::os::unix::process::ExitStatusExt;
    let acc = "var z=simd_splat_i32x4(0i32);";
    let sum = "simd_hadd_i32x4(z)";
    for (width, src) in [
        (
            16,
            windows(
                "i8",
                16,
                "0i8",
                acc,
                "let x=simd_load_i8x16(s,INDEX); z=simd_dot_acc_i8x16(x,x,z);",
                sum,
            ),
        ),
        (
            8,
            windows(
                "u8",
                8,
                "0u8",
                &format!("let a=[1i8;16]; let x=simd_load_i8x16(a[..],0usize); {acc}"),
                "z=simd_dot_acc_q4x16(s,INDEX,x,z);",
                sum,
            ),
        ),
        (
            8,
            windows(
                "bf16",
                8,
                "bf16_from_bits(0u16)",
                "var z=simd_splat_f32x8(i32_to_f32(0i32));",
                "z=simd_add_f32x8(z,simd_bf16x8_to_f32x8(simd_load_bf16x8(s,INDEX)));",
                "f32_to_bits(simd_hadd_f32x8(z)) as i32",
            ),
        ),
    ] {
        let d = temp();
        d.source(&src);
        fs::write(d.0.join("driver.c"), DRIVER).unwrap();
        for mode in ["--release", "--dev"] {
            let emit = if mode == "--release" {
                "--emit=obj,llvm-ir"
            } else {
                "--emit=obj"
            };
            run(cli(&d).args(["build", "m.sx", mode, "--no-cache", emit, "--out", "out"]));
            if mode == "--release" {
                check_ir(&fs::read_to_string(d.0.join("out/m.ll")).unwrap());
            }
            run(Command::new("cc")
                .current_dir(&d.0)
                .args(["driver.c", "out/m.o", "-o", "driver"]));
            let driver = || {
                let mut c = Command::new(d.0.join("driver"));
                c.current_dir(&d.0).arg((width * 2).to_string());
                c
            };
            run(&mut driver());
            let signals =
                ["0", "1"].map(|checked| driver().arg(checked).status().unwrap().signal());
            assert!(
                matches!(signals[0], Some(4 | 5)) && signals[0] == signals[1],
                "{mode} {signals:?} {src}"
            );
        }
    }
}
