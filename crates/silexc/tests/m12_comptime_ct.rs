use std::{fs, path::Path, process::Command};

const SAMPLE: &str = r#"module sample
export "C" fn eq(let a:u64,let b:u64)->u8{ct_eq_u64(a,b)}
export "C" fn pick(let c:u8,let a:u64,let b:u64)->u64{ct_select_u64(c,a,b)}
export "C" fn bytes(let a:Slice[u8],let b:Slice[u8])->u8{ct_eq_bytes(a,b)}
comptime fn twice(let n:usize)->usize{n+n}
const N:usize=twice(2);
type Small=usize where self<N;
fn valid()->Small{3usize}
struct Table{tag:u8,values:[u64;N]}
comptime fn build_table(let seed:u64)->Table{
    let mut data:[u64;N]=[0u64;N];
    for i in 0..4 { data[i]=(seed ^ (i as u64)) + 7u64; }
    Table{tag:9u8,values:data}
}
const T:Table=build_table(42);
export "C" fn runtime(let seed:u64,let i:usize)->u64{
    let t=build_table(seed);
    t.values[i]+(t.tag as u64)
}
export "C" fn frozen(let i:usize)->u64{T.values[i]+(T.tag as u64)}
comptime fn narrow()->u8{let mut n=0u8;for i in 1u8..4u8 {n=n+i;} n}
comptime fn signed()->i64{let mut n=0i64;for i in -3i64..3i64 {n=n+i;} n}
comptime fn order()->u8{let mut a=[0u8;2];let mut i=0usize;a[i]={i=1usize;5u8};a[0]}
comptime fn nested()->u8{
    let mut a=[[0u8;2];2];
    let mut i=0usize;
    a[{i=1usize;0usize}][i]=7u8;
    a[0][1]
}
const NESTED:u8=nested();
comptime fn zero()->u8{match 0i64 {-0=>1u8,_=>2u8}}
const A:u8=narrow();
const B:i64=signed();
const D:u8=order();
const Z:u8=zero();
export "C" fn parity()->bool{A==narrow() && B==signed() && D==order() && Z==zero() && NESTED==nested() && NESTED==7u8 && A==6u8 && B== -3i64 && D==5u8 && Z==1u8}
const LARGE:[u8;65536]=[137u8;65536];
export "C" fn first(let i:usize)->u8{LARGE[i]^LARGE[0]}
export "C" fn second(let i:usize)->u8{LARGE[i]}
fn sized()->[u8;N]{[1u8;N]}
"#;

const MAIN: &str = r"#include <stdint.h>
extern uint8_t eq(uint64_t,uint64_t),bytes(const uint8_t*,uint64_t,const uint8_t*,uint64_t);
extern uint64_t pick(uint8_t,uint64_t,uint64_t),runtime(uint64_t,uint64_t),frozen(uint64_t);
extern _Bool parity(void);
int main(void){
 if(!parity())return 6;
 uint64_t x[]={0,1,2,128,255,UINT64_C(1)<<63,UINT64_MAX};
 for(int i=0;i<7;i++)for(int j=0;j<7;j++){
   if(eq(x[i],x[j])!=(i==j))return 1;
   for(int k=0;k<5;k++)if(pick(x[k],x[i],x[j])!=(k?x[i]:x[j]))return 2;
 }
 uint8_t a[]={0,1,128,255},b[]={0,1,128,255};
 if(bytes(a,0,b,0)!=1||bytes(a,4,b,3)||bytes(a,4,b,4)!=1)return 3;
 for(int i=0;i<4;i++){
   b[i]^=1;if(bytes(a,4,b,4))return 4;b[i]^=1;
   if(frozen(i)!=runtime(42,i)||frozen(i)!=(42^i)+16)return 5;
 }
 return 0;
}";

fn disassemble(dir: &Path, profile: &str) {
    let output = ["llvm-objdump", "objdump"]
        .iter()
        .find_map(|cmd| {
            Command::new(cmd)
                .current_dir(dir)
                .args(["-dr", "sample.o"])
                .output()
                .ok()
                .filter(|o| o.status.success())
        })
        .expect("objdump required");
    let asm = String::from_utf8(output.stdout).unwrap();
    for (caller, helper) in [
        ("eq", "__silex_ct_eq_u64"),
        ("pick", "__silex_ct_select_u64"),
        ("bytes", "__silex_ct_eq_bytes"),
    ] {
        let body = asm
            .lines()
            .skip_while(|s| {
                !s.ends_with(&format!("<{caller}>:")) && !s.ends_with(&format!("<_{caller}>:"))
            })
            .skip(1)
            .take_while(|s| !s.ends_with(">:"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !body.contains("memcmp")
                && !body.contains("bcmp")
                && body.lines().any(|line| line.contains(helper)
                    && line.split_whitespace().any(|op| matches!(
                        op,
                        "bl" | "b"
                            | "call"
                            | "callq"
                            | "jmp"
                            | "jmpq"
                            | "ARM64_RELOC_BRANCH26"
                            | "R_AARCH64_CALL26"
                            | "R_X86_64_PLT32"
                    ))),
            "{caller} {body}"
        );
    }
    let nm = ["llvm-nm", "nm"]
        .iter()
        .find_map(|cmd| {
            Command::new(cmd)
                .current_dir(dir)
                .arg("sample.o")
                .output()
                .ok()
                .filter(|o| o.status.success())
        })
        .expect("nm required");
    let symbols = String::from_utf8(nm.stdout).unwrap();
    for name in [
        "__silex_ct_eq_u64",
        "__silex_ct_select_u64",
        "__silex_ct_eq_bytes",
    ]
    .into_iter()
    .chain((profile == "--dev").then_some("__silex_ct_barrier_u64"))
    {
        // Mach-O can display the section label instead of a helper at offset zero.
        let addr = symbols
            .lines()
            .find(|s| s.ends_with(name))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        let body = asm
            .lines()
            .skip_while(|s| !s.starts_with(addr) || !s.ends_with(">:"))
            .skip(1)
            .take_while(|s| !s.ends_with(">:"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !body.is_empty() && !body.contains("memcmp") && !body.contains("bcmp"),
            "{name} {body}"
        );
        let ops: Vec<_> = body
            .lines()
            .filter_map(|s| {
                let (_, rest) = s.split_once(':')?;
                rest.split_whitespace().find(|w| {
                    !matches!(w.len(), 2 | 8) || !w.bytes().all(|b| b.is_ascii_hexdigit())
                })
            })
            .collect();
        let conditional = |op: &&&str| {
            op.starts_with("b.")
                || matches!(**op, "cbz" | "cbnz" | "tbz" | "tbnz")
                || op.starts_with('j') && **op != "jmp"
        };
        let branches = ops.iter().filter(conditional).count();
        if name.ends_with("barrier_u64") {
            assert!(
                ops.iter().all(|op| matches!(
                    op.strip_suffix('q').unwrap_or(op),
                    "ret" | "mov" | "push" | "pop"
                )) && ops.iter().any(|op| op.starts_with("ret")),
                "{body}"
            );
        } else if name.ends_with("bytes") {
            // Pin each flags producer and its branch. A compiler upgrade that
            // changes register allocation needs a new machine-code review.
            let arm = body.contains("ldrb");
            let dev = profile == "--dev";
            let expected: &[(&str, &str)] = match (arm, dev) {
                (true, true) => &[("cmpx1,x3", "b.ne"), ("cmpx25,x21", "b.lo")],
                (true, false) => &[
                    ("cmpx1,x3", "b.ne"),
                    ("cbzx1,", "cbz"),
                    ("subsx1,x1,#", "b.ne"),
                ],
                (false, true) => &[("cmp%rcx,%rsi", "jne"), ("cmp%r15,%r13", "jb")],
                (false, false) => &[
                    ("cmp%rcx,%rsi", "jne"),
                    ("test%rsi,%rsi", "je"),
                    ("dec%rsi", "jne"),
                ],
            };
            let mut flags = String::new();
            let mut controls = expected.iter();
            let compact = body.split_whitespace().collect::<String>();
            for line in body.lines() {
                let Some((_, rest)) = line.split_once(':') else {
                    continue;
                };
                let mut words = rest.split_whitespace().skip_while(|w| {
                    matches!(w.len(), 2 | 8) && w.bytes().all(|b| b.is_ascii_hexdigit())
                });
                let Some(op) = words.next() else {
                    continue;
                };
                let norm = if arm {
                    op
                } else {
                    op.strip_suffix('q').unwrap_or(op)
                };
                if norm == "cbz" || matches!(norm, "cmp" | "test" | "subs" | "dec") {
                    flags = format!("{norm}{}", words.collect::<String>());
                } else if arm && matches!(op, "adds" | "ands" | "tst" | "cmn" | "ccmp")
                    || !arm && !conditional(&&op)
                {
                    flags.clear();
                }
                if conditional(&&op) {
                    let (producer, branch) =
                        controls.next().expect("unexpected conditional branch");
                    assert!(flags.starts_with(producer) && op == *branch, "{body}");
                }
            }
            assert_eq!(branches, expected.len(), "{body}");
            assert!(
                if arm {
                    body.contains("eor") && body.contains("orr")
                } else {
                    ops.iter().any(|op| op.starts_with("xor"))
                        && ops.iter().any(|op| matches!(*op, "or" | "orq"))
                },
                "{body}"
            );
            if dev {
                let compact_no_q = compact
                    .replace("movq", "mov")
                    .replace("xorq", "xor")
                    .replace("addq", "add");
                let required = if arm {
                    ["movx21,x1", "movx25,#0", "addx25,x25,#"]
                } else {
                    ["mov%rsi,%r15", "xor%r13,%r13", "add$0x1,%r13"]
                };
                for pattern in required {
                    assert!(compact_no_q.contains(pattern), "{body}");
                }
            }
        } else {
            assert_eq!(branches, 0, "{body}");
        }
    }
}

#[test]
fn native_and_disassembly() {
    let dir = std::env::temp_dir().join(format!("silex-m12-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("sample.sx"), SAMPLE).unwrap();
    fs::write(dir.join("main.c"), MAIN).unwrap();
    for profile in ["--dev", "--release"] {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(["build", "sample.sx", profile, "--emit=ir,obj,llvm-ir,mlir"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let ir = fs::read_to_string(dir.join("sample.sx.ir")).unwrap();
        let llvm = fs::read_to_string(dir.join("sample.ll")).unwrap();
        assert_eq!(llvm.matches("private constant [65536 x i8]").count(), 1);
        assert_eq!(
            ir.lines()
                .filter(|line| line.starts_with("rodata @") && line.contains("[137, 137"))
                .count(),
            1
        );
        let obj = fs::read(dir.join("sample.o")).unwrap();
        assert_eq!(
            obj.split(|b| *b != 137)
                .filter(|run| run.len() >= 65536)
                .map(<[u8]>::len)
                .collect::<Vec<_>>(),
            [65536]
        );
        for inst in ["CtEq(", "CtSelect(", "CtEqBytes(", "Bytes("] {
            assert!(ir.contains(inst), "{inst}");
        }
        disassemble(&dir, profile);
        assert!(
            Command::new("cc")
                .current_dir(&dir)
                .args(["main.c", "sample.o", "-o", "app"])
                .status()
                .unwrap()
                .success()
        );
        assert!(Command::new(dir.join("app")).status().unwrap().success());
        let has_llvm_objdump = Command::new("llvm-objdump")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        let host_target = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            "aarch64-apple-darwin"
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            "aarch64-unknown-linux-gnu"
        } else {
            "x86_64-unknown-linux-gnu"
        };
        for target in [
            "aarch64-apple-darwin",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&dir)
                .args([
                    "build",
                    "sample.sx",
                    profile,
                    "--emit=obj",
                    &format!("--target={target}"),
                ])
                .output()
                .unwrap();
            assert!(out.status.success(), "{target} {out:?}");
            if has_llvm_objdump || target == host_target {
                disassemble(&dir, profile);
            }
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
