#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write, process::Command};

fn run(src: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(src);
    for mode in ["--dev", "--release"] {
        let build = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args(["build", "m.sx", mode, "--emit=exe", "--out", "out"])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{mode} {}{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
#[test]
fn scalar() {
    let mlir = silex_codegen_mlir::emit_mlir(&ir("fn f(let x:f32)->f32{f32_sqrt(x)}"));
    assert!(mlir.contains("\"llvm.intr.sqrt\"") && !mlir.contains("math.sqrt"));
    run(
        "fn main(sink root:RootCap)->i32 { let x=i32_to_f32(4i32); f32_to_i32_sat(f32_sqrt(x))-2i32 }",
    );
}
#[test]
fn vector() {
    run(r"fn main(sink root:RootCap)->i32{
 let one=i32_to_f32(1i32);
 var a=[one;9];
 let x=simd_load_f32x8(a[..],1usize);
 let y=simd_mul_add_f32x8(x,x,x);
 simd_store_f32x8(inout a[..],1usize,y);
 var h=[f32_to_f16(one);9];
 simd_store_f16x8(inout h[..],1usize,simd_f32x8_to_f16x8(y));
 let z=simd_f16x8_to_f32x8(simd_load_f16x8(h[..],1usize));
 if simd_hadd_f32x8(z)!=i32_to_f32(16i32){return 1i32;}
 let v=simd_splat_f32x4(one);
 let u=simd_mul_add_f32x4(v,v,v);
 simd_store_f32x4(inout a[..],1usize,u);
 if simd_hadd_f32x4(simd_load_f32x4(a[..],1usize))!=i32_to_f32(8i32){return 2i32;}
 0i32
 }");
}
#[test]
fn quantized() {
    run(r"fn main(sink root:RootCap)->i32 {
 let a=[-128i8;16];let v=simd_load_i8x16(a[..],0usize);
 if simd_dot_i8x16(v,v,1i32)!=262145i32{return 1i32;}
 let w=[0u8,0x97u8,0x88u8,0x88u8,0x88u8,0x88u8,0x88u8,0x88u8,0x88u8];
 var act=[0i8;16];act[0]=2i8;act[1]=7i8;
 if simd_dot_q4x16(w[..],1usize,simd_load_i8x16(act[..],0usize),3i32)!=8i32{return 2i32;}
 0i32 }");
}

#[test]
fn ieee_and_saturation() {
    run(
        r"const SAT:i32=f32_to_i32_sat(f32_from_bits(0x7fc12345u32));
fn main(sink root:RootCap)->i32{
let zero=i32_to_f32(0i32);let one=i32_to_f32(1i32);let nan=zero/zero;let inf=one/zero;
if SAT!=0i32 || f32_to_i32_sat(nan)!=0i32{return 1i32;}
if f32_to_i32_sat(inf)!=2147483647i32 || f32_to_i32_sat(-inf)!=-2147483648i32{return 2i32;}
let edge=u32_to_f32(2147483648u32);
if f32_to_i32_sat(edge)!=2147483647i32 || f32_to_i32_sat(-edge)!=-2147483648i32{return 3i32;}
if nan==nan || nan<=one || nan>=one || nan<one || nan>one || !(nan!=nan){return 4i32;}
if f32_to_bits(-zero)!=0x80000000u32 || f32_to_bits(-nan)!=0x7fc00000u32{return 5i32;}
if f64_to_bits(f64_from_bits(0xfff0000000000001u64))!=0x7ff8000000000000u64{return 6i32;}
if f16_to_bits(f32_to_f16(nan))!=0x7e00u16 || bf16_to_bits(f32_to_bf16(nan))!=0x7fc0u16{return 7i32;}
if f32_to_bits(f16_to_f32(f16_from_bits(1u16)))!=0x33800000u32{return 8i32;}
if f16_to_bits(f32_to_f16(f32_from_bits(0x33000000u32)))!=0u16{return 9i32;}
if bf16_to_f32(bf16_from_bits(0x3f80u16))!=one{return 10i32;}
let d=f32_to_f64(one);if f64_to_f32((d+d)*d/d-d)!=one{return 11i32;}
0i32}",
    );
}

fn ir(src: &str) -> silex_ir::IrProgram {
    let mut d = silex_diag::DiagBag::new();
    let m = silex_parser::parse_module(silex_diag::FileId(0), &format!("module m {src}"), &mut d)
        .unwrap();
    let p = silex_typeck::check_module_with_policy(
        &m,
        Some("m.sx".into()),
        silex_typeck::BuildPolicy::default(),
        &mut d,
    )
    .unwrap_or_else(|| panic!("{:?}", d.items()));
    let proofs =
        silex_refine::verify_program(&p, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    silex_ir::lower_program_with_proofs(&p, Some(&proofs)).unwrap()
}
#[test]
fn nan_does_not_elide_bounds() {
    for body in [
        "if x != x { s[i] } else { 0u8 }",
        "if !(x == x) { s[i] } else { 0u8 }",
        "if x != x || i < s.len { s[i] } else { 0u8 }",
        "while x != x { return s[i]; } 0u8",
        "match x != x {true=>s[i],false=>0u8,}",
        "let c = x != x; if c { s[i] } else { 0u8 }",
    ] {
        let program = ir(&format!(
            "fn get(let x:f32,let s:Slice[u8],let i:usize)->u8{{{body}}}"
        ));
        let checks: Vec<_> = program
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .filter_map(|i| match i.kind {
                silex_ir::IrInst::BoundsCheck { elidable, .. } => Some(elidable),
                _ => None,
            })
            .collect();
        assert_eq!(checks, [false], "{body}");
    }
}

#[test]
fn rejects_dma_simd_stores() {
    for (width, ty, zero, value) in [
        ("f32x4", "f32", "z", "simd_splat_f32x4(x)"),
        ("f32x8", "f32", "z", "simd_splat_f32x8(x)"),
        (
            "f16x8",
            "f16",
            "f32_to_f16(z)",
            "simd_f32x8_to_f16x8(simd_splat_f32x8(x))",
        ),
    ] {
        for (binding, dst) in [
            (String::new(), "a[..]"),
            (format!("let v:MutSlice[{ty}]=a[..];"), "v"),
        ] {
            for (index, x) in [
                ("0usize", "f32_from_bits(raw)"),
                ("raw as usize", "i32_to_f32(1i32)"),
            ] {
                let d = wasi::temp();
                d.grant("");
                d.source(&format!(
                    "fn f(let d:Slice[u8]@dma_shared)->{ty}@enclave{{
                    let raw=dma_read_u32(d,0usize);
                    let z=i32_to_f32(0i32); let x={x}; var a=[{zero};9];
                    {binding} simd_store_{width}(inout {dst},{index},{value}); a[0]
                }}"
                ));
                d.run(&["check", "m.sx"], "", Some("E0401"));
            }
        }
    }
}

#[test]
fn rejects_unsupported_numeric_targets() {
    let rv = "riscv32imac-unknown-none-elf";
    let thumb = "thumbv7em-none-eabihf";
    let d = wasi::temp();
    d.grant("");
    for (target, src) in [
        (rv, "fn f(let x:f32)->f32{x+x}"),
        (rv, "fn f(){let v=simd_splat_i32x4(1i32);}"),
        (rv, "fn f(let x:Slice[v16i8]){}"),
        (
            rv,
            "fn empty[T]()->Option[T]{Option::None} fn f(){let x=empty[f32]();}",
        ),
        (rv, "struct Frame{data:[bf16;4]}"),
        (rv, "enum E{A(f16),B}"),
        (rv, "const X:f32=i32_to_f32(1i32);"),
        (thumb, "fn f(let x:u64)->u64{f64_to_bits(f64_from_bits(x))}"),
        (thumb, "fn f(let x:f64)->f64{x*x}"),
        (thumb, "fn f(let x:f32)->f32{f32_exp(x)}"),
        (thumb, "fn f(let x:f32)->f32{f32_sin(x)}"),
        (thumb, "fn f(let x:f32)->f32{f32_cos(x)}"),
    ] {
        d.source(src);
        d.run(&["check", "m.sx"], target, Some("E0604"));
    }
    d.source("fn f(let x:f32)->f32{f32_sqrt(x)}");
    d.run(&["check", "m.sx"], thumb, None);
}

#[test]
fn alignment_and_wipes() {
    let p=ir("fn f(let a:Slice[f32]@enclave,let i:usize)->f32@enclave{let v:v4f32@enclave=simd_load_f32x4(a,i);simd_hadd_f32x4(simd_mul_f32x4(v,v))}
 fn h(let a:Slice[f16])->v8f16{simd_load_f16x8(a,0usize)}
 fn q(let a:Slice[i8])->v16i8{simd_load_i8x16(a,0usize)}");
    let llvm = silex_codegen_mlir::emit_llvm_ir(&p, None).unwrap();
    for (ty, align) in [("<4 x float>", 4), ("<8 x i16>", 2), ("<16 x i8>", 1)] {
        assert!(
            llvm.lines()
                .any(|l| l.contains(&format!("load {ty},"))
                    && l.ends_with(&format!("align {align}"))),
            "{llvm}"
        );
    }
    let f = p.functions.iter().find(|f| f.source_name == "f").unwrap();
    let slots: Vec<_> = f
        .locals
        .iter()
        .filter(|s| s.ptr.space == silex_ir::MemorySpace::Enclave && s.size == 16)
        .collect();
    assert!(slots.len() >= 2);
    for block in &f.blocks {
        if matches!(
            block.term,
            Some(silex_ir::IrTerminator::Return(_) | silex_ir::IrTerminator::Trap)
        ) {
            for slot in &slots {
                assert!(block.insts.iter().any(|i|matches!(i.kind,silex_ir::IrInst::VolatileZeroize{ptr,len:16} if ptr==slot.ptr)));
            }
        }
    }
}
#[test]
fn rejects_invalid_programs() {
    for (src, code) in [
        ("fn f(let a:f32)->f32{a%a}", "E0202"),
        ("fn f(let a:f16)->f16{a+a}", "E0202"),
        ("fn f(let a:bf16)->bool{a==a}", "E0202"),
        ("fn f(let a:Slice[u8],let x:f32)->u8{a[x]}", "E0202"),
        ("type Bad=f32 where self>0;", "E0202"),
        (
            "const LIMIT:f32=i32_to_f32(5i32); type Bad=usize where self<LIMIT;",
            "E0202",
        ),
        ("fn bad(let x:f32,let i:usize) requires i<x {}", "E0202"),
        (
            "const X:f32=i32_to_f32(1i32);kernel fn f(){let x=X;}",
            "E0416",
        ),
        (
            "struct V{x:f32} fn f(let v:V)->V ensures result.x>0 {v}",
            "E0202",
        ),
        ("kernel fn f(let a:Slice[f32]@gpu){}", "E0416"),
        ("kernel fn f(let a:Slice[v4f32]@gpu){}", "E0416"),
        (r#"export "C" fn f(let a:v4f32){}"#, "E0601"),
        (r#"extern "C" {fn f(let a:v4f32);}"#, "E0601"),
        (
            "fn f(let a:v4f32@enclave)->f32{simd_hadd_f32x4(a)}",
            "E0412",
        ),
        (
            "fn f(let a:v4f32@enclave,inout b:MutSlice[f32]){simd_store_f32x4(inout b,0usize,a);}",
            "E0412",
        ),
    ] {
        let d = wasi::temp();
        d.grant("");
        d.source(src);
        d.run(&["check", "m.sx"], "", Some(code));
    }
}

#[test]
fn math_and_inference() {
    let mut cases = String::new();
    for x in [
        -103.9f32,
        -90.,
        -4.,
        -1.,
        -0.0,
        0.25,
        0.5,
        1.,
        2.,
        std::f32::consts::PI,
        88.,
        88.72,
        1.0e10,
        1.0e20,
        f32::MAX,
    ] {
        let bits = x.to_bits();
        for (name, y) in [("exp", x.exp()), ("sin", x.sin()), ("cos", x.cos())] {
            let reference = y.to_bits();
            writeln!(
                cases,
                "if !close(f32_{name}(f32_from_bits({bits}u32)),{reference}u32){{return 12i32;}}"
            )
            .unwrap();
        }
    }
    run(&format!(
        r"fn close(let y:f32,let want:u32)->bool{{let bits=f32_to_bits(y);if bits>want{{bits-want<=4u32}}else{{want-bits<=4u32}}}}
 fn main(sink root:RootCap)->i32{{
 {cases}
 let one=i32_to_f32(1i32);let two=one+one;
 let x=simd_splat_f32x4(two);
 let rms=f32_rsqrt(simd_hadd_f32x4(simd_mul_f32x4(x,x))/i32_to_f32(4i32));
 let norm=simd_mul_f32x4(x,simd_splat_f32x4(rms));
 if simd_hadd_f32x4(norm)!=i32_to_f32(4i32){{return 2i32;}}
 let rope=two*f32_cos(one)-one*f32_sin(one);
 if f32_to_bits(rope)!={rope}u32{{return 3i32;}}
 let swiglu=two/(one+f32_exp(-two))*one;
 if f32_to_bits(swiglu)!={swiglu}u32{{return 4i32;}}
 let inf=f32_from_bits(0x7f800000u32);
 if f32_to_bits(f32_sin(inf))!=0x7fc00000u32 || f32_exp(-inf)!=i32_to_f32(0i32){{return 5i32;}}
 0i32}}",
        rope = (2.0 * 1f32.cos() - 1f32.sin()).to_bits(),
        swiglu = (2f32 / (1.0 + (-2f32).exp())).to_bits()
    ));
}
#[test]
fn trapping_windows() {
    for expr in [
        "simd_load_i8x16(a[..],18446744073709551615usize)",
        "simd_load_i8x16(a[..],1usize)",
        "simd_dot_q4x16(w[..],1usize,simd_load_i8x16(a[..],0usize),0i32)",
        "simd_store_f32x4(inout dst[..],1usize,simd_splat_f32x4(one))",
    ] {
        let d = wasi::temp();
        d.grant("");
        d.source(&format!("fn main(sink root:RootCap)->i32{{let a=[0i8;16];let w=[0u8;8];let one=i32_to_f32(1i32);var dst=[one;4];{expr};0i32}}"));
        for mode in ["--dev", "--release"] {
            d.run(
                &["build", "m.sx", mode, "--emit=exe", "--out", "out"],
                "",
                None,
            );
            let status = Command::new(d.0.join("out/m"))
                .current_dir(&d.0)
                .status()
                .unwrap();
            assert!(status.code().is_none(), "{expr} {mode} {status}");
        }
    }
}

#[test]
fn native_objects_have_no_math_imports() {
    let d = wasi::temp();
    d.grant("");
    d.source(
        r#"export "C" fn calc(let raw:u32)->u32{
 let x=f32_from_bits(raw);
 let h=f16_to_f32(f32_to_f16(x));
 let b=bf16_to_f32(f32_to_bf16(x));
 let v=simd_splat_f32x4(x);let z=simd_mul_add_f32x4(v,v,v);
 let halves=simd_f32x8_to_f16x8(simd_splat_f32x8(x));
 let sum=simd_hadd_f32x8(simd_f16x8_to_f32x8(halves));
 f32_to_bits(sum+f32_exp(h)+f32_sin(b)+f32_cos(x)+f32_sqrt(x)+f32_rsqrt(x)+simd_hadd_f32x4(z))
 }"#,
    );
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
    ] {
        for mode in ["--dev", "--release"] {
            d.run(&["build", "m.sx", mode, "--emit=obj"], target, None);
        }
    }
}

#[test]
fn divergent_float_argument() {
    run(
        "fn f()->f32{f32_sqrt({return f32_from_bits(0u32);})} fn main(sink root:RootCap)->i32{f32_to_i32_sat(f())}",
    );
}

fn run_driver(d: &wasi::Temp, mode: &str) -> Vec<u8> {
    d.run(&["build", "m.sx", mode, "--emit=obj"], "", None);
    assert!(
        Command::new("cc")
            .current_dir(&d.0)
            .env("TMPDIR", &d.0)
            .args(["driver.c", "m.o", "-o", "driver"])
            .status()
            .unwrap()
            .success()
    );
    let out = Command::new(d.0.join("driver")).output().unwrap();
    assert!(out.status.success(), "{mode} {}", out.status);
    out.stdout
}

#[test]
fn unfused_and_fixed_tree() {
    let d = wasi::temp();
    d.grant("");
    d.source(
        r#"export "C" fn probe(let left:u32,let right:u32,let unit:u32,let large:u32)->i32{
 let one=f32_from_bits(unit);
 let a=f32_from_bits(left);
 let b=f32_from_bits(right);
 let x=simd_mul_add_f32x4(simd_splat_f32x4(a),simd_splat_f32x4(b),simd_splat_f32x4(-one));
 if f32_to_bits(simd_hadd_f32x4(x))!=0u32{return 1i32;}
 let y=simd_mul_add_f32x8(simd_splat_f32x8(a),simd_splat_f32x8(b),simd_splat_f32x8(-one));
 if f32_to_bits(simd_hadd_f32x8(y))!=0u32{return 2i32;}
 let big=f32_from_bits(large);
 let p=[big,one,-big,one];
 if f32_to_bits(simd_hadd_f32x4(simd_load_f32x4(p[..],0usize)))!=0u32{return 3i32;}
 0i32}"#,
    );
    // (1 + 2^-23)(1 - 2^-23) rounds to one before the subtraction.
    std::fs::write(
        d.0.join("driver.c"),
        r"#include <stdint.h>
extern int32_t probe(uint32_t, uint32_t, uint32_t, uint32_t);
int main(void) { return probe(0x3f800001u, 0x3f7ffffeu, 0x3f800000u, 0x4f000000u); }
",
    )
    .unwrap();
    for mode in ["--dev", "--release"] {
        run_driver(&d, mode);
    }
}

#[test]
fn benchmark() {
    let (_, body) = include_str!("../../../benchmarks/systems/q8_matmul.sx")
        .split_once('\n')
        .unwrap();
    run(&format!(
        r"{body}
 fn main(sink root:RootCap)->i32{{
 let a=[-2i8;64];let b=[3i8;96];var c=[0i32;6];
 q8_matmul(a[..],b[..],inout c[..],2usize,3usize,2usize);
 for i in 0..6 {{if c[i]!=-192i32{{return 1i32;}}}} 0i32}}"
    ));
}

#[test]
fn exhaustive_half_roundtrip() {
    run(r"fn main(sink root:RootCap)->i32{
 for n in 0u32..65536u32 {
 let u=n as u16;
 let h=f16_to_bits(f32_to_f16(f16_to_f32(f16_from_bits(u))));
 let b=bf16_to_bits(f32_to_bf16(bf16_to_f32(bf16_from_bits(u))));
 let mag=u & 0x7fffu16;
 if h!=(if mag>0x7c00u16{0x7e00u16}else{u}){return 1i32;}
 if b!=(if mag>0x7f80u16{0x7fc0u16}else{u}){return 2i32;}
 } 0i32}");
}

#[test]
fn sampled_math_bits() {
    // Run the compiled code on nonconstant inputs. Compare exact bytes
    // between backends, then compare each result with a double reference.
    let d = wasi::temp();
    d.grant("");
    d.source(r#"export "C" fn eval_math(let u:u32,let op:u32)->u32{
 let x=f32_from_bits(u);
 if op==0u32{f32_to_bits(f32_sin(x))}else if op==1u32{f32_to_bits(f32_cos(x))}else{f32_to_bits(f32_exp(x))}
 }"#);
    std::fs::write(
        d.0.join("driver.c"),
        r"#include <stdint.h>
#include <stdio.h>
extern uint32_t eval_math(uint32_t, uint32_t);
int main(void) {
    uint32_t v[4] = { 17, 0, 0, 0 };
    for (int i=0; i<65536; ++i) {
        v[0] = v[0]*1664525u+1013904223u;
        for (uint32_t j=0; j<3; ++j) v[1+j]=eval_math(v[0],j);
        if (fwrite(v,sizeof v,1,stdout)!=1) return 1;
    }
    return 0;
}",
    )
    .unwrap();
    let mut previous = None;
    for mode in ["--dev", "--release"] {
        let bytes = run_driver(&d, mode);
        assert_eq!(bytes.len(), 65536 * 16);
        for record in bytes.chunks_exact(16) {
            let mut words = record
                .chunks_exact(4)
                .map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
            let x = f64::from(f32::from_bits(words.next().unwrap()));
            for (got, want) in words.zip([x.sin(), x.cos(), x.exp()]) {
                #[allow(clippy::cast_possible_truncation)]
                let bits = if want.is_nan() {
                    0x7fc0_0000
                } else {
                    (want as f32).to_bits()
                };
                assert!(got.abs_diff(bits) <= 4, "{mode} {x} {got:x} vs {bits:x}");
            }
        }
        if let Some(first) = previous {
            assert!(first == bytes, "math results differ between backends");
        }
        previous = Some(bytes);
    }
}

#[test]
fn enclave_declassification() {
    run(r"fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 let x:f32@enclave=i32_to_f32(3i32);
 let v:v4f32@enclave=simd_splat_f32x4(x);
 var a:[f32;4]@enclave=[x;4];
 simd_store_f32x4(inout a[..],0usize,v);
 let y:f32@enclave=simd_hadd_f32x4(simd_load_f32x4(a[..],0usize));
 if declassify(y,d)!=i32_to_f32(12i32){return 1i32;}
 let z=declassify(v,d);
 f32_to_i32_sat(simd_hadd_f32x4(z))-12i32
 }");
}
