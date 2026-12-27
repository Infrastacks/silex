#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

use silex_ir::{I32, IrInst as Op, IrType, MemorySpace};
use std::{fs, process::Command};

const RECORD: &str = "@repr(C) struct Record { pub head:bf16, pub data:[bf16;4] }";

#[test]
fn forbidden_storage() {
    let d = wasi::temp();
    d.grant("");
    for (signature, body) in [
        ("(let x:bf16)", ""),
        ("(copy x:bf16)", ""),
        ("()->bf16", "bf16_from_bits(0u16)"),
        ("(let x:Slice[bf16]@enclave)", ""),
        ("(inout x:MutSlice[bf16]@enclave)", ""),
        ("(inout x:bf16@enclave)", ""),
        ("(inout x:bf16@dma_shared)", ""),
        ("(let x:Record@enclave)", ""),
        ("(inout x:Record@enclave)", ""),
        ("(let x:Outer@enclave)", ""),
        ("(let x:Slice[Outer]@enclave)", ""),
        ("(let x:Slice[f16])", ""),
        ("(let x:Slice[f32])", ""),
        ("(let x:Slice[f64])", ""),
        ("(let x:v8bf16)", ""),
    ] {
        for decl in [
            format!(r#"extern "C" {{ fn probe{signature}; }}"#),
            format!(r#"export "C" fn probe{signature} {{ {body} }}"#),
        ] {
            d.source(&format!(
                "{RECORD} @repr(C) struct Outer {{ pub inner:Record }} {decl}"
            ));
            d.run(&["check", "m.sx"], "", Some("E0601_ABI_FORBIDDEN_TYPE"));
        }
    }
    for fields in ["pub a:u8,pub b:bf16", "pub a:[bf16;4],pub b:u8"] {
        d.source(&format!("@repr(C) struct Bad {{ {fields} }}"));
        d.run(&["check", "m.sx"], "", Some("E0602_REPR_C_PADDING"));
    }
}

fn link_and_run(d: &wasi::Temp, c: &str) {
    fs::write(d.0.join("test.c"), c).unwrap();
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=obj,header",
                "--out",
                "out",
            ],
            "",
            None,
        );
        let status = Command::new("clang")
            .current_dir(&d.0)
            .args([
                "-std=c11", "-Wall", "-Wextra", "-Werror", "-Iout", "test.c", "out/m.o", "-o",
                "test",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new(d.0.join("test")).status().unwrap();
        assert!(status.success(), "{mode}: {status}");
    }
}

#[test]
fn storage_roundtrip() {
    let d = wasi::temp();
    fs::write(d.0.join("silex.toml"),r#"[package]
name="m"
version="0.1.0"
[policy]
capabilities=["Unsafe"]
trusted_ffi_files=["m.sx"]
[[ffi_imports]]
symbol="callback"
caps=["Unsafe"]
params=["let Slice[bf16]@host","inout MutSlice[bf16]@host","inout bf16@host","let Record@host","inout Record@host"]
[[ffi_imports]]
symbol="dma_callback"
caps=["Unsafe"]
params=["let Slice[bf16]@dma_shared","inout MutSlice[bf16]@dma_shared"]
"#).unwrap();
    let params =
        "let a:Slice[bf16],inout b:MutSlice[bf16],inout x:bf16,let r:Record,inout w:Record";
    let dma = "let dma:Slice[bf16]@dma_shared,inout dst:MutSlice[bf16]@dma_shared";
    d.source(&format!(
        r#"{RECORD}
    extern "C" cap(Unsafe) {{ fn callback({params}); fn dma_callback({dma}); }}
    export "C" fn dma_bridge({dma}) {{}}
    export "C" fn bridge({params},let u:cap Unsafe) {{
        simd_store_bf16x8(inout b,0usize,simd_load_bf16x8(a,0usize));
        x=r.head;
        callback(a,inout b,inout x,r,inout w);
        w.head=x;
    }}"#
    ));
    link_and_run(
        &d,
        r#"
#include "m.h"
#include <assert.h>
_Static_assert(sizeof(Record)==10 && _Alignof(Record)==2 && offsetof(Record,data)==2,"layout");
void callback(const uint16_t *a,size_t na,uint16_t *b,size_t nb,uint16_t *x,
              const Record *r,Record *w) {
    assert(na==8 && nb==8 && *x==0xff81);
    for(size_t i=0;i<8;i++) assert(b[i]==a[i] && a[i]==i+1);
    *x=r->data[3];
    w->data[0]=b[0];
    b[7]=0x7fc1;
}
int main(void) {
    _Alignas(16) uint16_t a[9]={0,1,2,3,4,5,6,7,8}, b[9]={0};
    uint16_t x=0,dma=42,dst=0;
    Record r={0xff81,{0,0,0,0x8000}},w={0};
    bridge(a+1,8,b+1,8,&x,&r,&w);
    dma_bridge(&dma,1,&dst,1);
    assert(b[0]==0 && b[8]==0x7fc1 && w.head==0x8000 && w.data[0]==1 && dst==0 && x==0x8000);
}
"#,
    );
}

#[test]
fn matrix_edges() {
    let d = wasi::temp();
    d.grant("");
    d.source(
        include_str!("../../../benchmarks/systems/bf16_matmul.sx")
            .split_once('\n')
            .unwrap()
            .1,
    );
    link_and_run(
        &d,
        r#"
#include "m.h"
#include <assert.h>
int main(void) {
    _Alignas(16) uint16_t a[9]={0,0x3f80,0x3f80}, b[41]={0}, out[7]={1,2,3,4,5,6,7};
    bf16_matmul(a,0,b,0,out+1,0,0,5,SIZE_MAX);
    bf16_matmul(a,0,b,0,out+1,0,1,0,SIZE_MAX);
    assert(out[1]==2);
    bf16_matmul(a,0,b,0,out+1,5,1,5,0);
    for(int j=1;j<=5;j++) assert(out[j]==0);
    for(unsigned sign=0;sign<=0x8000;sign+=0x8000) {
        for(int j=0;j<5;j++) {
            b[1+8*j]=sign|0x7f7f;
            b[2+8*j]=sign|0x7b00;
        }
        const size_t cols[]={1,4,5};
        for(int i=0;i<3;i++) {
            for(int j=1;j<=5;j++) out[j]=42;
            bf16_matmul(a+1,8,b+1,8*cols[i],out+1,cols[i],1,cols[i],1);
            for(size_t j=0;j<5;j++) assert(out[j+1]==(j<cols[i] ? (sign|0x7f80) : 42));
        }
    }
    assert(out[0]==1 && out[6]==7);
}
"#,
    );
}

#[test]
fn wasi_mlir_preserves_destination() {
    let d = wasi::temp();
    d.grant(r#""Clock""#);
    d.source(
        r#"export "C" fn clock(let c:cap Clock,let id:u32)->u64{
        match wasi_clock_time_get(c,id){Ok(t)=>t,Err(e)=>1000u64+(e as u64)}
    }"#,
    );
    let path = d.0.join("out/m.mlir");
    fs::create_dir(d.0.join("out")).unwrap();
    for existing in [false, true] {
        if existing {
            fs::write(&path, "keep").unwrap();
        }
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--no-cache",
                "--emit=mlir",
                "--out",
                "out",
            ],
            "wasm32-wasip1",
            Some("E0604_UNSUPPORTED_TARGET"),
        );
        if existing {
            assert_eq!(fs::read(&path).unwrap(), b"keep");
        } else {
            assert!(!path.exists());
        }
    }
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
    let proofs = silex_refine::verify_program(&p, &mut d).unwrap();
    let ir = silex_ir::lower_program_with_proofs(&p, Some(&proofs)).unwrap();
    silex_ir::verify_ir(&ir).unwrap();
    ir
}

const WIDEN: &str = "fn widen(let a:Slice[bf16])->v8f32 {
    simd_bf16x8_to_f32x8(simd_load_bf16x8(a,0usize))
}";

fn conversion(p: &silex_ir::IrProgram) -> (usize, usize) {
    p.functions[0]
        .blocks
        .iter()
        .enumerate()
        .find_map(|(b, block)| {
            block
                .insts
                .iter()
                .position(|i| matches!(i.kind, Op::Cast(Op::SIMD_BF16X8_TO_F32X8, _)))
                .map(|i| (b, i))
        })
        .unwrap()
}

#[test]
fn native_widening_and_rejections() {
    let p = ir(WIDEN);
    let (b, n) = conversion(&p);
    let ll = silex_codegen_mlir::emit_llvm_ir(&p, None).unwrap();
    for op in ["zext <8 x i16>", "shl <8 x i32>", "bitcast <8 x i32>"] {
        assert!(ll.contains(op), "{op}");
    }
    for op in ["load <8 x i16>", "store <8 x i16>"] {
        let lines: Vec<_> = ll.lines().filter(|l| l.contains(op)).collect();
        assert!(!lines.is_empty() && lines.iter().all(|l| l.ends_with("align 2")));
    }
    let mlir = silex_codegen_mlir::try_emit_mlir(&p).unwrap();
    for op in [
        "arith.extui",
        "vector<8xi16> to vector<8xi32>",
        "dense<16>",
        "arith.shli",
        "vector.bitcast",
        "vector<8xi32> to vector<8xf32>",
    ] {
        assert!(mlir.contains(op), "{op}");
    }
    // Insert an unused cast so existing consumers cannot cause a false rejection.
    for case in 0..6 {
        let mut bad = p.clone();
        let code = &mut bad.functions[0].blocks[b].insts;
        let mut cast = code[n].clone();
        cast.outputs[0].id = 10000;
        let Op::Cast(_, ref mut src) = cast.kind else {
            unreachable!()
        };
        match case {
            0 => {
                src.ty = IrType::V8F16;
                src.id = 10002;
                let mut load = code[n - 1].clone();
                load.outputs[0] = *src;
                code.insert(n, load);
            }
            1 => cast.outputs[0].ty = IrType::V4F32,
            2 => cast.outputs.clear(),
            3 => cast.outputs[0].space = MemorySpace::DmaShared,
            4 => cast.outputs.push(silex_ir::Value {
                id: 10001,
                ..cast.outputs[0]
            }),
            _ => {
                src.space = MemorySpace::DmaShared;
                cast.outputs[0].space = src.space;
            }
        }
        code.insert(n + usize::from(case == 0), cast);
        assert!(silex_ir::verify_ir(&bad).is_err(), "{case}");
        assert!(silex_codegen_mlir::try_emit_mlir(&bad).is_err());
    }
}

#[test]
fn checked_widen_budget() {
    let mut p = ir("fn widen(let a:v8bf16@enclave)->v8f32@enclave {simd_bf16x8_to_f32x8(a)}");
    let (b, n) = conversion(&p);
    let f = &mut p.functions[0];
    f.blocks = vec![f.blocks[b].clone()];
    let code = &mut f.blocks[0].insts;
    *code = code[n - 1..=n].to_vec();
    code[1].outputs[0].id = usize::MAX - 33;
    let scalar = f.scalar_kernel().unwrap();
    let lanes = &scalar.blocks[0].insts;
    assert_eq!(lanes.len(), 33);
    for (j, i) in lanes.iter().enumerate() {
        assert_eq!(i.outputs[0].id, usize::MAX - j);
        assert_eq!(i.outputs[0].space, MemorySpace::Enclave);
    }
    assert_eq!(lanes[8].kind, Op::Const(16));
    assert_eq!(lanes[8].outputs[0].ty, I32);
    for (j, ops) in lanes[9..].chunks_exact(3).enumerate() {
        assert_eq!(ops[0].kind, Op::Cast("zext", lanes[j].outputs[0]));
        assert_eq!(
            ops[1].kind,
            Op::Binary("shl", ops[0].outputs[0], lanes[8].outputs[0])
        );
        assert_eq!(ops[2].kind, Op::Cast("bitcast", ops[1].outputs[0]));
        assert_eq!(
            [
                ops[0].outputs[0].ty,
                ops[1].outputs[0].ty,
                ops[2].outputs[0].ty
            ],
            [I32, I32, IrType::F32]
        );
    }
    f.blocks[0].insts[1].outputs[0].id += 1;
    assert_eq!(f.scalar_kernel().unwrap_err(), "vector ID overflow");
    f.blocks[0].insts[1].outputs[0].id -= 1;
    f.blocks[0].insts[1].outputs[0].space = MemorySpace::Host;
    assert!(f.scalar_kernel().is_err());
}

#[test]
fn device_widening() {
    let src = "kernel fn k(let a:Slice[v8bf16]@gpu,inout o:MutSlice[f32]@gpu){
        let i=gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();
        let x=a[i];
        o[i]=simd_hadd_f32x8(simd_bf16x8_to_f32x8(x));
    }";
    let p = ir(src);
    conversion(&p);
    assert!(
        silex_codegen_mlir::try_emit_mlir(&p)
            .unwrap()
            .contains("vector.bitcast")
    );
    let ptx = silex_codegen_mlir::emit_ptx(&p).unwrap();
    assert_eq!(ptx.matches("shl.b64").count(), 8);
    assert_eq!(ptx.matches("mov.b32 %f").count(), 8);
    assert_eq!(ptx.matches("add.rn.f32").count(), 7);
    assert!(
        silex_codegen_mlir::emit_spirv_mlir(&p)
            .unwrap_err()
            .starts_with("E0604")
    );
    let d = wasi::temp();
    d.grant(r#""Gpu""#);
    d.source(src);
    d.run(&["check", "m.sx"], "", None);
    d.run(
        &[
            "build",
            "m.sx",
            "--no-cache",
            "--emit=ptx,spv",
            "--out",
            "out",
        ],
        "",
        Some("E0604_UNSUPPORTED_TARGET"),
    );
    assert!(!d.0.join("out/m.spv.mlir").exists());
    assert!(!d.0.join("out/m.ptx").exists());
}

#[test]
fn nested_padding() {
    let d = wasi::temp();
    d.grant("");
    d.source(
        "@repr(C) @align(4) struct Padded { pub a:u16 }
        @repr(C) struct Wrapper { pub inner:Padded, pub data:[bf16;2] }",
    );
    d.run(&["check", "m.sx"], "", Some("E0602_REPR_C_PADDING"));
}
