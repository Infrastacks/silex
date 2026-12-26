#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::process::Command;

fn execute(src: &str, trap: bool) {
    let d = wasi::temp();
    d.grant("");
    d.source(src);
    for mode in ["--dev", "--release"] {
        let build = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args([
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ])
            .output()
            .unwrap();
        assert!(build.status.success(), "{mode} {build:?}");
        let status = Command::new(d.0.join("out/m"))
            .current_dir(&d.0)
            .status()
            .unwrap();
        assert!(
            if trap {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    matches!(status.signal(), Some(4 | 5))
                }
                #[cfg(not(unix))]
                {
                    panic!("trap signal checks require Unix")
                }
            } else {
                status.success()
            },
            "{mode} {status}"
        );
    }
}

#[test]
fn signed_extremes() {
    execute(
        r"fn main(sink root:RootCap)->i32 {
        let a=[-128i8;16]; let v=simd_load_i8x16(a[..],0usize);
        let acc=simd_dot_acc_i8x16(v,v,simd_splat_i32x4(2147483647i32));
        if simd_hadd_i32x4(acc)!=262140i32{return 1i32;} 0i32
    }",
        false,
    );
}

fn benchmark() -> &'static str {
    include_str!("../../../benchmarks/systems/q8_matmul.sx")
        .split_once('\n')
        .unwrap()
        .1
}

fn program(src: &str) -> silex_typeck::TypedProgram {
    let mut d = silex_diag::DiagBag::new();
    let m = silex_parser::parse_module(silex_diag::FileId(0), &format!("module m {src}"), &mut d)
        .unwrap();
    silex_typeck::check_module_with_policy(
        &m,
        Some("m.sx".into()),
        silex_typeck::BuildPolicy::default(),
        &mut d,
    )
    .unwrap_or_else(|| panic!("{:?}", d.items()))
}
fn ir(src: &str) -> silex_ir::IrProgram {
    let p = program(src);
    let mut d = silex_diag::DiagBag::new();
    let proofs =
        silex_refine::verify_program(&p, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    silex_ir::lower_program_with_proofs(&p, Some(&proofs)).unwrap()
}

#[test]
fn lane_oracle() {
    // The language keeps vector types private to Silex. Expose only this
    // test function after type checking to inspect all four output lanes.
    let mut p = program(
        r"fn lanes(let a:Slice[i8],let b:Slice[i8],let w:Slice[u8],inout o:MutSlice[v4i32])->i32 {
        let x=simd_load_i8x16(a,0usize); let y=simd_load_i8x16(b,0usize);
        let v=simd_dot_acc_i8x16(x,y,simd_splat_i32x4(2147483647i32));
        let q=simd_dot_acc_q4x16(w,1usize,y,v);
        o[0]=v; o[1]=q; simd_hadd_i32x4(q)
    }
    @repr(C) struct Four { pub data:[i32;4] }
    fn layout(inout dst:MutSlice[Four]) {}",
    );
    // The test ABI uses the same 16-byte element size and i32 alignment.
    let layout = p
        .mono_fns
        .iter()
        .find(|f| f.name == "layout")
        .unwrap()
        .locals[0]
        .ty
        .clone();
    let lanes = p.mono_fns.iter_mut().find(|f| f.name == "lanes").unwrap();
    lanes.locals[3].ty = layout;
    lanes.is_export_c = true;
    let mut d = silex_diag::DiagBag::new();
    let tmp = wasi::temp();
    std::fs::write(
        tmp.0.join("oracle.c"),
        r"
#include <stdint.h>
#include <stddef.h>
extern int32_t lanes(int8_t*,size_t,int8_t*,size_t,uint8_t*,size_t,uint32_t*,size_t);
int main(void) {
    int8_t a[]={-128,-128,2,-3,4,-5,6,-7,8,-9,10,-11,12,-13,14,-15};
    int8_t b[]={-128,-128,-1,2,3,4,5,6,-7,8,-9,10,11,-12,13,-14};
    uint8_t w[]={0,0x97,0x0f,0xa5,0x12,0xfe,0x80,0x23,0x67};
    uint32_t out[8], sum=0;
    uint32_t got=lanes(a,16,b,16,w,9,out,2);
    for(int g=0; g<4; ++g) {
        uint32_t v=INT32_MAX,q=0;
        for(int j=4*g;j<4*g+4;++j) {
            v+=a[j]*b[j];
            q+=(((w[1+j/2]>>(4*(j%2)))&15)-8)*b[j];
        }
        if(out[g]!=v || out[g+4]!=v+q) return 1+g;
        sum+=v+q;
    }
    return got!=sum;
}",
    )
    .unwrap();
    for obj in [
        silex_codegen_cranelift::emit_object(&p, &mut d)
            .unwrap_or_else(|| panic!("{:?}", d.items())),
        silex_codegen_mlir::emit_all_release(
            &p,
            &silex_codegen_mlir::ReleaseCodegenOptions::default(),
            &mut d,
        )
        .unwrap_or_else(|| panic!("{:?}", d.items()))
        .object,
    ] {
        std::fs::write(tmp.0.join("m.o"), obj).unwrap();
        assert!(
            Command::new("cc")
                .current_dir(&tmp.0)
                .env("TMPDIR", &tmp.0)
                .args(["oracle.c", "m.o", "-o", "oracle"])
                .status()
                .unwrap()
                .success()
        );
        let status = Command::new(tmp.0.join("oracle")).status().unwrap();
        assert!(status.success(), "{status}");
    }
}

fn row_ir(src: &str) -> String {
    let p = ir(src);
    let f = p
        .functions
        .iter()
        .find(|f| f.source_name == "dot_row")
        .unwrap();
    let ll = silex_codegen_mlir::emit_llvm_ir(&p, None).unwrap();
    ll.split_once(&format!("define internal fastcc i32 @{}(", f.name))
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0
        .to_owned()
}

#[test]
fn proof_scope() {
    let full = benchmark().split_once("// Multiply").unwrap().0;
    let (head, rest) = full.split_once(" requires ").unwrap();
    let (_, body) = rest.split_once('{').unwrap();
    let good = row_ir(full);
    assert!(good.contains("load <16 x i8>"));
    assert!(
        !good.contains("label %trap,") && !good.contains("with.overflow"),
        "{good}"
    );
    let bare = row_ir(&format!("{head}{{{body}"));
    assert!(bare.contains("icmp ugt") && bare.contains("label %trap,"));
    let one = row_ir(&full.replace(" && blocks * 16 <= b_row.len", ""));
    assert_eq!(one.matches("icmp ugt").count(), 3);
    let wrap = row_ir(&full.replace("blocks <= 1152921504606846975usize && ", ""));
    assert_eq!(wrap.matches("icmp ugt").count(), 6);
}

#[test]
fn scalar_lane_ids() {
    let p = ir(r"fn f(let x:v16i8)->i32 {
        let a=simd_dot_acc_i8x16(x,x,simd_splat_i32x4(0i32));
        simd_hadd_i32x4(simd_dot_acc_i8x16(x,x,a))
    }");
    let f = p.functions[0].scalar_kernel().unwrap();
    let mut ids = std::collections::BTreeSet::new();
    for v in f
        .params
        .iter()
        .chain(f.locals.iter().map(|l| &l.ptr))
        .chain(f.blocks.iter().flat_map(|b| {
            b.params
                .iter()
                .chain(b.insts.iter().flat_map(|i| &i.outputs))
        }))
    {
        assert!(ids.insert(v.id), "{v}");
    }
}

#[test]
fn packed_window() {
    for (idx, trap) in [(1, false), (2, true)] {
        execute(
            &format!(
                r"fn main(sink root:RootCap)->i32 {{
            let w=[0u8,0x97u8,0x88u8,0x88u8,0x88u8,0x88u8,0x88u8,0x88u8,0x88u8];
            var b=[0i8;16]; b[0]=2i8; b[1]=7i8;
            let v=simd_dot_acc_q4x16(w[..],{idx}usize,simd_load_i8x16(b[..],0usize),simd_splat_i32x4(2147483647i32));
            if simd_hadd_i32x4(v)!=1i32 {{return 1i32;}} 0i32
        }}"
            ),
            trap,
        );
    }
}

#[test]
fn wrap_and_wrong_slice_trap() {
    for (requires, blocks, a_len) in [
        (
            "blocks * 16 <= a.len && blocks * 16 <= b.len",
            "1usize << 60usize",
            1,
        ),
        (
            "blocks <= 1152921504606846975usize && blocks * 16 <= a.len",
            "1usize",
            16,
        ),
    ] {
        execute(
            &format!(
                r"fn f(let a:Slice[i8],let b:Slice[i8],let blocks:usize)->i32 requires {requires} {{
            var z=simd_splat_i32x4(0i32);
            for k in 0..blocks {{
                let x=simd_load_i8x16(a,k*16);
                let y=simd_load_i8x16(b,k*16);
                z=simd_dot_acc_i8x16(x,y,z);
            }}
            simd_hadd_i32x4(z)
        }}
        fn main(sink root:RootCap)->i32 {{
            let a=[1i8;{a_len}]; let b=[1i8;1]; f(a[..],b[..],{blocks})
        }}"
            ),
            true,
        );
    }
}

#[test]
fn matmul() {
    execute(
        &format!(
            r"{}
    fn main(sink root:RootCap)->i32 {{
        var a=[0i8;64]; var b=[0i8;96]; var c=[-1i32;6];
        for i in 0..64 {{a[i]=(i as i8)-31i8;}}
        for i in 0..96 {{b[i]=47i8-(i as i8);}}
        q8_matmul(a[..],b[..],inout c[..],2usize,3usize,2usize);
        for i in 0..2 {{
            for j in 0..3 {{
                var s=0i32;
                for k in 0..32 {{s=s+(a[i*32+k] as i32)*(b[j*32+k] as i32);}}
                if c[i*3+j]!=s {{return 1i32;}}
            }}
        }}
        q8_matmul(a[..],b[..],inout c[..],2usize,3usize,0usize);
        for i in 0..6 {{if c[i]!=0i32 {{return 2i32;}}}}
        0i32
    }}",
            benchmark()
        ),
        false,
    );
}

#[test]
fn bad_dimensions() {
    for dims in [
        "0usize,0usize,1152921504606846976usize",
        "18446744073709551615usize,0usize,2usize",
        "0usize,18446744073709551615usize,2usize",
        "9223372036854775808usize,2usize,0usize",
        "2usize,1usize,1usize",
        "1usize,2usize,1usize",
        "2usize,2usize,0usize",
    ] {
        execute(
            &format!(
                r"{}
        fn main(sink root:RootCap)->i32 {{
            let a=[1i8;16]; let b=[1i8;16]; var c=[1i32;1];
            q8_matmul(a[..],b[..],inout c[..],{dims}); 0i32
        }}",
                benchmark()
            ),
            true,
        );
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn apple_dot() {
    assert!(row_ir(benchmark()).contains("call <4 x i32> @llvm.aarch64.neon.sdot.v4i32.v16i8"));
    let d = wasi::temp();
    d.grant("");
    d.source(benchmark());
    let result = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .env("SILEX_CACHE_DIR", "")
        .env("TMPDIR", &d.0)
        .args(["build", "m.sx", "--no-cache", "--release", "--emit=obj"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let dump = Command::new("otool")
        .current_dir(&d.0)
        .args(["-tV", "m.o"])
        .output()
        .unwrap();
    assert!(dump.status.success(), "{dump:?}");
    // The only dot in this object is dot_row, usually inlined into q8_matmul.
    let asm = String::from_utf8(dump.stdout).unwrap();
    assert!(asm.contains("sdot"), "{asm}");
}

#[test]
fn verified_windows() {
    use silex_ir::IrInst;
    let mut p = ir(
        r"fn f(let w:Slice[u8],let b:v16i8,inout dst:MutSlice[f32],let i:usize)->i32
        requires i <= w.len && 8usize <= w.len - i
        requires i <= dst.len && 4usize <= dst.len - i {
        let x=simd_dot_q4x16(w,i,b,0i32);
        let q=simd_dot_acc_q4x16(w,i,b,simd_splat_i32x4(x));
        simd_store_f32x4(inout dst,i,simd_splat_f32x4(i32_to_f32(x)));
        simd_hadd_i32x4(q)
    }",
    );
    let widths: Vec<_> = p.functions[0]
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|i| i.kind.window_width())
        .collect();
    assert_eq!(widths, [8, 8, 4]);
    silex_ir::verify_ir(&p).unwrap();
    let block = p.functions[0]
        .blocks
        .iter_mut()
        .find(|b| b.insts.iter().any(|i| i.kind.window_width().is_some()))
        .unwrap();
    let pos = block
        .insts
        .iter()
        .position(|i| i.kind.window_width().is_some())
        .unwrap();
    block.insts[pos + 1].kind = IrInst::Const(4);
    assert!(silex_ir::verify_ir(&p).is_err());
}

#[test]
fn kernel_keeps_address_guards() {
    let p = ir(r"kernel fn k(let x:Slice[i8]@gpu){
        if x.len >= 16usize {let v=simd_load_i8x16(x,0usize);}
    }");
    let mut insts = p.functions[0].blocks.iter().flat_map(|b| &b.insts);
    assert!(insts.clone().any(|i| i.kind.window_width() == Some(16)));
    assert!(insts.any(|i| matches!(i.kind, silex_ir::IrInst::Checked("uadd", ..))));
}

#[test]
fn enclave_q4_window() {
    for (idx, trap) in [(0, false), (1, true)] {
        execute(
            &format!(
                r"fn dot(let w:Slice[u8],let i:usize,let b:v16i8)->i32 {{
            let secret:[u8;8]@enclave = [1u8;8];
            let acc=simd_splat_i32x4(3i32);
            simd_hadd_i32x4(simd_dot_acc_q4x16(w,i,b,acc))
        }}
        fn main(sink root:RootCap)->i32 {{
            let w=[0x99u8;8]; let b=[2i8;16];
            if dot(w[..],{idx}usize,simd_load_i8x16(b[..],0usize))!=44i32 {{return 1i32;}}
            0i32
        }}"
            ),
            trap,
        );
    }
}

#[test]
fn kernel_dot_acc() {
    let d = wasi::temp();
    d.grant(r#""Gpu""#);
    d.source(r"kernel fn k(let w:Slice[u8]@gpu,let x:Slice[i8]@gpu,inout dst:MutSlice[i32]@gpu){
        let b=simd_load_i8x16(x,0usize);
        let acc=simd_dot_acc_i8x16(b,b,simd_splat_i32x4(0i32));
        dst[gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x()]=simd_hadd_i32x4(simd_dot_acc_q4x16(w,0usize,b,acc));
    }");
    d.run(
        &["build", "m.sx", "--no-cache", "--emit=mlir,spv"],
        "",
        None,
    );
    let spv = std::fs::read_to_string(d.0.join("m.spv.mlir")).unwrap();
    assert!(spv.contains("spirv.IMul"), "{spv}");
}

#[test]
fn reject_cross_block_vector() {
    use silex_ir::IrInst;
    let mut p = ir(r"fn f(let flag:bool) {
        let a=simd_splat_i32x4(1i32);
        if flag {let b=simd_splat_i32x4(2i32);}
    }");
    silex_ir::verify_ir(&p).unwrap();
    let (entry, rest) = p.functions[0].blocks.split_first_mut().unwrap();
    let first = entry
        .insts
        .iter()
        .find_map(|i| match i.kind {
            IrInst::Store(v, ..) if v.ty.vector() => Some(v),
            _ => None,
        })
        .unwrap();
    let second = rest
        .iter_mut()
        .flat_map(|b| &mut b.insts)
        .find_map(|i| match &mut i.kind {
            IrInst::Store(v, ..) if v.ty.vector() => Some(v),
            _ => None,
        })
        .unwrap();
    *second = first;
    assert!(
        silex_ir::verify_ir(&p)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("vector SSA"))
    );
}
