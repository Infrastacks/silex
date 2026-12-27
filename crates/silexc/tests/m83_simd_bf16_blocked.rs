#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::fmt::Write;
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
fn element_aligned_vectors() {
    let mut src = String::from(
        r"fn main(sink root:RootCap)->i32 {
    var a=[0i32;5]; a[1]=2147483647i32; a[2]=-9i32;
    let x:v4i32=simd_load_i32x4(a[..],1usize);
    simd_store_i32x4(inout a[..],1usize,simd_add_i32x4(x,simd_splat_i32x4(1i32)));
    if a[0]!=0i32 || a[1]!=-2147483648i32 || a[2]!=-8i32 || a[4]!=1i32 {return 1i32;}
    var h=[bf16_from_bits(0u16);9]; var f=[f32_from_bits(0u32);8];",
    );
    for chunk in [
        0u32,
        0x8000_0000,
        0x7f80_0000,
        0xff80_0000,
        0x7f80_0001,
        0xffc0_1234,
        0x3f80_8000,
        0x3f81_8000,
        1,
        0x8000,
        0x8001,
        0x18000,
        0x807f_ffff,
        0x7f7f_ffff,
        0xbf81_8000,
        0x0080_0000,
    ]
    .chunks_exact(8)
    {
        for (j, b) in chunk.iter().enumerate() {
            write!(src, "f[{j}]=f32_from_bits({b}u32);").unwrap();
        }
        src.push_str(r"simd_store_bf16x8(inout h[..],1usize,simd_f32x8_to_bf16x8(simd_load_f32x8(f[..],0usize)));
        simd_store_f32x8(inout f[..],0usize,simd_bf16x8_to_f32x8(simd_load_bf16x8(h[..],1usize)));");
        for (j, &b) in chunk.iter().enumerate() {
            let hi = if f32::from_bits(b).is_nan() {
                0x7fc0
            } else {
                (b + 0x7fff + ((b >> 16) & 1)) >> 16
            };
            write!(
                src,
                "if bf16_to_bits(h[{}])!={hi}u16 || f32_to_bits(f[{j}])!={}u32 {{return 2i32;}}",
                j + 1,
                hi << 16
            )
            .unwrap();
        }
    }
    src.push_str("if bf16_to_bits(h[0])!=0u16{return 3i32;} 0i32}");
    execute(&src, false);
}

#[test]
fn scaled_offsets() {
    let src = r"fn f(let s:Slice[i8],let base:usize,let n:usize)->i32
    requires n <= 576460752303423487usize && base <= s.len && n * 32 <= s.len - base {
    var z=simd_splat_i32x4(0i32);
    for k in 0..n {
        let x=simd_load_i8x16(s,base+k*32);
        let y=simd_load_i8x16(s,base+k*32+16);
        z=simd_dot_acc_i8x16(x,y,z);
    } simd_hadd_i32x4(z) }";
    let llvm = |s: &str| silex_codegen_mlir::emit_llvm_ir(&ir(s), None).unwrap();
    let good = llvm(src);
    assert!(
        !good.contains("label %trap,") && !good.contains("call { i64, i1 } @llvm.u"),
        "{good}"
    );
    let checked = |src: &str| {
        ir(src).functions[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter(|i| matches!(i.kind, silex_ir::IrInst::Checked("umul" | "uadd", ..)))
            .count()
    };
    assert_eq!(checked(src), 0);
    assert_eq!(
        checked(&src.replace("let x=", "let unrelated=base+k*32+16; let x=")),
        3
    );
    assert_eq!(
        checked(&src.replace(
            "let x=simd_load_i8x16(s,base+k*32);",
            "let t=k*32; let x=simd_load_i8x16(s,base+t);"
        )),
        1
    );
    for bad in [
        src.replace("n <= 576460752303423487usize && ", ""),
        src.replace("base <= s.len && ", ""),
        src.replace("n * 32 <= s.len - base", "base + n * 32 <= s.len"),
        src.replace("+16", "+17"),
        src.replace("+16", "+18446744073709551615usize"),
        src.replace("k*32", "k*0"),
        src.replace("k*32", "k*8"),
        src.replace("0..n", "0..s.len"),
    ] {
        assert!(checked(&bad) >= 4);
        let ll = llvm(&bad);
        assert!(
            ll.contains("label %trap,") && ll.contains("with.overflow"),
            "{ll}"
        );
    }
}

fn q8() -> &'static str {
    include_str!("../../../benchmarks/systems/q8_matmul.sx")
        .split_once('\n')
        .unwrap()
        .1
}

#[test]
fn overflow_before_rhs_exit() {
    for (index, exit) in [
        ("k*16+GUARD", "return 7i32"),
        ("k*16+GUARD", "break"),
        ("(base+k*16)+GUARD", "return 7i32"),
        ("base+(k*16+GUARD)", "return 7i32"),
        ("(k*16+0usize)+GUARD", "return 7i32"),
    ] {
        let index = index.replace("GUARD", &format!("(if k<n {{0usize}} else {{{exit};}})"));
        let load = format!("let x=simd_load_i8x16(s,{index});");
        let body = if exit == "break" {
            format!("loop {{ {load} break; }}")
        } else {
            load
        };
        execute(
            &format!(
                r"fn f(let s:Slice[i8],let base:usize,let k:usize,let n:usize)->i32
        requires n<=1152921504606846975usize && base<=s.len && n*16<=s.len-base && n*16<=s.len {{
            {body}
            7i32
        }}
        fn main(sink root:RootCap)->i32 {{
            let a=[0i8;16]; f(a[..],0usize,1152921504606846976usize,0usize)
        }}"
            ),
            true,
        );
    }
}

#[test]
fn guarded_cursor() {
    let p = ir(r"fn f(let s:Slice[i8],let base:usize,let k:usize) {
        let off=base+k*16;
        if off<=s.len && 16usize<=s.len-off {let x=simd_load_i8x16(s,off);}
    }");
    let insts = p.functions[0].blocks.iter().flat_map(|b| &b.insts);
    assert!(insts.clone().any(|i| i.kind.window_width() == Some(16)));
    for op in ["umul", "uadd"] {
        assert!(
            insts
                .clone()
                .any(|i| matches!(i.kind,silex_ir::IrInst::Checked(name,..) if name==op))
        );
    }
}

#[test]
fn modular_sum_traps() {
    execute(
        r"fn f(let a:Slice[i8],let base:usize,let n:usize)->i32
    requires base+n*16<=a.len {
        var z=simd_splat_i32x4(0i32);
        for k in 0..n {
            let x=simd_load_i8x16(a,base+k*16);
            z=simd_dot_acc_i8x16(x,x,z);
        }
        simd_hadd_i32x4(z)
    }
    fn main(sink root:RootCap)->i32 {
        let a=[1i8;100]; f(a[..],50usize,1152921504606846974usize)
    }",
        true,
    );
}

#[test]
fn missing_fourth_column_traps() {
    let helper = q8()
        .split_once("export")
        .unwrap()
        .0
        .replace(" && blocks * 16 <= b3.len", "");
    execute(
        &format!(
            r"{helper}
    fn main(sink root:RootCap)->i32 {{
        let a=[1i8;16]; let b=[1i8;15];
        simd_hadd_i32x4(dot_row_4col(a[..],a[..],a[..],a[..],b[..],1usize))
    }}"
        ),
        true,
    );
}

#[test]
fn memory_spaces() {
    for (ty, op, vector, zero, derived) in [
        (
            "i32",
            "i32x4",
            "v4i32",
            "simd_splat_i32x4(0i32)",
            "simd_add_i32x4(x,x)",
        ),
        (
            "bf16",
            "bf16x8",
            "v8bf16",
            "simd_f32x8_to_bf16x8(simd_splat_f32x8(i32_to_f32(0i32)))",
            "simd_f32x8_to_bf16x8(simd_bf16x8_to_f32x8(x))",
        ),
    ] {
        let d = wasi::temp();
        d.grant("");
        for value in ["x", derived] {
            d.source(&format!("fn f(let x:{vector}@enclave,inout dst:MutSlice[{ty}]){{simd_store_{op}(inout dst,0usize,{value});}}"));
            d.run(&["check", "m.sx"], "", Some("E0412"));
        }
        for (mode, slice, arg, body) in [
            (
                "let",
                "Slice",
                "",
                "let v=simd_load_OP(VIEW,0usize);".to_string(),
            ),
            (
                "inout",
                "MutSlice",
                "inout ",
                format!("simd_store_OP(inout VIEW,0usize,{zero});"),
            ),
        ] {
            for view in ["a", "a[..]", "a[1..][..]"] {
                let code = body.replace("OP", op).replace("VIEW", view);
                d.source(&format!(
                    "fn helper({mode} a:{slice}[{ty}]@dma_shared){{{code}}}
                fn f({mode} a:{slice}[{ty}]@dma_shared){{helper({arg}a);}}"
                ));
                d.run(&["check", "m.sx"], "", Some("E0414"));
            }
        }
    }
}

#[test]
fn unsupported_spirv_windows() {
    for (ty, op) in [("bf16", "bf16x8"), ("i32", "i32x4")] {
        let d = wasi::temp();
        d.grant(r#""Gpu""#);
        let width = if ty == "bf16" { 8 } else { 4 };
        let load = format!(
            "kernel fn k(let a:Slice[{ty}]@gpu){{if a.len>={width}usize {{let x=simd_load_{op}(a,0usize);}}}}"
        );
        let p = ir(&load);
        let mut insts = p.functions[0].blocks.iter().flat_map(|b| &b.insts);
        assert!(insts.clone().any(|i| i.kind.window_width() == Some(width)));
        assert!(insts.any(|i| matches!(i.kind, silex_ir::IrInst::Checked("uadd", ..))));
        let zero = if ty == "bf16" {
            "simd_f32x8_to_bf16x8(simd_splat_f32x8(i32_to_f32(0i32)))"
        } else {
            "simd_splat_i32x4(0i32)"
        };
        let store = format!(
            "kernel fn k(inout dst:MutSlice[{ty}]@gpu){{simd_store_{op}(inout dst,(gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x())*{width}usize,{zero});}}"
        );
        for src in [load, store] {
            d.source(&src);
            d.run(
                &["build", "m.sx", "--no-cache", "--emit=spv"],
                "",
                Some("E0604"),
            );
        }
    }
    let d = wasi::temp();
    d.grant(r#""Gpu""#);
    d.source("kernel fn k(inout dst:MutSlice[i32]@gpu){let a=simd_splat_i32x4(0i32);dst[gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x()]=simd_hadd_i32x4(simd_add_i32x4(a,a));}");
    d.run(
        &["build", "m.sx", "--no-cache", "--emit=spv"],
        "",
        Some("E0604"),
    );
}

#[test]
fn spirv_vector_copies() {
    let d = wasi::temp();
    d.grant(r#""Gpu""#);
    for (ty, error) in [
        ("v4f32", None),
        ("v4i32", None),
        ("v8f16", None),
        ("v8bf16", Some("E0604")),
    ] {
        d.source(&format!("kernel fn k(let x:Slice[{ty}]@gpu,inout o:MutSlice[{ty}]@gpu){{let i=gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();o[i]=x[i];}}"));
        d.run(&["build", "m.sx", "--no-cache", "--emit=spv"], "", error);
    }
}

#[test]
fn vector_alignment() {
    for (ty, op, lanes, align) in [
        ("bf16", "bf16x8", "8 x i16", 2),
        ("i32", "i32x4", "4 x i32", 4),
    ] {
        let p = ir(&format!(
            "fn f(let a:Slice[{ty}],inout b:MutSlice[{ty}]){{
            let v=simd_load_{op}(a,1usize); simd_store_{op}(inout b,1usize,v);
        }}"
        ));
        let ll = silex_codegen_mlir::emit_llvm_ir(&p, None).unwrap();
        let mlir = silex_codegen_mlir::emit_mlir(&p);
        let vector = format!("vector<{}>", lanes.replace(' ', ""));
        for instr in ["load", "store"] {
            let mut ops = mlir
                .lines()
                .filter(|l| l.contains(&format!("llvm.{instr} ")) && l.contains(&vector))
                .peekable();
            assert!(
                ops.peek().is_some()
                    && ops.all(|l| l.contains(&format!("alignment = {align} : i64"))),
                "{mlir}"
            );
            let mut lines = ll
                .lines()
                .filter(|l| l.contains(&format!("{instr} <{lanes}>")))
                .peekable();
            assert!(
                lines.peek().is_some() && lines.all(|l| l.contains(&format!("align {align}"))),
                "{ll}"
            );
        }
    }
}

#[test]
fn blocked_and_tail_parity() {
    let q4 = include_str!("../../../benchmarks/systems/q4_matmul.sx")
        .split_once('\n')
        .unwrap()
        .1;
    execute(
        &format!(
            r"{}
    {q4}
    fn main(sink root:RootCap)->i32 {{
        var a=[0i8;96]; var b=[0i8;528]; var w=[0u8;264];
        var scales=[0u16;11]; var c=[0i32;22]; var f=[0u32;22];
        for i in 0..96 {{ a[i]=(i as i8)-40i8; }}
        for i in 0..528 {{ b[i]=((i%109) as i8)-50i8; }}
        for i in 0..264 {{ w[i]=((i*71)%256) as u8; }}
        for j in 0..11 {{ scales[j]=0x3e80u16+(j as u16); }}
        for cols in 1..12 {{
            q8_matmul(a[..],b[..],inout c[..],2usize,cols,3usize);
            q4_matmul(a[..],w[..],scales[..],inout f[..],2usize,cols,3usize);
            for i in 0..2 {{
                for j in 0..cols {{
                    var q8sum=0i32; var q4sum=0i32;
                    for k in 0..48 {{
                        let x=a[i*48+k] as i32;
                        q8sum=q8sum+x*(b[j*48+k] as i32);
                        let byte=w[j*24+k/2];
                        let nibble=if k%2==0 {{byte&15u8}} else {{byte>>4u8}};
                        q4sum=q4sum+x*((nibble as i32)-8i32);
                    }}
                    if c[i*cols+j]!=q8sum {{return 1i32;}}
                    let expected=i32_to_f32(q4sum)*bf16_to_f32(bf16_from_bits(scales[j]));
                    if f[i*cols+j]!=f32_to_bits(expected) {{return 2i32;}}
                }}
            }}
        }}
        0i32
    }}",
            q8()
        ),
        false,
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn blocked_assembly() {
    let d = wasi::temp();
    d.grant("");
    d.source(q8());
    d.run(
        &["build", "m.sx", "--release", "--no-cache", "--emit=obj"],
        "",
        None,
    );
    let dump = Command::new("objdump")
        .current_dir(&d.0)
        .args(["-d", "m.o"])
        .output()
        .unwrap();
    assert!(dump.status.success(), "{dump:?}");
    let asm = String::from_utf8(dump.stdout).unwrap();
    // LLVM may inline the helper. Inspect the loop delimited by its back edge.
    let lines: Vec<_> = asm.lines().collect();
    for (end, line) in lines.iter().enumerate() {
        let Some((_, dest)) = line.split_once("b.ne") else {
            continue;
        };
        let Some(addr) = dest
            .split_whitespace()
            .next()
            .and_then(|s| s.strip_prefix("0x"))
        else {
            continue;
        };
        let Some(start) = lines[..end]
            .iter()
            .rposition(|l| l.trim_start().starts_with(&format!("{addr}:")))
        else {
            continue;
        };
        let body = &lines[start..end];
        if body.iter().filter(|l| l.contains("sdot")).count() >= 4 {
            for op in body.iter().filter_map(|l| l.split_whitespace().nth(2)) {
                assert!(
                    !matches!(
                        op,
                        "brk" | "udf" | "b" | "bl" | "cbz" | "cbnz" | "tbz" | "tbnz"
                    ) && !op.starts_with("b."),
                    "{body:?}"
                );
            }
            return;
        }
    }
    panic!("no four-column dot loop in {asm}");
}

// If the final add wrapped, this would silently read a valid window at zero.
#[test]
fn overflow_before_address() {
    execute(
        r"fn f(let s:Slice[i8],let base:usize,let n:usize)->i32
    requires n<=1152921504606846975usize && base<=s.len && n*16<=s.len-base {
        var z=simd_splat_i32x4(0i32);
        for k in 0..n {
            let x=simd_load_i8x16(s,base+k*16+18446744073709551615usize);
            z=simd_dot_acc_i8x16(x,x,z);
        }
        simd_hadd_i32x4(z)
    }
    fn main(sink root:RootCap)->i32 {
        let a=[0i8;17]; f(a[..],1usize,1usize)
    }",
        true,
    );
}
