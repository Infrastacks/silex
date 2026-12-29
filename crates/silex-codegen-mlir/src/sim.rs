//! Test-only CPU lowering. Kernels run in workgroup phases with byte-level race instrumentation.
use super::{ReleaseCodegenOptions, clang, llvm_ir};
use silex_ast::ParamMode;
use silex_ir::{IrProgram, Linkage, MemorySpace};
use silex_typeck::{
    TypedProgram,
    types::{CapPolicyId, Ty},
};
use std::fmt::Write;

pub(crate) const DECLS: &str = r"
declare void @silex_sim_constant(ptr,i64)
declare void @silex_sim_push(ptr,i64,i64)
declare void @silex_sim_pop(i64)
declare void @silex_sim_fail() noreturn
declare ptr @silex_sim_fixture(i64,i64,i64)
declare void @silex_sim_copy_to_gpu(i64,i64,i64,i64,i64)
declare void @silex_sim_copy_from_gpu(i64,i64,i64,i64,i64)
declare void @silex_sim_check(i64,i64,i64,i64)
declare i64 @silex_sim_launch(i64,i64)
declare void @silex_sim_run(ptr,i64,i64,i64)
declare i64 @silex_sim_shared(i64)
declare void @silex_sim_access(i64,i64,i64,i64)
declare void @silex_sim_barrier(i64)
declare float @silex_sim_shuffle(float,i32,i64)
";

pub(crate) fn launch(
    p: &TypedProgram,
    ir: &IrProgram,
    op: &silex_ir::IrInst,
    key: &str,
    _extend: bool,
) -> Result<String, String> {
    let silex_ir::IrInst::GpuLaunch {
        kernel,
        grid_x,
        block_x,
        args,
        confidential,
    } = op
    else {
        unreachable!()
    };
    let function = &ir.functions[*kernel];
    let mono = &p.mono_fns[*kernel - p.extern_fns.len()];
    let mut text =
        format!("%count{key} = call i64 @silex_sim_launch(i64 {grid_x}, i64 {block_x})\n");
    let mut values = args.iter();
    for id in &mono.params {
        let v = values.next().ok_or("missing kernel argument")?;
        match &mono.locals[id.0 as usize].ty.ty {
            Ty::Slice(t) | Ty::MutSlice(t) => {
                let len = values.next().ok_or("missing kernel length")?;
                let width = silex_ir::layout(p, t).map_err(|e| e.to_string())?.size;
                let secret = u8::from(*confidential);
                writeln!(
                    text,
                    "  call void @silex_sim_check(i64 {v}, i64 {len}, i64 {width}, i64 {secret})"
                )
                .unwrap();
            }
            _ => {}
        }
    }
    for (n, v) in args.iter().enumerate() {
        writeln!(text, "  store {} {v}, ptr @{}.arg{n}", v.ty, function.name).unwrap();
    }
    let bytes = shared_size(function);
    writeln!(
        text,
        "  call void @silex_sim_run(ptr @{}.invoke, i64 {grid_x}, i64 {block_x}, i64 {bytes})",
        function.name
    )
    .unwrap();
    Ok(text)
}

pub(super) fn shared_offset(f: &silex_ir::IrFunction, id: usize) -> u64 {
    let mut pos = 0u64;
    for slot in f.locals.iter().filter(|l| l.shared) {
        pos = pos.next_multiple_of(slot.align);
        if slot.ptr.id == id {
            return pos;
        }
        pos += slot.size;
    }
    pos
}
fn shared_size(f: &silex_ir::IrFunction) -> u64 {
    shared_offset(f, usize::MAX)
}

pub(super) fn adapter(text: &mut String, f: &silex_ir::IrFunction, extend: bool) {
    let name = &f.name;
    let mut body = String::new();
    let mut args = String::new();
    for (n, v) in f.params.iter().enumerate() {
        writeln!(text, "@{name}.arg{n} = internal global {} 0", v.ty).unwrap();
        writeln!(body, "  %a{n} = load {}, ptr @{name}.arg{n}", v.ty).unwrap();
        if f.pointers[n] {
            writeln!(body, "  %p{n} = inttoptr i64 %a{n} to ptr").unwrap();
            write!(args, ", ptr %p{n}").unwrap();
        } else {
            write!(args, ", {} %a{n}", llvm_ir::param(f, n, extend)).unwrap();
        }
    }
    writeln!(text,"define internal void @{name}.invoke(i64 %g,i64 %d,i64 %b,i64 %t) {{\n{body}  call void @{name}(i64 %g,i64 %d,i64 %b,i64 %t{args})\n  ret void\n}}").unwrap();
}

/// Lower the same checked program that supplies the kernel element widths.
pub fn test_object(
    proof: &silex_refine::RefinementProofs<'_>,
    module: usize,
    tests: &mut Vec<(String, String)>,
    budget: &mut silex_ir::DataBudget,
    diags: &mut silex_diag::DiagBag,
) -> Option<Vec<u8>> {
    let p = proof.program();
    let ir = silex_ir::lower_with_budget(p, Some(proof), diags, budget)?;
    compile(p, ir, module, tests)
        .map_err(|error| {
            diags.push(silex_diag::Diagnostic::error(
                silex_diag::ErrorCode::E0605_CODEGEN_ERROR,
                silex_diag::Span::dummy(),
                error,
            ));
        })
        .ok()
}

/// These names belong to the C test harness and its runtime.
pub fn reserved_test_symbol(name: &str) -> bool {
    name.starts_with("silex_sim_")
        || name.starts_with("silex_gpu_")
        || matches!(
            name,
            "main"
                | "free"
                | "calloc"
                | "memcpy"
                | "memset"
                | "memmove"
                | "_exit"
                | "fork"
                | "waitpid"
                | "printf"
                | "fflush"
                | "puts"
                | "exit"
                | "abort"
        )
}

fn compile(
    p: &TypedProgram,
    mut ir: IrProgram,
    module: usize,
    tests: &mut Vec<(String, String)>,
) -> Result<Vec<u8>, String> {
    if ir.functions.iter().any(|f| {
        f.blocks.iter().any(|b| {
            b.insts.iter().any(|i| {
                matches!(
                    i.kind,
                    silex_ir::IrInst::TeeSmpRun { .. }
                        | silex_ir::IrInst::ParForChunks { .. }
                        | silex_ir::IrInst::ThreadSpawn { .. }
                )
            })
        })
    }) {
        return Err(
            "E0604_UNSUPPORTED_TARGET: --gpu=sim does not support parallel host threads".into(),
        );
    }
    if p.root_generics
        .iter()
        .any(|name| name.starts_with("sim_test_"))
    {
        return Err("sim_test_ cannot be generic".into());
    }
    for (i, f) in ir.functions.iter_mut().enumerate() {
        if f.linkage == Linkage::GpuKernel {
            let mut name = format!("sim.{module}.{i}.{}__{}", p.module_path.join("_"), f.name);
            // The numeric module and function IDs remain unique after sanitization.
            name = name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '.', "_");
            f.name = name;
        } else if f.name.starts_with("silex_sim_")
            || f.name.starts_with("silex_gpu_")
            || f.linkage == Linkage::ExportC && reserved_test_symbol(&f.name)
        {
            return Err("reserved simulator symbol".into());
        }
    }
    let mut ll = llvm_ir::emit(&ir, None, Some(p), crate::CpuProfile::Baseline, None, false)?;
    for (i, f) in p.mono_fns.iter().enumerate() {
        if f.origin_fn < p.root_first_fn || !f.name.starts_with("sim_test_") || f.is_kernel {
            continue;
        }
        let target = &ir.functions[p.extern_fns.len() + i];
        if target.linkage != Linkage::InternalFast
            || f.refinement.is_some()
            || f.ret.ty != Ty::Unit
            || !f.type_args.is_empty()
        {
            return Err("sim_test_ requires an internal unit function".into());
        }
        let symbol = format!("silex_sim_test_{module}_{i}");
        writeln!(ll, "define void @{symbol}() {{").unwrap();
        let mut args = vec![];
        for id in &f.params {
            let l = &f.locals[id.0 as usize];
            if l.refinement.is_some() {
                return Err("sim_test_ cannot supply refined parameters".into());
            }
            match &l.ty.ty {
                Ty::Cap(k)
                    if l.ty.space == silex_ast::MemorySpace::Host
                        && l.param_mode == Some(ParamMode::Let)
                        && matches!(*k, CapPolicyId::GPU | CapPolicyId::GPU_CONFIDENTIAL)
                        && p.policy.capabilities.contains(p.policies.resolve(*k)) => {}
                Ty::Slice(t) | Ty::MutSlice(t) => {
                    let mode = if matches!(l.ty.ty, Ty::Slice(_)) {
                        ParamMode::Let
                    } else {
                        ParamMode::Inout
                    };
                    if l.param_mode != Some(mode) {
                        return Err("sim_test_ requires let Slice or inout MutSlice".into());
                    }
                    let space = MemorySpace::from(l.ty.space);
                    let gpu = space == MemorySpace::Gpu;
                    if space == MemorySpace::DmaShared
                        || gpu && !l.name.starts_with("secret_") && !l.name.starts_with("public_")
                    {
                        return Err("GPU test parameters require public_ or secret_ prefix".into());
                    }
                    let secret =
                        space == MemorySpace::Enclave || gpu && l.name.starts_with("secret_");
                    let width = silex_ir::layout(p, t).map_err(|e| e.to_string())?.size;
                    if !matches!(**t, Ty::Prim(_)) || width == 0 {
                        return Err("expected scalar fixture elements".into());
                    }
                    let n = id.0;
                    writeln!(
                        ll,
                        "  %buf{n} = call ptr @silex_sim_fixture(i64 {}, i64 {}, i64 {})",
                        8 * width,
                        u8::from(gpu),
                        u8::from(secret)
                    )
                    .unwrap();
                    args.push(format!("ptr %buf{n}, i64 8"));
                }
                _ => {
                    return Err(
                        "sim_test_ expects slices and manifest-approved GPU capabilities".into(),
                    );
                }
            }
        }
        writeln!(
            ll,
            "  call fastcc void @{}({})\n  ret void\n}}",
            target.name,
            args.join(", ")
        )
        .unwrap();
        tests.push((f.name.clone(), symbol));
    }
    clang(&ll, &ReleaseCodegenOptions::default(), false).map_err(|e| e.to_string())
}
