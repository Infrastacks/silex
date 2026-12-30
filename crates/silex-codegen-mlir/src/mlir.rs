//! Textual SSA projection. Addresses remain words until an LLVM memory operation.
use super::llvm_ir::{PV_REGS, PVALIDATE, TD_REGS, TDCALL, VM_REGS, VMGEXIT};
use silex_ir::{Edge, IrInst as Op, IrProgram, IrTerminator as Term, Linkage, Value};
use std::fmt::Write;

fn tdcall(
    text: &mut String,
    key: &str,
    result: Value,
    [leaf, c, d, r8, r9, addr, len]: [Value; 7],
) {
    let t = format!("%td{key}");
    let regs = "!llvm.struct<(i64, i64, i64, i64, i64, i64, i64)>";
    writeln!(
        text,
        "    {t}err = arith.constant -1 : i64
    {t}zero = arith.constant 0 : i64
    {t}six = arith.constant 6 : i64
    {t}short = arith.cmpi ult, {len}, {t}six : i64
    {result} = scf.if {t}short -> (i64) {{
      scf.yield {t}err : i64
    }} else {{"
    )
    .unwrap();
    for n in [1, 3, 4, 6] {
        writeln!(
            text,
            "      {t}n{n} = arith.constant {n} : i64
      {t}is{n} = arith.cmpi eq, {leaf}, {t}n{n} : i64"
        )
        .unwrap();
    }
    writeln!(text,r#"      {t}a = arith.ori {t}is1, {t}is3 : i1
      {t}b = arith.ori {t}is4, {t}is6 : i1
      {t}allowed = arith.ori {t}a, {t}b : i1
      {t}status, {t}values = scf.if {t}allowed -> (i64, {regs}) {{
        {t}regs = llvm.inline_asm has_side_effects "{TDCALL}", "{TD_REGS}" {leaf}, {c}, {d}, {r8}, {r9}, {t}zero, {t}zero : (i64, i64, i64, i64, i64, i64, i64) -> {regs}
        {t}rax = llvm.extractvalue {t}regs[0] : {regs}
        scf.yield {t}rax, {t}regs : i64, {regs}
      }} else {{
        {t}empty = llvm.mlir.zero : {regs}
        scf.yield {t}err, {t}empty : i64, {regs}
      }}
      {t}ok = arith.cmpi eq, {t}status, {t}zero : i64
      {t}base = llvm.inttoptr {addr} : i64 to !llvm.ptr"#).unwrap();
    for n in 0..6 {
        writeln!(
            text,
            "      {t}reg{n} = llvm.extractvalue {t}values[{}] : {regs}
      {t}val{n} = arith.select {t}ok, {t}reg{n}, {t}zero : i64
      {t}ptr{n} = llvm.getelementptr {t}base[{n}] : (!llvm.ptr) -> !llvm.ptr, i64
      llvm.store {t}val{n}, {t}ptr{n} : i64, !llvm.ptr",
            n + 1
        )
        .unwrap();
    }
    writeln!(
        text,
        "      scf.yield {t}status : i64
    }}"
    )
    .unwrap();
}

fn mlty(t: silex_ir::IrType) -> String {
    use silex_ir::IrType::{F32, F64};
    match t {
        F32 => "f32".into(),
        F64 => "f64".into(),
        v if v.vector() => format!(
            "vector<{}x{}>",
            v.bytes() / v.element().bytes(),
            mlty(v.element())
        ),
        _ => t.to_string(),
    }
}
fn list(values: &[Value], render: impl Fn(&Value) -> String) -> String {
    values.iter().map(render).collect::<Vec<_>>().join(", ")
}
fn edge((id, values): &Edge) -> String {
    if values.is_empty() {
        format!("^bb{id}")
    } else {
        format!(
            "^bb{id}({} : {})",
            list(values, ToString::to_string),
            list(values, |v| mlty(v.ty))
        )
    }
}
fn predicate(text: &mut String, key: &str, v: Value) -> String {
    writeln!(text,"    %zero{key} = arith.constant 0 : {0}\n    %test{key} = arith.cmpi ne, {v}, %zero{key} : {0}",v.ty).unwrap();
    format!("%test{key}")
}
fn address(text: &mut String, key: &str, v: Value, offset: i32, ty: &str) -> String {
    let name = format!("%ptr{key}");
    writeln!(text, "    {name} = llvm.inttoptr {v} : {} to {ty}", v.ty).unwrap();
    if offset == 0 {
        return name;
    }
    writeln!(
        text,
        "    {name}o = llvm.getelementptr {name}[{offset}] : ({ty}) -> {ty}, i8"
    )
    .unwrap();
    format!("{name}o")
}
fn arithmetic(op: &str) -> &str {
    match op {
        "fadd" => "addf",
        "fsub" => "subf",
        "fmul" => "mulf",
        "fdiv" => "divf",
        "add" => "addi",
        "sub" => "subi",
        "mul" => "muli",
        "and" => "andi",
        "or" => "ori",
        "xor" => "xori",
        "udiv" => "divui",
        "sdiv" => "divsi",
        "urem" => "remui",
        "srem" => "remsi",
        "shl" => "shli",
        "ashr" => "shrsi",
        "lshr" => "shrui",
        _ => unreachable!(),
    }
}
pub fn emit_mlir(ir: &IrProgram) -> String {
    emit_mlir_with_mode(ir, false)
}
pub fn emit_mlir_with_mode(ir: &IrProgram, freestanding: bool) -> String {
    // Preserve the text API's empty result for invalid or unsupported IR.
    try_emit_mlir_with_mode(ir, freestanding).unwrap_or_default()
}

pub fn try_emit_mlir(ir: &IrProgram) -> Result<String, String> {
    try_emit_mlir_with_mode(ir, false)
}

pub fn try_emit_mlir_with_mode(ir: &IrProgram, freestanding: bool) -> Result<String, String> {
    let target = ir.target_layout.triple;
    silex_ir::verify_ir(ir).map_err(|errors| errors.join("\n"))?;
    let gpu = ir.functions.iter().any(|f| f.linkage == Linkage::GpuKernel);
    let mut text = String::from(if gpu {
        "module attributes {gpu.container_module} {\n  gpu.module @silex_kernels {\n"
    } else {
        "module {\n"
    });
    let word = ir.word();
    if let Some(layout) = super::data_layout(target) {
        let target = super::llvm_triple(target);
        let gpu_attr = if gpu { "gpu.container_module, " } else { "" };
        text = format!(
            "module attributes {{{gpu_attr}llvm.target_triple = \"{target}\", llvm.data_layout = \"{layout}\"}} {{\n"
        );
        if gpu {
            text.push_str("  gpu.module @silex_kernels {\n");
        }
    }
    let mut inside = gpu;
    let mut globals = String::new();
    if super::native_verify::uses_tdx_get_quote(ir) {
        globals.push_str("  llvm.mlir.global external @__silex_tdx_get_quote() {dso_local} : i8\n");
    }
    if super::native_verify::uses_tdx_report(ir) {
        globals.push_str("  llvm.mlir.global external @__silex_tdx_report() {dso_local} : i8\n");
    }
    if super::native_verify::uses_smp(ir) {
        if !freestanding {
            return Err("E0604_UNSUPPORTED_TARGET: SMP requires freestanding release".into());
        }
        globals.push_str("  llvm.mlir.global external @__silex_smp_state() {alignment = 4096 : i64, dso_local} : !llvm.array<4096 x i8>\n");
    }
    let extended = ir
        .functions
        .iter()
        .any(super::native_verify::extended_request);
    let secrets = super::native_verify::uses_snp_secrets(ir);
    if secrets {
        globals.push_str(
            "  llvm.mlir.global external @__silex_snp_secrets() {alignment = 4096 : i64, dso_local} : !llvm.array<4096 x i8>\n",
        );
    }
    if super::native_verify::uses_snp_guest_req(ir) {
        globals.push_str(
            "  llvm.mlir.global external @__silex_snp_guest_req() {alignment = 4096 : i64, dso_local} : !llvm.array<4096 x i8>\n",
        );
    }
    if super::native_verify::uses_ghcb(ir) {
        globals.push_str(
            "  llvm.mlir.global external @__silex_snp_ghcb() {alignment = 4096 : i64, dso_local} : !llvm.array<4096 x i8>\n",
        );
    }
    let mut shims = std::collections::BTreeSet::new();
    let mut functions: Vec<_> = ir.functions.iter().enumerate().collect();
    functions.sort_by_key(|(_, f)| f.linkage != Linkage::GpuKernel);
    for (index, bytes) in ir.rodata.iter().enumerate() {
        let symbol = format!("@sx.str.{index}");
        write!(globals, "  llvm.mlir.global private constant {symbol}(\"").unwrap();
        for byte in bytes {
            write!(globals, "\\{byte:02X}").unwrap();
        }
        writeln!(
            globals,
            "\") {{alignment = {} : i64}}",
            ir.data_alignment(index)
        )
        .unwrap();
    }
    let sizes = super::gpu::workgroup_sizes(ir);
    for (index, fun) in functions {
        let kernel = fun.linkage == Linkage::GpuKernel;
        if inside && !kernel {
            text.push_str("  }\n");
            inside = false;
        }
        let addresses = kernel.then(|| fun.kernel_addresses());
        let shared = fun.shared_addresses();
        let ptr = |a: Value| {
            if shared.contains(&a.id) {
                return "!llvm.ptr<3>";
            }
            if addresses.as_ref().is_some_and(|ids| ids[&a.id]) {
                "!llvm.ptr<1>"
            } else {
                "!llvm.ptr"
            }
        };
        let visibility = if matches!(fun.linkage, Linkage::ExportC | Linkage::Entry) {
            ""
        } else {
            "private "
        };
        let params = list(&fun.params, |v| {
            format!(
                "{v}: {} {{silex.space = \"{}\"}}",
                mlty(v.ty),
                v.space.name()
            )
        });
        let ret = fun
            .ret
            .map_or(String::new(), |t| format!(" -> {}", mlty(t)));
        // FuncToLLVM forwards passthrough attributes to llvm.func.
        let probe = if target == "riscv32imac-unknown-none-elf" {
            r#", passthrough = [["target-features", "+m,+a,+c"], "nounwind"]"#
        } else if target == "x86_64-unknown-none-elf" && fun.linkage != Linkage::ExternC {
            r#", passthrough = ["noredzone", "nounwind"]"#
        } else if !ir.target_layout.is_bare_metal()
            && !ir.target_layout.is_wasm()
            && fun.stack_probe
            && fun.linkage != Linkage::ExternC
        {
            r#", passthrough = [["probe-stack", "inline-asm"], "nounwind"]"#
        } else {
            ""
        };
        if kernel {
            write!(
                text,
                "  gpu.func @{}({})",
                fun.name,
                list(&fun.params, |v| format!("{v}: {}", mlty(v.ty)))
            )
            .unwrap();
            if !shared.is_empty() {
                let vars = fun
                    .locals
                    .iter()
                    .filter(|l| l.shared)
                    .map(|l| {
                        format!(
                            "{}buf : memref<{}xi8, #gpu.address_space<workgroup>> {{llvm.align = {} : i64}}",
                            l.ptr, l.size, l.align
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(text, " workgroup({vars})").unwrap();
            }
            text.push_str(" kernel");
        } else {
            write!(
            text,
            "  func.func {visibility}@{}({params}){ret} attributes {{silex.linkage = \"{:?}\"{probe}}}",
            fun.name, fun.linkage
        )
        .unwrap();
        }
        if fun.linkage == Linkage::ExternC {
            text.push('\n');
            continue;
        }
        text.push_str(" {\n");
        if kernel {
            let sizes = sizes.get(&index).filter(|set| !set.contains(&0));
            let limit = sizes.and_then(|set| set.last()).copied().unwrap_or(1024);
            let cmp = if sizes.is_some_and(|set| set.len() == 1) {
                "eq"
            } else {
                "ule"
            };
            let shuffle = fun
                .blocks
                .iter()
                .flat_map(|b| &b.insts)
                .any(|i| matches!(i.kind, Op::GpuWarpShuffleXor(..)));
            launch_guard(&mut text, cmp, limit, shuffle);
        }
        // Retain the format gate even when the only caller is folded away.
        if extended
            && (fun.linkage == Linkage::Entry || super::native_verify::extended_request(fun))
        {
            writeln!(
                text,
                r#"    %ext_anchor = llvm.mlir.addressof @__silex_snp_guest_req : !llvm.ptr
    llvm.inline_asm has_side_effects "", "r" %ext_anchor : (!llvm.ptr) -> ()"#
            )
            .unwrap();
        }
        // Keep the relocation outside any conditional GetQuote block.
        if fun
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.kind, Op::TeeTdxGetQuote(..)))
        {
            writeln!(
                text,
                r#"    %quote_anchor = llvm.mlir.addressof @__silex_tdx_get_quote : !llvm.ptr
    llvm.inline_asm has_side_effects "", "r" %quote_anchor : (!llvm.ptr) -> ()"#
            )
            .unwrap();
        }
        for (bid, b) in fun.blocks.iter().enumerate() {
            for (n, i) in b.insts.iter().enumerate() {
                if matches!(i.kind, Op::TeeTdxGetReport(..)) {
                    for (slot, size) in [("r", 2032), ("d", 112)] {
                        writeln!(text,"    %rep{bid}_{n}{slot}size = arith.constant {size} : i64\n    %rep{bid}_{n}{slot}slot = llvm.alloca %rep{bid}_{n}{slot}size x i8 {{alignment = 16 : i64}} : (i64) -> !llvm.ptr").unwrap();
                    }
                }
                if matches!(i.kind, Op::TeeTdcallRtmrExtend(..)) {
                    writeln!(text,"    %rt{bid}_{n}size = arith.constant 112 : i64\n    %rt{bid}_{n}slot = llvm.alloca %rt{bid}_{n}size x i8 {{alignment = 16 : i64}} : (i64) -> !llvm.ptr\n    %rt{bid}_{n}init = arith.constant 0 : i8\n    llvm.store volatile %rt{bid}_{n}init, %rt{bid}_{n}slot : i8, !llvm.ptr").unwrap();
                }
            }
        }
        for slot in &fun.locals {
            let v = slot.ptr;
            if slot.shared {
                writeln!(text,"    {v}base = memref.extract_aligned_pointer_as_index {v}buf : memref<{}xi8, #gpu.address_space<workgroup>> -> index\n    {v} = arith.index_cast {v}base : index to i64",slot.size).unwrap();
                continue;
            }
            writeln!(text,"    {v}n = arith.constant {} : {word}\n    {v}p = llvm.alloca {v}n x i8 {{alignment = {} : i64, silex.space = \"{}\"}} : ({word}) -> !llvm.ptr\n    {v} = llvm.ptrtoint {v}p : !llvm.ptr to {word}",slot.size,slot.align,v.space.name()).unwrap();
        }
        let clear_tiles = |text: &mut String, key: &str, exit: bool| {
            if shared.is_empty() {
                return;
            }
            if exit {
                text.push_str("    gpu.barrier\n");
            }
            writeln!(text,"    %tid{key} = gpu.thread_id x\n    %step{key} = gpu.block_dim x\n    %byte{key} = arith.constant 0 : i8").unwrap();
            for slot in fun.locals.iter().filter(|l| l.shared) {
                let k = format!("{key}_{}", slot.ptr.id);
                let volatile = if exit { " volatile" } else { "" };
                writeln!(text,"    %end{k} = arith.constant {} : index\n    scf.for %i{k} = %tid{key} to %end{k} step %step{key} {{\n      %off{k} = arith.index_cast %i{k} : index to i64\n      %addr{k} = arith.addi {}, %off{k} : i64\n      %p{k} = llvm.inttoptr %addr{k} : i64 to !llvm.ptr<3>\n      llvm.store{volatile} %byte{key}, %p{k} : i8, !llvm.ptr<3>\n    }}",slot.size,slot.ptr).unwrap();
            }
            text.push_str("    gpu.barrier\n");
        };
        clear_tiles(&mut text, "entry", false);
        if secrets && (fun.linkage == Linkage::Entry || super::native_verify::takes_vmpck(fun)) {
            text.push_str(
                r#"    %secrets = llvm.mlir.addressof @__silex_snp_secrets : !llvm.ptr
    llvm.inline_asm has_side_effects "", "r" %secrets : (!llvm.ptr) -> ()
"#,
            );
        }
        for (id, block) in fun.blocks.iter().enumerate() {
            if id > 0 {
                write!(text, "  ^bb{id}").unwrap();
                if !block.params.is_empty() {
                    write!(
                        text,
                        "({})",
                        list(&block.params, |v| format!("{v}: {}", mlty(v.ty)))
                    )
                    .unwrap();
                }
                text.push_str(":\n");
            }
            for (ordinal, inst) in block.insts.iter().enumerate() {
                let key = format!("{id}_{ordinal}");
                let tmp = format!("%t{key}");
                let out = inst
                    .outputs
                    .first()
                    .map_or(String::new(), |v| format!("{v} = "));
                let ty = || inst.outputs[0].ty;
                let line = match &inst.kind {
                    Op::GpuMmaStep(a, b, c) => {
                        format!("\"llvm.intr.fma\"({a}, {b}, {c}) : (f32, f32, f32) -> f32")
                    }
                    Op::GpuBarrier => "gpu.barrier".into(),
                    Op::GpuWarpShuffleXor(x, y) => {
                        writeln!(text,"    {tmp}width = arith.constant 32 : i32\n    {tmp}val, {tmp}ok = gpu.shuffle xor {x}, {y}, {tmp}width : f32").unwrap();
                        format!("arith.select {tmp}ok, {tmp}val, {x} : f32")
                    }
                    Op::GpuThreadIdX | Op::GpuBlockIdX | Op::GpuGridDimX | Op::GpuBlockDimX => {
                        let op = match inst.kind {
                            Op::GpuThreadIdX => "thread_id",
                            Op::GpuBlockIdX => "block_id",
                            Op::GpuGridDimX => "grid_dim",
                            _ => "block_dim",
                        };
                        writeln!(text, "    {tmp} = gpu.{op} x").unwrap();
                        format!("arith.index_castui {tmp} : index to {word}")
                    }
                    Op::GpuLaunch {
                        kernel,
                        grid_x,
                        block_x,
                        args,
                        ..
                    } => {
                        writeln!(text,"    {tmp}g = arith.index_castui {grid_x} : {word} to index\n    {tmp}b = arith.index_castui {block_x} : {word} to index\n    {tmp}u = arith.constant 1 : index").unwrap();
                        let args = if args.is_empty() {
                            String::new()
                        } else {
                            format!(" args({})", list(args, |v| format!("{v} : {}", v.ty)))
                        };
                        format!(
                            "gpu.launch_func @silex_kernels::@{} blocks in ({tmp}g, {tmp}u, {tmp}u) threads in ({tmp}b, {tmp}u, {tmp}u){args}",
                            ir.functions[*kernel].name
                        )
                    }
                    Op::GpuCopyFrom {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        dst_len,
                        confidential,
                    }
                    | Op::GpuCopyTo {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        dst_len,
                        confidential,
                    } => {
                        let (dir, src, dst) = if matches!(inst.kind, Op::GpuCopyTo { .. }) {
                            ("h2d", "memref<?xi8>", "memref<?xi8, 1>")
                        } else {
                            ("d2h", "memref<?xi8, 1>", "memref<?xi8>")
                        };
                        for (suffix, p, n, t) in
                            [("s", src_ptr, src_len, src), ("d", dst_ptr, dst_len, dst)]
                        {
                            writeln!(text,"    {tmp}{suffix} = builtin.unrealized_conversion_cast {p}, {n} : {word}, {word} to {t}").unwrap();
                        }
                        format!(
                            "gpu.memcpy {tmp}d, {tmp}s : {dst}, {src} {{silex.direction = \"{dir}\", silex.confidential = {confidential}}}"
                        )
                    }
                    Op::DmaAtomicLoad(a, order) => format!(
                        "llvm.load volatile {} atomic {} {{alignment = {} : i64}} : !llvm.ptr -> {}",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        super::llvm_ir::atomic_order(*order),
                        ty().bits() / 8,
                        ty()
                    ),
                    Op::DmaAtomicStore(a, v, order) => format!(
                        "llvm.store volatile {v}, {} atomic {} {{alignment = {} : i64}} : {}, !llvm.ptr",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        super::llvm_ir::atomic_order(*order),
                        v.ty.bits() / 8,
                        v.ty
                    ),
                    Op::AtomicLoad(a, order) => format!(
                        "llvm.load {} atomic {} {{alignment = {} : i64}} : !llvm.ptr -> {}",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        super::llvm_ir::atomic_order(*order),
                        ty().bits() / 8,
                        ty()
                    ),
                    Op::AtomicStore(a, v, order) => format!(
                        "llvm.store {v}, {} atomic {} {{alignment = {} : i64}} : {}, !llvm.ptr",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        super::llvm_ir::atomic_order(*order),
                        v.ty.bits() / 8,
                        v.ty
                    ),
                    Op::DmaAtomicFetchAdd(a, v, order) => format!(
                        "llvm.atomicrmw volatile add {}, {v} {} {{alignment = {} : i64}} : !llvm.ptr, {}",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        super::llvm_ir::atomic_order(*order),
                        v.ty.bits() / 8,
                        v.ty
                    ),
                    Op::DmaAtomicCas(a, x, y, success, failure) => {
                        let addr = address(&mut text, &key, *a, 0, "!llvm.ptr");
                        writeln!(
                            text,
                            "    {tmp}pair = llvm.cmpxchg volatile {addr}, {x}, {y} {} {} {{alignment = {} : i64}} : !llvm.ptr, {}",
                            super::llvm_ir::atomic_order(*success),
                            super::llvm_ir::atomic_order(*failure),
                            x.ty.bits() / 8,
                            x.ty
                        )
                        .unwrap();
                        format!(
                            "llvm.extractvalue {tmp}pair[0] : !llvm.struct<({}, i1)>",
                            x.ty
                        )
                    }
                    Op::AtomicFetchAdd(a, v, order) => format!(
                        "llvm.atomicrmw add {}, {v} {} : !llvm.ptr, {}",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        super::llvm_ir::atomic_order(*order),
                        v.ty
                    ),
                    Op::AtomicCas(a, x, y, success, failure) => {
                        let addr = address(&mut text, &key, *a, 0, "!llvm.ptr");
                        writeln!(
                            text,
                            "    {tmp}pair = llvm.cmpxchg {addr}, {x}, {y} {} {} : !llvm.ptr, {}",
                            super::llvm_ir::atomic_order(*success),
                            super::llvm_ir::atomic_order(*failure),
                            x.ty
                        )
                        .unwrap();
                        format!(
                            "llvm.extractvalue {tmp}pair[0] : !llvm.struct<({}, i1)>",
                            x.ty
                        )
                    }
                    Op::WasiClockTimeGet(..)
                    | Op::WasiRandomGet(..)
                    | Op::WasiFdRead(..)
                    | Op::WasiFdWrite(..)
                    | Op::WasiPathOpenRo(..)
                    | Op::WasiPathOpenCreate(..)
                    | Op::WasiFdReadHandle(..)
                    | Op::WasiFdWriteHandle(..)
                    | Op::WasiFdClose(..) => {
                        return Err("unsupported WASI instruction in MLIR".into());
                    }
                    Op::TeeTdxMmioRead { .. }
                    | Op::TeeSnpMmioRead { .. }
                    | Op::TeeTdxMmioWrite { .. }
                    | Op::TeeSnpMmioWrite { .. }
                    | Op::TeeVmgexit(..)
                    | Op::TeePvalidate(..)
                    | Op::TeeTdcall(..)
                    | Op::TeeSnpTakeVmpck(..)
                    | Op::TeeSnpExtendedGuestRequest(..)
                    | Op::TeeSnpGuestRequest(..)
                    | Op::TeeTdxGetQuote(..)
                    | Op::TeeTdxGetReport(..)
                    | Op::TeeTdcallRtmrExtend(..)
                        if gpu || !freestanding || target != "x86_64-unknown-none-elf" =>
                    {
                        return Err("E0604_UNSUPPORTED_TARGET: TEE operations require freestanding x86_64-unknown-none-elf LLVM".into());
                    }
                    Op::TeeSnpMmioWrite {
                        width,
                        args: [addr, v, ptr, len],
                    } => {
                        snp_mmio(
                            &mut text,
                            &key,
                            inst.outputs[0],
                            *width,
                            [*addr, *ptr, *len],
                            Some(*v),
                        );
                        continue;
                    }
                    Op::TeeSnpMmioRead { width, args } => {
                        snp_mmio(&mut text, &key, inst.outputs[0], *width, *args, None);
                        continue;
                    }
                    Op::TeeTdxMmioWrite {
                        width,
                        args: [addr, v, ptr, len],
                    } => {
                        tdx_mmio(
                            &mut text,
                            &key,
                            inst.outputs[0],
                            *width,
                            [*addr, *ptr, *len],
                            Some(*v),
                        );
                        continue;
                    }
                    Op::TeeTdxMmioRead { width, args } => {
                        tdx_mmio(&mut text, &key, inst.outputs[0], *width, *args, None);
                        continue;
                    }
                    Op::TeeVmgexit(a) => format!(
                        r#"llvm.inline_asm has_side_effects "{VMGEXIT}", "{VM_REGS}" {a} : (i64) -> i64"#
                    ),
                    Op::TeePvalidate(a, b, c) => {
                        writeln!(text,r#"    {tmp} = llvm.inline_asm has_side_effects "{PVALIDATE}", "{PV_REGS}" {a}, {b}, {c} : (i64, i8, i8) -> i64"#).unwrap();
                        format!("arith.trunci {tmp} : i64 to i32")
                    }
                    Op::TeeSnpTakeVmpck(args) => {
                        snp_take_vmpck(&mut text, &key, inst.outputs[0], *args);
                        continue;
                    }
                    Op::TeeSnpExtendedGuestRequest(
                        [dma, size, req, resp, cert, count, out, len],
                    ) => {
                        snp_guest_request(
                            &mut text,
                            &key,
                            inst.outputs[0],
                            [*dma, *size, *req, *resp, *out, *len],
                            Some((*cert, *count)),
                        );
                        continue;
                    }
                    Op::TeeSnpGuestRequest(args) => {
                        snp_guest_request(&mut text, &key, inst.outputs[0], *args, None);
                        continue;
                    }
                    Op::TeeTdxGetQuote(args) => {
                        tdx_get_quote(&mut text, &key, inst.outputs[0], *args);
                        continue;
                    }
                    Op::TeeTdxGetReport(args) => {
                        tdx_get_report(&mut text, &key, inst.outputs[0], *args);
                        continue;
                    }
                    Op::TeeTdcallRtmrExtend(args) => {
                        rtmr_extend(&mut text, &key, inst.outputs[0], *args);
                        continue;
                    }
                    Op::TeeTdcall(args) => {
                        tdcall(&mut text, &key, inst.outputs[0], *args);
                        continue;
                    }
                    Op::PioIn(..) | Op::PioOut(..)
                        if !freestanding || !target.starts_with("x86_64-") =>
                    {
                        return Err(
                            "E0604_UNSUPPORTED_TARGET: port I/O requires freestanding x86_64"
                                .into(),
                        );
                    }
                    Op::PioIn(p) => {
                        let (asm, constraints) =
                            super::llvm_ir::port_template(ty().bits().into(), false)?;
                        format!(
                            r#"llvm.inline_asm has_side_effects "{asm}", "{constraints}" {p} : (i16) -> {}"#,
                            ty()
                        )
                    }
                    Op::PioOut(p, v) => {
                        let (asm, constraints) =
                            super::llvm_ir::port_template(v.ty.bits().into(), true)?;
                        format!(
                            r#"llvm.inline_asm has_side_effects "{asm}", "{constraints}" {v}, {p} : ({}, i16) -> ()"#,
                            v.ty
                        )
                    }
                    Op::MmioRead(a) => format!(
                        "llvm.load volatile {} {{alignment = {} : i64}} : !llvm.ptr -> {}",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        ty().bits() / 8,
                        ty()
                    ),
                    Op::MmioWrite(a, v) => format!(
                        "llvm.store volatile {v}, {} {{alignment = {} : i64}} : {}, !llvm.ptr",
                        address(&mut text, &key, *a, 0, "!llvm.ptr"),
                        v.ty.bits() / 8,
                        v.ty
                    ),
                    Op::MmioFence => format!(
                        "llvm.inline_asm has_side_effects \"{}\", \"~{{memory}}\" : () -> ()",
                        if target.starts_with("riscv32") {
                            "fence iorw, iorw"
                        } else if target.starts_with("thumb") || target.starts_with("aarch64") {
                            "dsb sy"
                        } else {
                            "mfence"
                        }
                    ),
                    Op::MmioWidths(x) | Op::Const(x) => {
                        let bits = ty().bits();
                        let n = (x << (64 - bits)) >> (64 - bits);
                        format!("arith.constant {n} : {}", ty())
                    }
                    Op::CtEq(a, b) => {
                        format!("func.call @__silex_ct_eq_u64({a}, {b}) : (i64, i64) -> i8")
                    }
                    Op::CtSelect(c, a, b) => format!(
                        "func.call @__silex_ct_select_u64({c}, {a}, {b}) : (i8, i64, i64) -> i64"
                    ),
                    Op::CtEqBytes(a, n, b, m) => format!(
                        "func.call @__silex_ct_eq_bytes({a}, {n}, {b}, {m}) : ({word}, {word}, {word}, {word}) -> i8"
                    ),
                    Op::Bytes(index) => {
                        let symbol = format!("@sx.str.{index}");
                        writeln!(text, "    {tmp} = llvm.mlir.addressof {symbol} : !llvm.ptr")
                            .unwrap();
                        format!("llvm.ptrtoint {tmp} : !llvm.ptr to {word}")
                    }
                    Op::Binary(Op::SIMD_DOT_ACC_I8X16, x, y) => {
                        for (name, v) in [("a", x), ("b", y)] {
                            writeln!(text,"    {tmp}{name} = arith.extsi {v} : vector<16xi8> to vector<16xi32>").unwrap();
                        }
                        writeln!(
                            text,
                            "    {tmp}p = arith.muli {tmp}a, {tmp}b : vector<16xi32>"
                        )
                        .unwrap();
                        for r in 0..4 {
                            writeln!(text,"    {tmp}r{r} = vector.shuffle {tmp}p, {tmp}p [{r}, {}, {}, {}] : vector<16xi32>, vector<16xi32>",r+4,r+8,r+12).unwrap();
                        }
                        writeln!(text,"    {tmp}lo = arith.addi {tmp}r0, {tmp}r1 : vector<4xi32>\n    {tmp}hi = arith.addi {tmp}r2, {tmp}r3 : vector<4xi32>").unwrap();
                        format!("arith.addi {tmp}lo, {tmp}hi : vector<4xi32>")
                    }
                    Op::Binary(_, x, y) if inst.kind.window_width().is_some() => {
                        format!("arith.subi {x}, {y} : {}", mlty(x.ty))
                    }
                    Op::Binary(op, x, y) => {
                        format!("arith.{} {x}, {y} : {}", arithmetic(op), mlty(x.ty))
                    }
                    Op::Compare(op, x, y) => {
                        writeln!(
                            text,
                            "    {tmp} = arith.cmp{} {op}, {x}, {y} : {}",
                            if x.ty.float() { "f" } else { "i" },
                            mlty(x.ty)
                        )
                        .unwrap();
                        format!("arith.extui {tmp} : i1 to i8")
                    }
                    Op::Checked(op, x, y) => {
                        let width = x.ty;
                        let wide = format!("i{}", width.bits() * 2);
                        let ext = if op.starts_with('s') {
                            "extsi"
                        } else {
                            "extui"
                        };
                        let operation = arithmetic(&op[1..]);
                        let value = inst.outputs[0];
                        let flag = inst.outputs[1];
                        writeln!(text,"    {tmp}a = arith.{ext} {x} : {width} to {wide}\n    {tmp}b = arith.{ext} {y} : {width} to {wide}\n    {tmp} = arith.{operation} {tmp}a, {tmp}b : {wide}\n    {value} = arith.trunci {tmp} : {wide} to {width}\n    {tmp}c = arith.{ext} {value} : {width} to {wide}\n    {tmp}d = arith.cmpi ne, {tmp}, {tmp}c : {wide}\n    {flag} = arith.extui {tmp}d : i1 to i8").unwrap();
                        continue;
                    }
                    Op::Cast(Op::SIMD_BF16X8_TO_F32X8, x) => {
                        writeln!(
                            text,
                            "    {tmp}z = arith.extui {x} : vector<8xi16> to vector<8xi32>"
                        )
                        .unwrap();
                        writeln!(
                            text,
                            "    {tmp}n = arith.constant dense<16> : vector<8xi32>"
                        )
                        .unwrap();
                        writeln!(
                            text,
                            "    {tmp}s = arith.shli {tmp}z, {tmp}n : vector<8xi32>"
                        )
                        .unwrap();
                        format!("vector.bitcast {tmp}s : vector<8xi32> to vector<8xf32>")
                    }
                    Op::Cast(Op::SIMD_UNPACK_Q4X16, x) => {
                        for (name, n, lanes) in [("mask", 15, 8), ("shift", 4, 8), ("bias", 8, 16)]
                        {
                            writeln!(
                                text,
                                "    {tmp}{name} = arith.constant dense<{n}> : vector<{lanes}xi8>"
                            )
                            .unwrap();
                        }
                        writeln!(
                            text,
                            "    {tmp}lo = arith.andi {x}, {tmp}mask : vector<8xi8>"
                        )
                        .unwrap();
                        writeln!(
                            text,
                            "    {tmp}hi = arith.shrui {x}, {tmp}shift : vector<8xi8>"
                        )
                        .unwrap();
                        writeln!(text, "    {tmp}zip = vector.shuffle {tmp}lo, {tmp}hi [0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15] : vector<8xi8>, vector<8xi8>").unwrap();
                        format!("arith.subi {tmp}zip, {tmp}bias : vector<16xi8>")
                    }
                    Op::Cast("splat", x) => {
                        format!("vector.broadcast {x} : {} to {}", mlty(x.ty), mlty(ty()))
                    }
                    Op::Cast("sat", x) => format!("\"llvm.intr.fptosi.sat\"({x}) : (f32) -> i32"),
                    Op::Cast("sqrt", x) => format!("\"llvm.intr.sqrt\"({x}) : (f32) -> f32"),
                    Op::Cast("fneg", x) => format!("arith.negf {x} : {}", mlty(x.ty)),
                    Op::Cast(op, x) => format!(
                        "arith.{} {x} : {} to {}",
                        match *op {
                            "bitcast" => "bitcast",
                            "fpext" => "extf",
                            "fptrunc" => "truncf",
                            "sitofp" => "sitofp",
                            "uitofp" => "uitofp",
                            "trunc" => "trunci",
                            "zext" => "extui",
                            "sext" => "extsi",
                            _ => return Err(format!("unsupported MLIR cast {op}")),
                        },
                        mlty(x.ty),
                        mlty(ty())
                    ),
                    Op::Swap(x) => format!("\"llvm.intr.bswap\"({x}) : ({0}) -> {0}", x.ty),
                    Op::Select(c, x, y) => format!(
                        "arith.select {}, {x}, {y} : {}",
                        predicate(&mut text, &key, *c),
                        mlty(x.ty)
                    ),
                    Op::Load(a, o) => format!(
                        "llvm.load {} {{alignment = {} : i64, silex.space = \"{}\"}} : {} -> {}",
                        address(&mut text, &key, *a, *o, ptr(*a)),
                        ty().memory_align(),
                        a.space.name(),
                        ptr(*a),
                        mlty(ty())
                    ),
                    Op::Store(v, a, o) => format!(
                        "llvm.store {v}, {} {{alignment = {} : i64, silex.space = \"{}\"}} : {}, {}",
                        address(&mut text, &key, *a, *o, ptr(*a)),
                        v.ty.memory_align(),
                        a.space.name(),
                        mlty(v.ty),
                        ptr(*a)
                    ),
                    Op::Move(dst, src, n) => {
                        let d = address(&mut text, &key, *dst, 0, "!llvm.ptr");
                        let a = address(&mut text, &format!("{key}s"), *src, 0, "!llvm.ptr");
                        format!(
                            "\"llvm.intr.memmove\"({d}, {a}, {n}) {{isVolatile = false}} : (!llvm.ptr, !llvm.ptr, {word}) -> ()"
                        )
                    }
                    Op::SecureZero { ptr, len_bytes } => {
                        let addr = address(&mut text, &key, *ptr, 0, "!llvm.ptr");
                        writeln!(text,r#"    {tmp}zero = arith.constant 0 : {word}
    {tmp}one = arith.constant 1 : {word}
    {tmp}z = arith.constant 0 : i8
    {tmp}empty = arith.cmpi eq, {len_bytes}, {tmp}zero : {word}
    cf.cond_br {tmp}empty, ^done{key}, ^wipe{key}({tmp}zero : {word})
  ^wipe{key}({tmp}i : {word}):
    {tmp}p = llvm.getelementptr {addr}[{tmp}i] : (!llvm.ptr, {word}) -> !llvm.ptr, i8
    "llvm.intr.memset"({tmp}p, {tmp}z, {tmp}one) {{isVolatile = true, silex.space = "{}"}} : (!llvm.ptr, i8, {word}) -> ()
    {tmp}next = arith.addi {tmp}i, {tmp}one : {word}
    {tmp}end = arith.cmpi eq, {tmp}next, {len_bytes} : {word}
    cf.cond_br {tmp}end, ^barrier{key}, ^wipe{key}({tmp}next : {word})
  ^barrier{key}:
    llvm.inline_asm has_side_effects "", "r,~{{memory}}" {addr} : (!llvm.ptr) -> ()
    cf.br ^done{key}
  ^done{key}:"# ,ptr.space.name()).unwrap();
                        continue;
                    }
                    Op::InitArena(ptr, len) | Op::VolatileZeroize { ptr, len } => {
                        let addr = address(&mut text, &key, *ptr, 0, "!llvm.ptr");
                        let wipe = matches!(inst.kind, Op::VolatileZeroize { .. });
                        writeln!(text,"    {tmp}n = arith.constant {len} : {word}\n    {tmp}z = arith.constant 0 : i8\n    \"llvm.intr.memset\"({addr}, {tmp}z, {tmp}n) {{isVolatile = {wipe}, silex.space = \"{}\"}} : (!llvm.ptr, i8, {word}) -> ()",ptr.space.name()).unwrap();
                        if wipe {
                            writeln!(text,"    llvm.inline_asm has_side_effects \"\", \"r,~{{memory}}\" {addr} : (!llvm.ptr) -> ()").unwrap();
                        }
                        continue;
                    }
                    Op::DmaCopyFrom {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        ..
                    }
                    | Op::DmaCopyTo {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        ..
                    } => {
                        writeln!(
                            text,
                            "    {tmp}z = arith.constant 0 : {word}
    cf.br ^dma{key}({tmp}z : {word})
  ^dma{key}({tmp}i: {word}):
    {tmp}done = arith.cmpi eq, {tmp}i, {src_len} : {word}
    cf.cond_br {tmp}done, ^ok{key}, ^copy{key}
  ^copy{key}:
    {tmp}a = arith.addi {src_ptr}, {tmp}i : {word}
    {tmp}b = arith.addi {dst_ptr}, {tmp}i : {word}
    {tmp}s = llvm.inttoptr {tmp}a : {word} to !llvm.ptr
    {tmp}d = llvm.inttoptr {tmp}b : {word} to !llvm.ptr
    {tmp}byte = llvm.load volatile {tmp}s {{silex.space = \"{}\"}} : !llvm.ptr -> i8
    llvm.store volatile {tmp}byte, {tmp}d {{silex.space = \"{}\"}} : i8, !llvm.ptr
    {tmp}one = arith.constant 1 : {word}
    {tmp}next = arith.addi {tmp}i, {tmp}one : {word}
    cf.br ^dma{key}({tmp}next : {word})
  ^ok{key}:",
                            src_ptr.space.name(),
                            dst_ptr.space.name()
                        )
                        .unwrap();
                        continue;
                    }
                    Op::DeclassifyBarrier { value, ty: t } => {
                        let (constraint, result) = if out.is_empty() {
                            ("r", "()".into())
                        } else {
                            ("=r,0", t.to_string())
                        };
                        format!(
                            "llvm.inline_asm has_side_effects \"\", \"{constraint},~{{memory}}\" {value} : ({t}) -> {result}"
                        )
                    }
                    Op::BoundsCheck { .. } | Op::EndArena(_) => continue,
                    Op::TrapIf { cond, .. } => format!(
                        "cf.cond_br {}, ^trap, ^ok{key}\n  ^ok{key}:",
                        predicate(&mut text, &key, *cond)
                    ),
                    Op::TeeSmpRun { worker_idx, args } => {
                        smp_dispatch(&mut text, &key, &ir.functions[*worker_idx].name, *args);
                        continue;
                    }
                    Op::ParForChunks {
                        trampoline_idx,
                        args: [n, len, out, count, ctx],
                        elem_size,
                        ..
                    } => {
                        let ty = "(i64, i64, i64, i64) -> ()";
                        if shims.insert("__silex_par_for_chunks") {
                            writeln!(globals,"  func.func private @__silex_par_for_chunks({ty}, i64, i64, i64, i64, i64, i64) -> i32").unwrap();
                        }
                        writeln!(
                            text,
                            "    {tmp}fn = func.constant @{} : {ty}",
                            ir.functions[*trampoline_idx].name
                        )
                        .unwrap();
                        writeln!(text, "    {tmp}size = arith.constant {elem_size} : i64").unwrap();
                        format!(
                            "func.call @__silex_par_for_chunks({tmp}fn, {n}, {len}, {out}, {count}, {ctx}, {tmp}size) : ({ty}, i64, i64, i64, i64, i64, i64) -> i32"
                        )
                    }
                    Op::ThreadSpawn {
                        trampoline_idx,
                        arg_ptr,
                        arg_size,
                        arg_align,
                        ret_size,
                        ret_align,
                        ..
                    } => {
                        if shims.insert("__silex_thread_spawn") {
                            writeln!(globals,"  func.func private @__silex_thread_spawn((i64, i64) -> (), i64, i64, i64, i64, i64) -> i64").unwrap();
                        }
                        writeln!(
                            text,
                            "    {tmp}fn = func.constant @{} : (i64, i64) -> ()",
                            ir.functions[*trampoline_idx].name
                        )
                        .unwrap();
                        for (j, n) in [arg_size, arg_align, ret_size, ret_align]
                            .iter()
                            .enumerate()
                        {
                            writeln!(text, "    {tmp}s{j} = arith.constant {n} : i64").unwrap();
                        }
                        format!(
                            "func.call @__silex_thread_spawn({tmp}fn, {arg_ptr}, {tmp}s0, {tmp}s1, {tmp}s2, {tmp}s3) : ((i64, i64) -> (), i64, i64, i64, i64, i64) -> i64"
                        )
                    }
                    Op::ThreadJoin {
                        handle,
                        ret_ptr,
                        ret_size,
                        ret_align,
                    } => {
                        if shims.insert("__silex_thread_join") {
                            writeln!(
                                globals,
                                "  func.func private @__silex_thread_join(i64,i64,i64,i64)"
                            )
                            .unwrap();
                        }
                        writeln!(text,"    {tmp}s = arith.constant {ret_size} : i64\n    {tmp}a = arith.constant {ret_align} : i64").unwrap();
                        format!(
                            "func.call @__silex_thread_join({handle}, {ret_ptr}, {tmp}s, {tmp}a) : (i64,i64,i64,i64) -> ()"
                        )
                    }
                    op @ (Op::Host(..) | Op::Fs(..) | Op::Proc(..) | Op::Net(..)) => {
                        let (symbol, args) = op.native_call().unwrap();
                        let name = symbol;
                        let types = list(args, |v| mlty(v.ty));
                        if shims.insert(name) {
                            writeln!(globals, "  func.func private @{name}({types}) -> i32")
                                .unwrap();
                        }
                        format!(
                            "func.call @{name}({}) : ({types}) -> i32",
                            list(args, ToString::to_string)
                        )
                    }
                    Op::Call(callee, args) => format!(
                        "func.call @{}({}) : ({}) -> {}",
                        ir.functions[*callee].name,
                        list(args, ToString::to_string),
                        list(args, |v| mlty(v.ty)),
                        ir.functions[*callee].ret.map_or_else(|| "()".into(), mlty)
                    ),
                };
                writeln!(text, "    {out}{line}").unwrap();
            }
            let line = match block.term.as_ref().unwrap() {
                Term::Jump(a) => format!("cf.br {}", edge(a)),
                Term::Branch(c, a, d) => format!(
                    "cf.cond_br {}, {}, {}",
                    predicate(&mut text, &format!("end{id}"), *c),
                    edge(a),
                    edge(d)
                ),
                Term::Return(Some(v)) => format!("func.return {v} : {}", mlty(v.ty)),
                Term::Return(None) if kernel => {
                    clear_tiles(&mut text, &format!("exit{id}"), true);
                    "gpu.return".into()
                }
                Term::Return(None) => "func.return".into(),
                Term::Trap => "cf.br ^trap".into(),
            };
            writeln!(text, "    {line}").unwrap();
        }
        text.push_str("  ^trap:\n");
        clear_tiles(&mut text, "fail", true);
        text.push_str("    \"llvm.intr.trap\"() : () -> ()\n    llvm.unreachable\n  }\n");
    }
    if inside {
        text.push_str("  }\n");
    }
    if ir.uses_ct() {
        write!(text,"  func.func private @__silex_ct_eq_u64(i64, i64) -> i8\n  func.func private @__silex_ct_select_u64(i8, i64, i64) -> i64\n  func.func private @__silex_ct_eq_bytes({word}, {word}, {word}, {word}) -> i8\n").unwrap();
    }
    text.push_str(&globals);
    text.push_str("}\n");
    Ok(text)
}

// Invalid shapes must exit uniformly before even the cooperative tile clear.
fn launch_guard(text: &mut String, cmp: &str, limit: u32, shuffle: bool) {
    writeln!(
        text,
        "    %unitDim = arith.constant 1 : index
    %blockLimit = arith.constant {limit} : index
    %blockX = gpu.block_dim x
    %shape0 = arith.cmpi {cmp}, %blockX, %blockLimit : index"
    )
    .unwrap();
    for (i, dim) in ["block_dim y", "block_dim z", "grid_dim y", "grid_dim z"]
        .iter()
        .enumerate()
    {
        writeln!(
            text,
            "    %dim{i} = gpu.{dim}
    %unit{i} = arith.cmpi eq, %dim{i}, %unitDim : index
    %shape{} = arith.andi %shape{i}, %unit{i} : i1",
            i + 1
        )
        .unwrap();
    }
    let valid = if shuffle {
        text.push_str(
            "    %warpMask = arith.constant 31 : index
    %lowBits = arith.andi %blockX, %warpMask : index
    %zeroBits = arith.constant 0 : index
    %fullWarp = arith.cmpi eq, %lowBits, %zeroBits : index
    %warpShape = arith.andi %shape4, %fullWarp : i1
",
        );
        "%warpShape"
    } else {
        "%shape4"
    };
    writeln!(
        text,
        r#"    cf.cond_br {valid}, ^launch, ^invalidLaunch
  ^invalidLaunch:
    "llvm.intr.trap"() : () -> ()
    llvm.unreachable
  ^launch:"#
    )
    .unwrap();
}

fn rtmr_extend(text: &mut String, key: &str, result: Value, [idx, addr, len]: [Value; 3]) {
    let t = format!("%rt{key}");
    let regs = "!llvm.struct<(i64, i64, i64, i64, i64, i64, i64)>";
    writeln!(
        text,
        "    {t}max = arith.constant 3 : i64
    {t}len = arith.constant 48 : i64
    {t}badidx = arith.cmpi ugt, {idx}, {t}max : i64
    {t}badlen = arith.cmpi ne, {len}, {t}len : i64
    {t}bad = arith.ori {t}badidx, {t}badlen : i1
    {result} = scf.if {t}bad -> (i64) {{
      {t}err = arith.constant -1 : i64
      scf.yield {t}err : i64
    }} else {{
      {t}zero = arith.constant 0 : i64
      {t}leaf = arith.constant 2 : i64
      {t}pad = arith.constant 63 : i64
      {t}mask = arith.constant -64 : i64
      {t}base = llvm.ptrtoint {t}slot : !llvm.ptr to i64
      {t}round = arith.addi {t}base, {t}pad : i64
      {t}aligned = arith.andi {t}round, {t}mask : i64
      {t}buf = llvm.inttoptr {t}aligned : i64 to !llvm.ptr
      {t}src = llvm.inttoptr {addr} : i64 to !llvm.ptr"
    )
    .unwrap();
    for n in 0..8 {
        writeln!(
            text,
            "      {t}dst{n} = llvm.getelementptr {t}buf[{n}] : (!llvm.ptr) -> !llvm.ptr, i64"
        )
        .unwrap();
        if n < 6 {
            writeln!(
                text,
                "      {t}p{n} = llvm.getelementptr {t}src[{n}] : (!llvm.ptr) -> !llvm.ptr, i64
      {t}v{n} = llvm.load {t}p{n} {{alignment = 1 : i64}} : !llvm.ptr -> i64
      llvm.store {t}v{n}, {t}dst{n} : i64, !llvm.ptr"
            )
            .unwrap();
        } else {
            writeln!(text, "      llvm.store {t}zero, {t}dst{n} : i64, !llvm.ptr").unwrap();
        }
    }
    writeln!(text,r#"      {t}regs = llvm.inline_asm has_side_effects "{TDCALL}", "{TD_REGS}" {t}leaf, {t}aligned, {idx}, {t}zero, {t}zero, {t}zero, {t}zero : (i64, i64, i64, i64, i64, i64, i64) -> {regs}"#).unwrap();
    for n in 0..8 {
        writeln!(
            text,
            "      llvm.store volatile {t}zero, {t}dst{n} : i64, !llvm.ptr"
        )
        .unwrap();
    }
    writeln!(
        text,
        "      {t}rax = llvm.extractvalue {t}regs[0] : {regs}
      scf.yield {t}rax : i64
    }}"
    )
    .unwrap();
}

fn tdx_mmio(
    text: &mut String,
    key: &str,
    result: Value,
    width: u8,
    [addr, ptr, len]: [Value; 3],
    val: Option<Value>,
) {
    use super::llvm_ir::{SHARED_BIT, TDX_READ, TDX_WRITE};
    let t = format!("%mm{key}");
    let (constraints, mask, dir) = if val.is_some() {
        (TDX_WRITE, 0xfc00, 1)
    } else {
        (TDX_READ, 0x7c00, 0)
    };
    let types = vec!["i64"; 7 + usize::from(val.is_some())].join(", ");
    let regs = format!("!llvm.struct<({types})>");
    writeln!(
        text,
        "    {t}zero = arith.constant 0 : i64
    {t}two = arith.constant 2 : i64
    {t}bit = arith.constant {SHARED_BIT} : i64
    {t}width = arith.constant {width} : i64
    {t}enough = arith.cmpi uge, {len}, {t}two : i64
    {t}below = arith.cmpi ult, {addr}, {t}bit : i64
    {t}room = arith.subi {t}bit, {addr} : i64
    {t}fits = arith.cmpi uge, {t}room, {t}width : i64
    {t}valid = arith.andi {t}below, {t}fits : i1
    {t}ok = arith.andi {t}valid, {t}enough : i1
    {t}base = llvm.inttoptr {ptr} : i64 to !llvm.ptr
    {t}second = llvm.getelementptr {t}base[1] : (!llvm.ptr) -> !llvm.ptr, i64
    {result} = scf.if {t}ok -> (i64) {{
      {t}mask = arith.constant {mask} : i64
      {t}op = arith.constant 48 : i64
      {t}dir = arith.constant {dir} : i64
      {t}shared = arith.ori {addr}, {t}bit : i64"
    )
    .unwrap();
    let extra = match val {
        Some(v) if width < 8 => {
            writeln!(text, "      {t}payload = arith.extui {v} : {} to i64", v.ty).unwrap();
            format!(", {t}payload")
        }
        Some(v) => format!(", {v}"),
        None => String::new(),
    };
    writeln!(text,r#"      {t}regs = llvm.inline_asm has_side_effects "{TDCALL}", "{constraints}" {t}zero, {t}mask, {t}zero, {t}op, {t}width, {t}dir, {t}shared{extra} : ({types}) -> {regs}
      {t}rax = llvm.extractvalue {t}regs[0] : {regs}
      {t}r10 = llvm.extractvalue {t}regs[2] : {regs}
      {t}success = arith.cmpi eq, {t}rax, {t}zero : i64
      {t}status = arith.select {t}success, {t}r10, {t}zero : i64"#).unwrap();
    let data = if val.is_some() {
        format!("{t}zero")
    } else {
        writeln!(
            text,
            "      {t}r11 = llvm.extractvalue {t}regs[3] : {regs}
      {t}ready = arith.cmpi eq, {t}r10, {t}zero : i64
      {t}publish = arith.andi {t}success, {t}ready : i1"
        )
        .unwrap();
        let value = if width == 8 {
            format!("{t}r11")
        } else {
            writeln!(
                text,
                "      {t}bits = arith.constant {} : i64
      {t}masked = arith.andi {t}r11, {t}bits : i64",
                (1u64 << (8 * width)) - 1
            )
            .unwrap();
            format!("{t}masked")
        };
        writeln!(
            text,
            "      {t}data = arith.select {t}publish, {value}, {t}zero : i64"
        )
        .unwrap();
        format!("{t}data")
    };
    writeln!(
        text,
        "      llvm.store {t}status, {t}base : i64, !llvm.ptr
      llvm.store {data}, {t}second : i64, !llvm.ptr
      scf.yield {t}rax : i64
    }} else {{
      {t}any = arith.cmpi ne, {len}, {t}zero : i64
      scf.if {t}any {{
        llvm.store {t}zero, {t}base : i64, !llvm.ptr
      }}
      scf.if {t}enough {{
        llvm.store {t}zero, {t}second : i64, !llvm.ptr
      }}
      {t}err = arith.constant -1 : i64
      scf.yield {t}err : i64
    }}"
    )
    .unwrap();
}

fn snp_take_vmpck(text: &mut String, key: &str, result: Value, [id, ptr, len]: [Value; 3]) {
    let t = format!("%key{key}");
    writeln!(
        text,
        "    {t}no = arith.constant 0 : i8
    {t}yes = arith.constant 1 : i8
    {t}last = arith.constant 3 : i8
    {t}zero = arith.constant 0 : i64
    {t}bytes = arith.constant 32 : i64
    {t}page = arith.constant 4096 : i64
    {t}size = arith.cmpi eq, {len}, {t}bytes : i64
    {t}end = arith.addi {ptr}, {t}bytes : i64
    {t}nowrap = arith.cmpi uge, {t}end, {ptr} : i64
    {t}base = llvm.ptrtoint %secrets : !llvm.ptr to i64
    {t}limit = arith.addi {t}base, {t}page : i64
    {t}before = arith.cmpi ule, {t}end, {t}base : i64
    {t}after = arith.cmpi uge, {ptr}, {t}limit : i64
    {t}apart = arith.ori {t}before, {t}after : i1
    {t}range = arith.andi {t}nowrap, {t}apart : i1
    {t}safe = arith.andi {t}size, {t}range : i1
    {result} = scf.if {t}safe -> (i8) {{
      {t}dst = llvm.inttoptr {ptr} : i64 to !llvm.ptr
      {t}validid = arith.cmpi ule, {id}, {t}last : i8
      {t}version = llvm.load volatile %secrets {{alignment = 4 : i64}} : !llvm.ptr -> i32
      {t}flags = llvm.getelementptr %secrets[4] : (!llvm.ptr) -> !llvm.ptr, i8
      {t}imi = llvm.load volatile {t}flags {{alignment = 4 : i64}} : !llvm.ptr -> i32
      {t}c0 = arith.constant 0 : i32
      {t}c1 = arith.constant 1 : i32
      {t}c2 = arith.constant 2 : i32
      {t}c5 = arith.constant 5 : i32
      {t}min = arith.cmpi uge, {t}version, {t}c2 : i32
      {t}max = arith.cmpi ule, {t}version, {t}c5 : i32
      {t}supported = arith.andi {t}min, {t}max : i1
      {t}bit = arith.andi {t}imi, {t}c1 : i32
      {t}disabled = arith.cmpi eq, {t}bit, {t}c0 : i32
      {t}allowed = arith.andi {t}disabled, {t}validid : i1
      {t}valid = arith.andi {t}allowed, {t}supported : i1"
    )
    .unwrap();
    for off in [0, 8, 16, 24] {
        writeln!(
            text,
            "      {t}d{off} = llvm.getelementptr {t}dst[{off}] : (!llvm.ptr) -> !llvm.ptr, i8"
        )
        .unwrap();
    }
    writeln!(
        text,
        "      {t}taken = scf.if {t}valid -> (i8) {{
        {t}id = arith.extui {id} : i8 to i64
        {t}offset = arith.muli {t}id, {t}bytes : i64
        {t}index = arith.addi {t}offset, {t}bytes : i64
        {t}slot = llvm.getelementptr %secrets[{t}index] : (!llvm.ptr, i64) -> !llvm.ptr, i8"
    )
    .unwrap();
    for off in [0, 8, 16, 24] {
        writeln!(
            text,
            "        {t}s{off} = llvm.getelementptr {t}slot[{off}] : (!llvm.ptr) -> !llvm.ptr, i8
        {t}w{off} = llvm.load volatile {t}s{off} {{alignment = 8 : i64}} : !llvm.ptr -> i64"
        )
        .unwrap();
    }
    writeln!(
        text,
        "        {t}lo = arith.ori {t}w0, {t}w8 : i64
        {t}hi = arith.ori {t}w16, {t}w24 : i64
        {t}bits = arith.ori {t}lo, {t}hi : i64
        {t}nonzero = arith.cmpi ne, {t}bits, {t}zero : i64
        {t}status = scf.if {t}nonzero -> (i8) {{"
    )
    .unwrap();
    for off in [0, 8, 16, 24] {
        writeln!(text,"          llvm.store volatile {t}w{off}, {t}d{off} {{alignment = 1 : i64}} : i64, !llvm.ptr").unwrap();
    }
    for off in [0, 8, 16, 24] {
        writeln!(text,"          llvm.store volatile {t}zero, {t}s{off} {{alignment = 8 : i64}} : i64, !llvm.ptr").unwrap();
    }
    let mut wipe = String::new();
    for off in [0, 8, 16, 24] {
        writeln!(wipe,"        llvm.store volatile {t}zero, {t}d{off} {{alignment = 1 : i64}} : i64, !llvm.ptr").unwrap();
    }
    writeln!(
        text,
        r#"          llvm.inline_asm has_side_effects "", "~{{memory}}" : () -> ()
          scf.yield {t}yes : i8
        }} else {{
{wipe}          scf.yield {t}no : i8
        }}
        scf.yield {t}status : i8
      }} else {{
{wipe}        scf.yield {t}no : i8
      }}
      scf.yield {t}taken : i8
    }} else {{
      scf.yield {t}no : i8
    }}"#
    )
    .unwrap();
}

fn snp_guest_request(
    text: &mut String,
    key: &str,
    result: Value,
    [dma, size, req, resp, ptr, len]: [Value; 6],
    certs: Option<(Value, Value)>,
) {
    use super::llvm_ir::{SNP_EXIT, SNP_REGS};
    let t = format!("%req{key}");
    let (minimum, exit_code, unsafe_out, valid) = if certs.is_some() {
        (3, 0x8000_0012u64, "invalid", "allok")
    } else {
        (2, 0x8000_0011, "badout", "ok")
    };
    let mut descriptor = String::new();
    let mut combined = String::new();
    let mut validation = String::new();
    let mut fields = String::new();
    let mut clear = String::new();
    let mut publish = String::new();
    let response;
    if let Some((cert, count)) = certs {
        descriptor = format!(
            r"      {t}under = arith.cmpi ult, {t}base, {t}c4096 : i64
      {t}badoff = arith.cmpi ugt, {t}off, {t}span : i64
      {t}offbits = arith.andi {t}off, {t}c4095 : i64
      {t}unaligned = arith.cmpi ne, {t}offbits, {t}c0 : i64
      {t}lastwrap = arith.cmpi ult, {t}last, {t}base : i64
      {t}endwrap = arith.cmpi ult, {t}end, {t}last : i64
      {t}badspan = arith.ori {t}lastwrap, {t}endwrap : i1
      {t}badbase = arith.ori {t}under, {t}badspan : i1
      {t}badpage = arith.ori {t}badoff, {t}unaligned : i1
      {t}baddesc = arith.ori {t}badbase, {t}badpage : i1
"
        );
        combined = format!("      {t}invalid = arith.ori {t}baddesc, {t}badout : i1\n");
        validation = format!(
            r"          {t}c1 = arith.constant 1 : i64
          {t}c512 = arith.constant 512 : i64
          {t}c12 = arith.constant 12 : i64
          {t}c2251799813685248 = arith.constant 2251799813685248 : i64
          {t}third = llvm.getelementptr {t}out[2] : (!llvm.ptr) -> !llvm.ptr, i64
          {t}positive = arith.cmpi uge, {count}, {t}c1 : i64
          {t}bounded = arith.cmpi ule, {count}, {t}c512 : i64
          {t}countok = arith.andi {t}positive, {t}bounded : i1
          {t}certbytes = arith.shli {count}, {t}c12 : i64
          {t}capacity = arith.cmpi uge, {size}, {t}certbytes : i64
          {t}room = arith.subi {size}, {t}certbytes : i64
          {t}fits = arith.cmpi ule, {cert}, {t}room : i64
          {t}certfits = arith.andi {t}capacity, {t}fits : i1
          {t}certaddr = arith.addi {dma}, {cert} : i64
          {t}certbits = arith.andi {t}certaddr, {t}c4095 : i64
          {t}aligned = arith.cmpi eq, {t}certbits, {t}c0 : i64
          {t}ceiling = arith.subi {t}c2251799813685248, {t}certbytes : i64
          {t}low = arith.cmpi ule, {t}certaddr, {t}ceiling : i64
          {t}addressok = arith.andi {t}aligned, {t}low : i1
          {t}certend = arith.addi {t}certaddr, {t}certbytes : i64
          {t}before = arith.cmpi ule, {t}certend, {t}lo : i64
          {t}after = arith.cmpi uge, {t}certaddr, {t}end : i64
          {t}apart = arith.ori {t}before, {t}after : i1
          {t}leftreq = arith.cmpi ule, {t}certend, {t}reqaddr : i64
          {t}rightreq = arith.cmpi uge, {t}certaddr, {t}reqnext : i64
          {t}noreq = arith.ori {t}leftreq, {t}rightreq : i1
          {t}leftresp = arith.cmpi ule, {t}certend, {t}respaddr : i64
          {t}rightresp = arith.cmpi uge, {t}certaddr, {t}respnext : i64
          {t}noresp = arith.ori {t}leftresp, {t}rightresp : i1
          {t}separate = arith.andi {t}noreq, {t}noresp : i1
          {t}isolated = arith.andi {t}separate, {t}apart : i1
          {t}rangeok = arith.andi {t}countok, {t}certfits : i1
          {t}certok = arith.andi {t}rangeok, {t}addressok : i1
          {t}valid = arith.andi {t}certok, {t}isolated : i1
          {t}allok = arith.andi {t}ok, {t}valid : i1
"
        );
        fields = format!(
            r"            llvm.store volatile {t}certaddr, {t}p504 : i64, !llvm.ptr
            llvm.store volatile {count}, {t}p792 : i64, !llvm.ptr
            {t}raxbit = arith.constant 128 : i8
            {t}rbxbit = arith.constant 8 : i8
            llvm.store volatile {t}raxbit, {t}p1015 : i8, !llvm.ptr
            llvm.store volatile {t}rbxbit, {t}p1020 : i8, !llvm.ptr
"
        );
        clear = format!(
            r"            llvm.store volatile {t}c0, {t}third {{alignment = 8 : i64}} : i64, !llvm.ptr
"
        );
        publish = format!(
            r"            llvm.store volatile {t}needed, {t}third {{alignment = 8 : i64}} : i64, !llvm.ptr
"
        );
        response = format!(
            r#"            {t}rbx = llvm.load volatile {t}p792 : !llvm.ptr -> i64
            llvm.inline_asm has_side_effects "", "r,r,r,~{{memory}}" {t}info1, {t}info2, {t}rbx : (i64, i64, i64) -> ()
            {t}enospace = arith.constant 4294967296 : i64
            {t}retry = arith.cmpi eq, {t}info2, {t}enospace : i64
            {t}needed = arith.select {t}retry, {t}rbx, {t}c0 : i64"#
        );
    } else {
        response = format!(
            r#"            llvm.inline_asm has_side_effects "", "r,r,~{{memory}}" {t}info1, {t}info2 : (i64, i64) -> ()"#
        );
    }
    // Keep the link requirement even for a constant short output.
    writeln!(
        text,
        r#"    {t}symbol = llvm.mlir.addressof @__silex_snp_guest_req : !llvm.ptr
    llvm.inline_asm has_side_effects "", "r" {t}symbol : (!llvm.ptr) -> ()
    {t}c0 = arith.constant 0 : i64
    {t}c2 = arith.constant 2 : i64
    {t}c3 = arith.constant 3 : i64
    {t}c8 = arith.constant 8 : i64
    {t}c4095 = arith.constant 4095 : i64
    {t}c4096 = arith.constant 4096 : i64
    {t}c2305843009213693951 = arith.constant 2305843009213693951 : i64
    {t}c2251799813681152 = arith.constant 2251799813681152 : i64
    {t}err = arith.constant -1 : i64
    {t}short = arith.cmpi ult, {len}, {t}c{minimum} : i64
    {t}large = arith.cmpi ugt, {len}, {t}c2305843009213693951 : i64
    {t}badlen = arith.ori {t}short, {t}large : i1
    {result} = scf.if {t}badlen -> (i64) {{
      scf.yield {t}err : i64
    }} else {{
      {t}offp = llvm.mlir.zero : !llvm.ptr<256>
      {t}spanp = llvm.inttoptr {t}c8 : i64 to !llvm.ptr<256>
      {t}off = llvm.load volatile {t}offp {{alignment = 8 : i64}} : !llvm.ptr<256> -> i64
      {t}span = llvm.load volatile {t}spanp {{alignment = 8 : i64}} : !llvm.ptr<256> -> i64
      llvm.inline_asm has_side_effects "", "r,r,~{{memory}}" {t}off, {t}span : (i64, i64) -> ()
      {t}base = llvm.ptrtoint {t}symbol : !llvm.ptr to i64
      {t}g = arith.addi {t}base, {t}off : i64
      {t}lo = arith.subi {t}base, {t}c4096 : i64
      {t}last = arith.addi {t}base, {t}span : i64
      {t}end = arith.addi {t}last, {t}c4096 : i64
{descriptor}      {t}bytes = arith.shli {len}, {t}c3 : i64
      {t}past = arith.addi {ptr}, {t}bytes : i64
      {t}wrap = arith.cmpi ult, {t}past, {ptr} : i64
      {t}left = arith.cmpi ult, {ptr}, {t}end : i64
      {t}right = arith.cmpi ugt, {t}past, {t}lo : i64
      {t}cross = arith.andi {t}left, {t}right : i1
      {t}badout = arith.ori {t}wrap, {t}cross : i1
{combined}      {t}window = scf.if {t}{unsafe_out} -> (i64) {{
        scf.yield {t}err : i64
      }} else {{
        {t}dend = arith.addi {dma}, {size} : i64
        {t}dwrap = arith.cmpi ult, {t}dend, {dma} : i64
        {t}below = arith.cmpi ult, {ptr}, {t}dend : i64
        {t}above = arith.cmpi ugt, {t}past, {dma} : i64
        {t}crossdma = arith.andi {t}below, {t}above : i1
        {t}nonempty = arith.cmpi ne, {size}, {t}c0 : i64
        {t}overlap = arith.andi {t}crossdma, {t}nonempty : i1
        {t}unsafe = arith.ori {t}dwrap, {t}overlap : i1
        {t}checked = scf.if {t}unsafe -> (i64) {{
          scf.yield {t}err : i64
        }} else {{
          {t}out = llvm.inttoptr {ptr} : i64 to !llvm.ptr
          {t}second = llvm.getelementptr {t}out[1] : (!llvm.ptr) -> !llvm.ptr, i64
          {t}enough = arith.cmpi uge, {size}, {t}c4096 : i64
          {t}limit = arith.subi {size}, {t}c4096 : i64
          {t}reqfits = arith.cmpi ule, {req}, {t}limit : i64
          {t}reqaddr = arith.addi {dma}, {req} : i64
          {t}reqbits = arith.andi {t}reqaddr, {t}c4095 : i64
          {t}reqaligned = arith.cmpi eq, {t}reqbits, {t}c0 : i64
          {t}reqlow = arith.cmpi ule, {t}reqaddr, {t}c2251799813681152 : i64
          {t}reqnext = arith.addi {t}reqaddr, {t}c4096 : i64
          {t}reqbefore = arith.cmpi ule, {t}reqnext, {t}lo : i64
          {t}reqafter = arith.cmpi uge, {t}reqaddr, {t}end : i64
          {t}reqapart = arith.ori {t}reqbefore, {t}reqafter : i1
          {t}reqrange = arith.andi {t}reqfits, {t}reqlow : i1
          {t}reqpageok = arith.andi {t}reqaligned, {t}reqapart : i1
          {t}reqvalid = arith.andi {t}reqrange, {t}reqpageok : i1
          {t}respfits = arith.cmpi ule, {resp}, {t}limit : i64
          {t}respaddr = arith.addi {dma}, {resp} : i64
          {t}respbits = arith.andi {t}respaddr, {t}c4095 : i64
          {t}respaligned = arith.cmpi eq, {t}respbits, {t}c0 : i64
          {t}resplow = arith.cmpi ule, {t}respaddr, {t}c2251799813681152 : i64
          {t}respnext = arith.addi {t}respaddr, {t}c4096 : i64
          {t}respbefore = arith.cmpi ule, {t}respnext, {t}lo : i64
          {t}respafter = arith.cmpi uge, {t}respaddr, {t}end : i64
          {t}respapart = arith.ori {t}respbefore, {t}respafter : i1
          {t}resprange = arith.andi {t}respfits, {t}resplow : i1
          {t}resppageok = arith.andi {t}respaligned, {t}respapart : i1
          {t}respvalid = arith.andi {t}resprange, {t}resppageok : i1
          {t}distinct = arith.cmpi ne, {t}reqaddr, {t}respaddr : i64
          {t}pair = arith.andi {t}distinct, {t}enough : i1
          {t}pages = arith.andi {t}reqvalid, {t}respvalid : i1
          {t}ok = arith.andi {t}pair, {t}pages : i1
{validation}          {t}status = scf.if {t}{valid} -> (i64) {{
            {t}page = llvm.inttoptr {t}g : i64 to !llvm.ptr"#
    )
    .unwrap();
    for off in [2048, 1008, 1016, 912, 920, 928, 936, 4090, 4092, 1022]
        .into_iter()
        .chain(certs.into_iter().flat_map(|_| [504, 792, 1015, 1020]))
    {
        writeln!(text,"            {t}p{off} = llvm.getelementptr {t}page[{off}] : (!llvm.ptr) -> !llvm.ptr, i8").unwrap();
    }
    let mut scrub = format!(
        "            llvm.store volatile {t}c0, {t}p2048 : i64, !llvm.ptr
            llvm.store volatile {t}c0, {t}p1008 : i64, !llvm.ptr
            llvm.store volatile {t}c0, {t}p1016 : i64, !llvm.ptr
            llvm.store volatile {t}c0, {t}p912 : i64, !llvm.ptr
            llvm.store volatile {t}c0, {t}p920 : i64, !llvm.ptr
            llvm.store volatile {t}c0, {t}p928 : i64, !llvm.ptr
            llvm.store volatile {t}c0, {t}p936 : i64, !llvm.ptr"
    );
    if certs.is_some() {
        for off in [504, 792] {
            write!(
                scrub,
                "\n            llvm.store volatile {t}c0, {t}p{off} : i64, !llvm.ptr"
            )
            .unwrap();
        }
    }
    writeln!(
        text,
        r#"{scrub}
            {t}v4090 = arith.constant 2 : i16
            llvm.store volatile {t}v4090, {t}p4090 : i16, !llvm.ptr
            {t}v4092 = arith.constant 0 : i32
            llvm.store volatile {t}v4092, {t}p4092 : i32, !llvm.ptr
{fields}            {t}v912 = arith.constant {exit_code} : i64
            llvm.store volatile {t}v912, {t}p912 : i64, !llvm.ptr
            llvm.store volatile {t}reqaddr, {t}p920 : i64, !llvm.ptr
            llvm.store volatile {t}respaddr, {t}p928 : i64, !llvm.ptr
            {t}v1022 = arith.constant 28 : i8
            llvm.store volatile {t}v1022, {t}p1022 : i8, !llvm.ptr
            llvm.inline_asm has_side_effects "{SNP_EXIT}", "{SNP_REGS}" {t}g : (i64) -> ()
            {t}info1 = llvm.load volatile {t}p920 : !llvm.ptr -> i64
            {t}info2 = llvm.load volatile {t}p928 : !llvm.ptr -> i64
{response}
{scrub}
            llvm.store volatile {t}info1, {t}out {{alignment = 8 : i64}} : i64, !llvm.ptr
            llvm.store volatile {t}info2, {t}second {{alignment = 8 : i64}} : i64, !llvm.ptr
{publish}            scf.yield {t}c0 : i64
          }} else {{
            llvm.store volatile {t}c0, {t}out {{alignment = 8 : i64}} : i64, !llvm.ptr
            llvm.store volatile {t}c0, {t}second {{alignment = 8 : i64}} : i64, !llvm.ptr
{clear}            scf.yield {t}err : i64
          }}
          scf.yield {t}status : i64
        }}
        scf.yield {t}checked : i64
      }}
      scf.yield {t}window : i64
    }}"#
    )
    .unwrap();
}

fn snp_mmio(
    text: &mut String,
    key: &str,
    result: Value,
    width: u8,
    [addr, ptr, len]: [Value; 3],
    val: Option<Value>,
) {
    use super::llvm_ir::{SNP_EXIT, SNP_REGS};
    let t = format!("%snp{key}");
    let limit = (1u64 << 51) - u64::from(width);
    let code = if val.is_some() {
        0x8000_0002u64
    } else {
        0x8000_0001
    };
    // Pin both GS reads to registers before arithmetic. Check at least two
    // words even for short slices, retaining the full M132 slice guard.
    writeln!(
        text,
        "    {t}symbol = llvm.mlir.addressof @__silex_snp_ghcb : !llvm.ptr
    {t}offp = llvm.mlir.zero : !llvm.ptr<256>
    {t}off = llvm.load {t}offp {{alignment = 8 : i64}} : !llvm.ptr<256> -> i64
    {t}eight = arith.constant 8 : i64
    {t}spanp = llvm.inttoptr {t}eight : i64 to !llvm.ptr<256>
    {t}span = llvm.load {t}spanp {{alignment = 8 : i64}} : !llvm.ptr<256> -> i64
    llvm.inline_asm has_side_effects \"\", \"r,r,~{{memory}}\" {t}off, {t}span : (i64, i64) -> ()
    {t}base = llvm.ptrtoint {t}symbol : !llvm.ptr to i64
    {t}g = arith.addi {t}base, {t}off : i64
    {t}page = llvm.getelementptr {t}symbol[{t}off] : (!llvm.ptr, i64) -> !llvm.ptr, i8
    {t}pageSize = arith.constant 4096 : i64
    {t}lo = arith.subi {t}base, {t}pageSize : i64
    {t}last = arith.addi {t}base, {t}span : i64
    {t}end = arith.addi {t}last, {t}pageSize : i64
    {t}zero = arith.constant 0 : i64
    {t}two = arith.constant 2 : i64
    {t}err = arith.constant -1 : i64
    {t}max = arith.constant 2305843009213693951 : i64
    {t}large = arith.cmpi ugt, {len}, {t}max : i64
    {t}short = arith.cmpi ult, {len}, {t}two : i64
    {t}words = arith.select {t}short, {t}two, {len} : i64
    {t}bytes = arith.muli {t}words, {t}eight : i64
    {t}past = arith.addi {ptr}, {t}bytes : i64
    {t}wrap = arith.cmpi ult, {t}past, {ptr} : i64
    {t}overflow = arith.ori {t}large, {t}wrap : i1
    {t}left = arith.cmpi ult, {ptr}, {t}end : i64
    {t}right = arith.cmpi ugt, {t}past, {t}lo : i64
    {t}cross = arith.andi {t}left, {t}right : i1
    {t}any = arith.cmpi ne, {len}, {t}zero : i64
    {t}alias = arith.andi {t}cross, {t}any : i1
    {t}unsafe = arith.ori {t}overflow, {t}alias : i1
    {result} = scf.if {t}unsafe -> (i64) {{
      scf.yield {t}err : i64
    }} else {{
      {t}out = llvm.inttoptr {ptr} : i64 to !llvm.ptr
      {t}second = llvm.getelementptr {t}out[1] : (!llvm.ptr) -> !llvm.ptr, i64
      {t}enough = arith.cmpi uge, {len}, {t}two : i64
      {t}limit = arith.constant {limit} : i64
      {t}width = arith.constant {width} : i64
      {t}fits = arith.cmpi ule, {addr}, {t}limit : i64
      {t}next = arith.addi {addr}, {t}width : i64
      {t}before = arith.cmpi ule, {t}next, {t}lo : i64
      {t}after = arith.cmpi uge, {addr}, {t}end : i64
      {t}apart = arith.ori {t}before, {t}after : i1
      {t}valid = arith.andi {t}fits, {t}apart : i1
      {t}ok = arith.andi {t}valid, {t}enough : i1
      {t}ret = scf.if {t}ok -> (i64) {{"
    )
    .unwrap();
    for off in [1008, 1016, 2048, 4090, 4092, 912, 920, 928, 936, 1022] {
        writeln!(
            text,
            "        {t}p{off} = llvm.getelementptr {t}page[{off}] : (!llvm.ptr) -> !llvm.ptr, i8"
        )
        .unwrap();
    }
    let scrub = format!(
        "        llvm.store volatile {t}zero, {t}p2048 : i64, !llvm.ptr
        llvm.store volatile {t}zero, {t}p1008 : i64, !llvm.ptr
        llvm.store volatile {t}zero, {t}p1016 : i64, !llvm.ptr"
    );
    writeln!(
        text,
        "{scrub}
        {t}version = arith.constant 2 : i16
        {t}usage = arith.constant 0 : i32
        llvm.store volatile {t}version, {t}p4090 : i16, !llvm.ptr
        llvm.store volatile {t}usage, {t}p4092 : i32, !llvm.ptr"
    )
    .unwrap();
    if let Some(v) = val {
        let payload = if width == 8 {
            v.to_string()
        } else {
            writeln!(
                text,
                "        {t}payload = arith.extui {v} : {} to i64",
                v.ty
            )
            .unwrap();
            format!("{t}payload")
        };
        writeln!(
            text,
            "        llvm.store volatile {payload}, {t}p2048 : i64, !llvm.ptr"
        )
        .unwrap();
    }
    writeln!(
        text,
        r#"        {t}scratch = llvm.ptrtoint {t}p2048 : !llvm.ptr to i64
        {t}code = arith.constant {code} : i64
        {t}bitmap = arith.constant 60 : i8
        llvm.store volatile {t}code, {t}p912 : i64, !llvm.ptr
        llvm.store volatile {addr}, {t}p920 : i64, !llvm.ptr
        llvm.store volatile {t}width, {t}p928 : i64, !llvm.ptr
        llvm.store volatile {t}scratch, {t}p936 : i64, !llvm.ptr
        llvm.store volatile {t}bitmap, {t}p1022 : i8, !llvm.ptr
        llvm.inline_asm has_side_effects "{SNP_EXIT}", "{SNP_REGS}" {t}g : (i64) -> ()
        {t}info1 = llvm.load volatile {t}p920 : !llvm.ptr -> i64
        {t}info2 = llvm.load volatile {t}p928 : !llvm.ptr -> i64
        llvm.inline_asm has_side_effects "", "r,r,~{{memory}}" {t}info1, {t}info2 : (i64, i64) -> ()
        {t}success = arith.cmpi eq, {t}info1, {t}zero : i64
        {t}data = scf.if {t}success -> (i64) {{"#
    )
    .unwrap();
    if val.is_some() {
        writeln!(text, "          scf.yield {t}zero : i64").unwrap();
    } else {
        let mask = u64::MAX >> (64 - 8 * width);
        writeln!(
            text,
            "          {t}raw = llvm.load volatile {t}p2048 : !llvm.ptr -> i64
          {t}mask = arith.constant {mask} : i64
          {t}masked = arith.andi {t}raw, {t}mask : i64
          scf.yield {t}masked : i64"
        )
        .unwrap();
    }
    writeln!(
        text,
        "        }} else {{
          scf.yield {t}info2 : i64
        }}
{scrub}
        llvm.store volatile {t}info1, {t}out : i64, !llvm.ptr
        llvm.store volatile {t}data, {t}second : i64, !llvm.ptr
        scf.yield {t}zero : i64
      }} else {{
        scf.if {t}any {{
          llvm.store volatile {t}zero, {t}out : i64, !llvm.ptr
        }}
        scf.if {t}enough {{
          llvm.store volatile {t}zero, {t}second : i64, !llvm.ptr
        }}
        scf.yield {t}err : i64
      }}
      scf.yield {t}ret : i64
    }}"
    )
    .unwrap();
}

fn smp_dispatch(text: &mut String, key: &str, worker: &str, [input, len, out, size]: [Value; 4]) {
    let t = format!("%smp{key}");
    let b = format!("^smp{key}");
    let ty = "(i32, i32, i64, i64, i64, i64) -> ()";
    writeln!(
        text,
        r"    {t}state = llvm.mlir.addressof @__silex_smp_state : !llvm.ptr
    {t}zero = arith.constant 0 : i64
    {t}one = arith.constant 1 : i64
    {t}two = arith.constant 2 : i64
    {t}limit = arith.constant 64 : i64
    {t}gs16 = arith.constant 16 : i64
    {t}idp = llvm.inttoptr {t}gs16 : i64 to !llvm.ptr<256>
    {t}id = llvm.load volatile {t}idp {{alignment = 8 : i64}} : !llvm.ptr<256> -> i64
    {t}bsp = arith.cmpi eq, {t}id, {t}zero : i64
    cf.cond_br {t}bsp, {b}claim, ^trap
  {b}claim:
    {t}prev = llvm.atomicrmw _or {t}state, {t}two acquire : !llvm.ptr, i64
    {t}active = arith.andi {t}prev, {t}two : i64
    {t}idle = arith.cmpi eq, {t}active, {t}zero : i64
    cf.cond_br {t}idle, {b}count, ^trap
  {b}count:
    {t}gs24 = arith.constant 24 : i64
    {t}np = llvm.inttoptr {t}gs24 : i64 to !llvm.ptr<256>
    {t}n = llvm.load volatile {t}np {{alignment = 8 : i64}} : !llvm.ptr<256> -> i64
    {t}last = arith.subi {t}n, {t}one : i64
    {t}valid = arith.cmpi ult, {t}last, {t}limit : i64
    cf.cond_br {t}valid, {b}split, ^trap
  {b}split:
    {t}base = arith.divui {size}, {t}n : i64
    {t}rem = arith.remui {size}, {t}n : i64
    {t}extra = arith.cmpi ne, {t}rem, {t}zero : i64
    {t}inc = arith.extui {t}extra : i1 to i64
    {t}chunk = arith.addi {t}base, {t}inc : i64
    {t}empty = arith.cmpi eq, {t}chunk, {t}zero : i64
    {t}dst = arith.select {t}empty, {t}one, {out} : i64
    {t}nil = arith.cmpi eq, {len}, {t}zero : i64
    {t}src = arith.select {t}nil, {t}one, {input} : i64
    {t}multi = arith.cmpi ugt, {t}n, {t}one : i64
    cf.cond_br {t}multi, {b}read, {b}run({t}zero : i64)
  {b}read:
    {t}epoch = llvm.getelementptr {t}state[8] : (!llvm.ptr) -> !llvm.ptr, i8
    {t}cur = llvm.load {t}epoch atomic monotonic {{alignment = 8 : i64}} : !llvm.ptr -> i64
    {t}max = arith.constant -2 : i64
    {t}room = arith.cmpi ult, {t}cur, {t}max : i64
    cf.cond_br {t}room, {b}publish, ^trap
  {b}publish:
    {t}fn = func.constant @{worker} : {ty}
    {t}addr = builtin.unrealized_conversion_cast {t}fn : {ty} to !llvm.ptr
    {t}next = arith.addi {t}cur, {t}one : i64"
    )
    .unwrap();
    for (off, v, kind) in [
        (24, format!("{t}addr"), "!llvm.ptr"),
        (32, format!("{t}src"), "i64"),
        (40, len.to_string(), "i64"),
        (48, out.to_string(), "i64"),
        (56, size.to_string(), "i64"),
    ] {
        writeln!(text,"    {t}p{off} = llvm.getelementptr {t}state[{off}] : (!llvm.ptr) -> !llvm.ptr, i8\n    llvm.store {v}, {t}p{off} : {kind}, !llvm.ptr").unwrap();
    }
    writeln!(
        text,
        r#"    llvm.store {t}next, {t}epoch atomic release {{alignment = 8 : i64}} : i64, !llvm.ptr
    cf.br {b}run({t}next : i64)
  {b}run({t}expected : i64):
    {t}count32 = arith.trunci {t}n : i64 to i32
    {t}bspid = arith.constant 0 : i32
    func.call @{worker}({t}bspid, {t}count32, {t}src, {len}, {t}dst, {t}chunk) : {ty}
    cf.cond_br {t}multi, {b}join({t}one : i64), {b}release
  {b}join({t}i : i64):
    {t}slot = arith.addi {t}i, {t}limit : i64
    {t}done = llvm.getelementptr {t}state[{t}slot] : (!llvm.ptr, i64) -> !llvm.ptr, i64
    cf.br {b}poll
  {b}poll:
    {t}seen = llvm.load {t}done atomic acquire {{alignment = 8 : i64}} : !llvm.ptr -> i64
    {t}ready = arith.cmpi eq, {t}seen, {t}expected : i64
    cf.cond_br {t}ready, {b}advance, {b}wait
  {b}wait:
    llvm.inline_asm has_side_effects "pause", "~{{dirflag}},~{{fpsr}},~{{flags}}" : () -> ()
    cf.br {b}poll
  {b}advance:
    {t}j = arith.addi {t}i, {t}one : i64
    {t}all = arith.cmpi eq, {t}j, {t}n : i64
    cf.cond_br {t}all, {b}release, {b}join({t}j : i64)
  {b}release:
    {t}mask = arith.constant -3 : i64
    {t}old = llvm.atomicrmw _and {t}state, {t}mask release : !llvm.ptr, i64"#
    )
    .unwrap();
}

fn tdx_get_quote(
    text: &mut String,
    key: &str,
    result: Value,
    [dma, size, offset, count, ptr, len]: [Value; 6],
) {
    use super::llvm_ir::{SHARED_BIT, TDX_READ};
    let t = format!("%quote{key}");
    let regs = "!llvm.struct<(i64, i64, i64, i64, i64, i64, i64)>";
    writeln!(text, r#"    {t}err = arith.constant -1 : i64
    {t}bit = arith.constant {SHARED_BIT} : i64
    {t}c0 = arith.constant 0 : i64
    {t}c3 = arith.constant 3 : i64
    {t}c2305843009213693951 = arith.constant 2305843009213693951 : i64
    {t}c4096 = arith.constant 4096 : i64
    {t}c2097152 = arith.constant 2097152 : i64
    {t}c4095 = arith.constant 4095 : i64
    {t}short = arith.cmpi eq, {len}, {t}c0 : i64
    {t}large = arith.cmpi ugt, {len}, {t}c2305843009213693951 : i64
    {t}badlen = arith.ori {t}short, {t}large : i1
    {t}bytes = arith.shli {len}, {t}c3 : i64
    {t}past = arith.addi {ptr}, {t}bytes : i64
    {t}wrap = arith.cmpi ult, {t}past, {ptr} : i64
    {t}dend = arith.addi {dma}, {size} : i64
    {t}dwrap = arith.cmpi ult, {t}dend, {dma} : i64
    {t}below = arith.cmpi ult, {ptr}, {t}dend : i64
    {t}above = arith.cmpi ugt, {t}past, {dma} : i64
    {t}cross = arith.andi {t}below, {t}above : i1
    {t}nonempty = arith.cmpi ne, {size}, {t}c0 : i64
    {t}overlap = arith.andi {t}cross, {t}nonempty : i1
    {t}wrapped = arith.ori {t}wrap, {t}dwrap : i1
    {t}invalid = arith.ori {t}wrapped, {t}badlen : i1
    {t}reject = arith.ori {t}invalid, {t}overlap : i1
    {result} = scf.if {t}reject -> (i64) {{
      scf.yield {t}err : i64
    }} else {{
      {t}out = llvm.inttoptr {ptr} : i64 to !llvm.ptr
      {t}minimum = arith.cmpi uge, {count}, {t}c4096 : i64
      {t}maximum = arith.cmpi ule, {count}, {t}c2097152 : i64
      {t}bits = arith.andi {count}, {t}c4095 : i64
      {t}multiple = arith.cmpi eq, {t}bits, {t}c0 : i64
      {t}range = arith.andi {t}minimum, {t}maximum : i1
      {t}pages = arith.andi {t}range, {t}multiple : i1
      {t}enough = arith.cmpi uge, {size}, {count} : i64
      {t}limit = arith.subi {size}, {count} : i64
      {t}fits = arith.cmpi ule, {offset}, {t}limit : i64
      {t}inside = arith.andi {t}enough, {t}fits : i1
      {t}addr = arith.addi {dma}, {offset} : i64
      {t}lowbits = arith.andi {t}addr, {t}c4095 : i64
      {t}aligned = arith.cmpi eq, {t}lowbits, {t}c0 : i64
      {t}low = arith.cmpi ult, {t}addr, {t}bit : i64
      {t}room = arith.subi {t}bit, {t}addr : i64
      {t}bounded = arith.cmpi ule, {count}, {t}room : i64
      {t}gpa = arith.andi {t}low, {t}bounded : i1
      {t}address = arith.andi {t}aligned, {t}gpa : i1
      {t}buffer = arith.andi {t}pages, {t}inside : i1
      {t}valid = arith.andi {t}buffer, {t}address : i1
      {t}status = scf.if {t}valid -> (i64) {{
        {t}shared = arith.ori {t}addr, {t}bit : i64
        {t}mask = arith.constant 15360 : i64
        {t}op = arith.constant 65538 : i64
        {t}regs = llvm.inline_asm has_side_effects "{TDCALL}", "{TDX_READ}" {t}c0, {t}mask, {t}c0, {t}op, {t}shared, {count}, {t}c0 : (i64, i64, i64, i64, i64, i64, i64) -> {regs}
        {t}rax = llvm.extractvalue {t}regs[0] : {regs}
        {t}r10 = llvm.extractvalue {t}regs[2] : {regs}
        {t}ok = arith.cmpi eq, {t}rax, {t}c0 : i64
        {t}vmm = arith.select {t}ok, {t}r10, {t}err : i64
        llvm.store volatile {t}vmm, {t}out {{alignment = 8 : i64}} : i64, !llvm.ptr
        scf.yield {t}rax : i64
      }} else {{
        llvm.store volatile {t}err, {t}out {{alignment = 8 : i64}} : i64, !llvm.ptr
        scf.yield {t}err : i64
      }}
      scf.yield {t}status : i64
    }}"#).unwrap();
}

fn tdx_get_report(text: &mut String, key: &str, result: Value, [data, dl, out, ol]: [Value; 4]) {
    let t = format!("%rep{key}");
    let regs = "!llvm.struct<(i64, i64, i64, i64, i64, i64, i64)>";
    writeln!(
        text,
        r#"    {t}anchor = llvm.mlir.addressof @__silex_tdx_report : !llvm.ptr
    llvm.inline_asm has_side_effects "", "r" {t}anchor : (!llvm.ptr) -> ()
    {t}zero = arith.constant 0 : i64
    {t}err = arith.constant -1 : i64
    {t}olen = arith.constant 1024 : i64
    {t}dlen = arith.constant 64 : i64
    {t}outok = arith.cmpi eq, {ol}, {t}olen : i64
    {result} = scf.if {t}outok -> (i64) {{
      {t}out = llvm.inttoptr {out} : i64 to !llvm.ptr
      {t}dataok = arith.cmpi eq, {dl}, {t}dlen : i64
      {t}status = scf.if {t}dataok -> (i64) {{
        {t}src = llvm.inttoptr {data} : i64 to !llvm.ptr
        {t}leaf = arith.constant 4 : i64"#
    )
    .unwrap();
    for (slot, align, count) in [("r", 1024, 128), ("d", 64, 8)] {
        writeln!(
            text,
            "        {t}{slot}pad = arith.constant {} : i64
        {t}{slot}mask = arith.constant -{align} : i64
        {t}{slot}base = llvm.ptrtoint {t}{slot}slot : !llvm.ptr to i64
        {t}{slot}round = arith.addi {t}{slot}base, {t}{slot}pad : i64
        {t}{slot}addr = arith.andi {t}{slot}round, {t}{slot}mask : i64
        {t}{slot}buf = llvm.inttoptr {t}{slot}addr : i64 to !llvm.ptr",
            align - 1
        )
        .unwrap();
        for n in 0..count {
            writeln!(text,"        {t}{slot}{n} = llvm.getelementptr {t}{slot}buf[{n}] : (!llvm.ptr) -> !llvm.ptr, i64").unwrap();
            if slot == "r" {
                writeln!(
                    text,
                    "        llvm.store {t}zero, {t}r{n} {{alignment = 8 : i64}} : i64, !llvm.ptr"
                )
                .unwrap();
            } else {
                writeln!(text,"        {t}src{n} = llvm.getelementptr {t}src[{n}] : (!llvm.ptr) -> !llvm.ptr, i64
        {t}in{n} = llvm.load {t}src{n} {{alignment = 1 : i64}} : !llvm.ptr -> i64
        llvm.store {t}in{n}, {t}d{n} {{alignment = 8 : i64}} : i64, !llvm.ptr").unwrap();
            }
        }
    }
    writeln!(text,r#"        {t}regs = llvm.inline_asm has_side_effects "{TDCALL}", "{TD_REGS}" {t}leaf, {t}raddr, {t}daddr, {t}zero, {t}zero, {t}zero, {t}zero : (i64, i64, i64, i64, i64, i64, i64) -> {regs}
        {t}rax = llvm.extractvalue {t}regs[0] : {regs}
        {t}ok = arith.cmpi eq, {t}rax, {t}zero : i64
        scf.if {t}ok {{"#).unwrap();
    for n in 0..128 {
        writeln!(
            text,
            "          {t}v{n} = llvm.load {t}r{n} {{alignment = 8 : i64}} : !llvm.ptr -> i64
          {t}dst{n} = llvm.getelementptr {t}out[{n}] : (!llvm.ptr) -> !llvm.ptr, i64
          llvm.store {t}v{n}, {t}dst{n} {{alignment = 1 : i64}} : i64, !llvm.ptr"
        )
        .unwrap();
    }
    let clear = |text: &mut String, prefix: &str| {
        for n in 0..128 {
            writeln!(text,"          {t}{prefix}p{n} = llvm.getelementptr {t}out[{n}] : (!llvm.ptr) -> !llvm.ptr, i64
          llvm.store volatile {t}zero, {t}{prefix}p{n} {{alignment = 1 : i64}} : i64, !llvm.ptr").unwrap();
        }
    };
    writeln!(text, "        }} else {{").unwrap();
    clear(text, "err");
    writeln!(text, "        }}").unwrap();
    for (slot, count) in [("d", 8), ("r", 128)] {
        for n in 0..count {
            writeln!(text,"        llvm.store volatile {t}zero, {t}{slot}{n} {{alignment = 8 : i64}} : i64, !llvm.ptr").unwrap();
        }
    }
    writeln!(
        text,
        "        scf.yield {t}rax : i64
      }} else {{"
    )
    .unwrap();
    clear(text, "bad");
    writeln!(
        text,
        "        scf.yield {t}err : i64
      }}
      scf.yield {t}status : i64
    }} else {{
      scf.yield {t}err : i64
    }}"
    )
    .unwrap();
}
