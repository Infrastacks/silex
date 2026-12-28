//! Device text targets. The PTX ABI uses one 64-bit word per flattened argument.
use silex_ir::IrType;
use silex_ir::{IrFunction, IrInst as I, IrProgram, IrTerminator as T, Linkage, Value, verify_ir};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

fn check_kernels(ir: &IrProgram, target: &str) -> Result<(), String> {
    verify_ir(ir).map_err(|e| e.join("\n"))?;
    if !ir.functions.iter().any(|f| f.linkage == Linkage::GpuKernel) {
        return Err(format!("no kernel fn found for {target} emission"));
    }
    Ok(())
}
fn reg(v: Value) -> String {
    let bank = match v.ty {
        IrType::F32 => "f",
        IrType::F64 => "q",
        _ => "d",
    };
    format!("%{bank}{}", v.id)
}
fn mask(bits: u8) -> u64 {
    u64::MAX >> (64 - bits)
}
fn wipe(text: &mut String, f: &IrFunction, exit: bool) {
    let phase = if exit { "EXIT" } else { "ENTRY" };
    if exit {
        text.push_str(" bar.sync 0;\n");
    }
    for l in f.locals.iter().filter(|l| l.shared) {
        let id = l.ptr.id;
        let volatile = if exit { ".volatile" } else { "" };
        writeln!(text," mov.u32 %r, %tid.x;\n mov.u32 %step, %ntid.x;\n{phase}{id}:\n setp.ge.u32 %p, %r, {};\n @%p bra {phase}DONE{id};\n cvt.u64.u32 %a, %r;\n add.u64 %a, %a, {};\n st{volatile}.u8 [%a], 0;\n add.u32 %r, %r, %step;\n bra {phase}{id};\n{phase}DONE{id}:",l.size,reg(l.ptr)).unwrap();
    }
    if !exit {
        text.push_str(" bar.sync 0;\n");
    }
}

fn ptx_body(
    text: &mut String,
    function: &IrFunction,
    dims: Option<&BTreeSet<u64>>,
) -> Result<(), String> {
    let globals = function.kernel_addresses();
    let max_args = function
        .blocks
        .iter()
        .map(|b| b.params.len())
        .max()
        .unwrap_or(0);
    if max_args > 0 {
        writeln!(
            text,
            " .reg .b64 %edge<{max_args}>;\n .reg .b32 %small<{max_args}>;"
        )
        .unwrap();
    }
    let count = function
        .params
        .iter()
        .chain(function.locals.iter().map(|l| &l.ptr))
        .chain(function.blocks.iter().flat_map(|b| {
            b.params
                .iter()
                .chain(b.insts.iter().flat_map(|i| &i.outputs))
        }))
        .map(|v| v.id)
        .max()
        .unwrap_or(0)
        + 1;
    writeln!(
        text,
        " .reg .b64 %d<{count}>;\n .reg .b64 %a, %b, %hi, %raw;\n .reg .f32 %f<{count}>;\n .reg .f64 %q<{count}>;\n .reg .b32 %r, %step;\n .reg .pred %failed;\n .reg .pred %p;"
    )
    .unwrap();
    let shared = function.locals.iter().any(|l| l.shared);
    for l in &function.locals {
        let space = if l.shared { "shared" } else { "local" };
        writeln!(
            text,
            " .{space} .align {} .b8 slot{}[{}];",
            l.align, l.ptr.id, l.size
        )
        .unwrap();
    }
    for dim in ["ntid.y", "ntid.z", "nctaid.y", "nctaid.z"] {
        writeln!(
            text,
            " mov.u32 %r, %{dim};\n setp.ne.u32 %p, %r, 1;\n @%p trap;"
        )
        .unwrap();
    }
    // A mixed-size entry still relies on the largest proven block and
    // shuffle kernels require complete warps.
    if let Some(set) = dims.filter(|set| set.len() > 1 && !set.contains(&0)) {
        writeln!(
            text,
            " mov.u32 %r, %ntid.x;\n setp.gt.u32 %p, %r, {};\n @%p trap;",
            set.last().unwrap()
        )
        .unwrap();
    }
    if requires_warp(function) {
        text.push_str(
            " mov.u32 %r, %ntid.x;\n and.b32 %r, %r, 31;\n setp.ne.u32 %p, %r, 0;\n @%p trap;\n",
        );
    }
    for v in &function.params {
        writeln!(text, " ld.param.u64 {}, [arg{}];", reg(*v), v.id).unwrap();
        if v.ty.bits() < 64 {
            writeln!(text, " and.b64 {0}, {0}, {1};", reg(*v), mask(v.ty.bits())).unwrap();
        }
    }
    for l in &function.locals {
        let space = if l.shared { "shared" } else { "local" };
        writeln!(text, " cvta.{space}.u64 {}, slot{};", reg(l.ptr), l.ptr.id).unwrap();
    }
    if shared {
        wipe(text, function, false);
    }
    for (id, b) in function.blocks.iter().enumerate() {
        writeln!(text, "L{id}:").unwrap();
        for i in &b.insts {
            let output = i.outputs.first().copied();
            let dest = output.map(reg).unwrap_or_default();
            let bits = output.map_or(64, |v| v.ty.bits());
            let mem = |v: Value| match globals.get(&v.id) {
                Some(true) => Ok(".global"),
                Some(false) => Ok(""),
                None => Err("unknown PTX address provenance"),
            };
            let line = match i.kind {
                I::GpuMmaStep(a, b, c) => {
                    format!("fma.rn.f32 {dest}, {}, {}, {};", reg(a), reg(b), reg(c))
                }
                I::GpuBarrier => "bar.sync 0;".into(),
                I::GpuWarpShuffleXor(x, y) => format!(
                    "cvt.u32.u64 %r, {};\n shfl.sync.bfly.b32 {dest}, {}, %r, 31, 0xffffffff;",
                    reg(y),
                    reg(x)
                ),
                I::Load(p, o) if output.unwrap().ty.float() => {
                    format!("ld{}.f{bits} {dest}, [{}{o:+}];", mem(p)?, reg(p))
                }
                I::Store(v, p, o) if v.ty.float() => format!(
                    "st{}.f{} [{}{o:+}], {};",
                    mem(p)?,
                    v.ty.bits(),
                    reg(p),
                    reg(v)
                ),
                I::Binary(op @ ("fadd" | "fsub" | "fmul" | "fdiv"), x, y) => {
                    format!("{}.rn.f{bits} {dest}, {}, {};", &op[1..], reg(x), reg(y))
                }
                I::Compare(op, x, y) if x.ty.float() => {
                    let cc = match op {
                        "une" => "neu",
                        "oeq" => "eq",
                        "olt" => "lt",
                        "ogt" => "gt",
                        "ole" => "le",
                        "oge" => "ge",
                        _ => return Err("E0604: unsupported floating comparison".into()),
                    };
                    format!(
                        "setp.{cc}.f{} %p, {}, {};\n selp.u64 {dest}, 1, 0, %p;",
                        x.ty.bits(),
                        reg(x),
                        reg(y)
                    )
                }
                I::Cast("bitcast", v) if v.ty.float() && bits == 32 => {
                    format!("mov.b32 %r, {};\n cvt.u64.u32 {dest}, %r;", reg(v))
                }
                I::Cast("bitcast", v) if output.unwrap().ty.float() && bits == 32 => {
                    format!("cvt.u32.u64 %r, {};\n mov.b32 {dest}, %r;", reg(v))
                }
                I::Cast("bitcast", v) if bits == 64 => format!("mov.b64 {dest}, {};", reg(v)),
                I::Cast(op @ ("sitofp" | "uitofp"), v) => format!(
                    "cvt.u32.u64 %r, {};\n cvt.rn.f{bits}.{}32 {dest}, %r;",
                    reg(v),
                    &op[..1]
                ),
                I::Cast("sqrt", v) => format!("sqrt.rn.f{bits} {dest}, {};", reg(v)),
                I::Cast("fpext", v) => format!("cvt.f64.f32 {dest}, {};", reg(v)),
                I::Cast("fptrunc", v) => format!("cvt.rn.f32.f64 {dest}, {};", reg(v)),
                I::Cast("sat", v) => format!(
                    "cvt.rzi.s32.f32 %r, {};\n setp.nan.f32 %p, {}, {};\n selp.u32 %r, 0, %r, %p;\n cvt.u64.u32 {dest}, %r;",
                    reg(v),
                    reg(v),
                    reg(v)
                ),
                I::Cast("fneg", v) => format!("neg.f{bits} {dest}, {};", reg(v)),
                I::Select(c, x, y) if x.ty.float() => format!(
                    "setp.ne.u64 %p, {}, 0;\n selp.f{bits} {dest}, {}, {}, %p;",
                    reg(c),
                    reg(x),
                    reg(y)
                ),
                I::Const(n) => format!("mov.u64 {dest}, {};", n.cast_unsigned() & mask(bits)),
                I::GpuThreadIdX | I::GpuBlockIdX | I::GpuBlockDimX | I::GpuGridDimX => {
                    let special = match i.kind {
                        I::GpuThreadIdX => "tid",
                        I::GpuBlockIdX => "ctaid",
                        I::GpuBlockDimX => "ntid",
                        _ => "nctaid",
                    };
                    format!("mov.u32 %r, %{special}.x;\n cvt.u64.u32 {dest}, %r;")
                }
                I::Load(p, o) => format!("ld{}.u{bits} {dest}, [{}{o:+}];", mem(p)?, reg(p)),
                I::Store(v, p, o) => format!(
                    "st{}.u{} [{}{o:+}], {};",
                    mem(p)?,
                    v.ty.bits(),
                    reg(p),
                    reg(v)
                ),
                I::TrapIf { cond, .. } => {
                    format!("setp.ne.u64 %p, {}, 0;\n @%p bra FAIL;", reg(cond))
                }
                I::BoundsCheck { .. } => continue,
                I::Binary(op, x, y) => {
                    let op = match op {
                        "add" => "add.u64",
                        "sub" => "sub.u64",
                        "mul" => "mul.lo.u64",
                        "and" => "and.b64",
                        "or" => "or.b64",
                        "xor" => "xor.b64",
                        "udiv" => "div.u64",
                        "urem" => "rem.u64",
                        "shl" | "lshr" | "ashr" => {
                            let kind = match op {
                                "shl" => "shl.b64",
                                "ashr" => "shr.s64",
                                _ => "shr.u64",
                            };
                            extend(text, x, "%a", op == "ashr");
                            writeln!(
                                text,
                                " cvt.u32.u64 %r, {};\n {kind} {dest}, %a, %r;",
                                reg(y)
                            )
                            .unwrap();
                            if bits < 64 {
                                writeln!(text, " and.b64 {dest}, {dest}, {};", mask(bits)).unwrap();
                            }
                            continue;
                        }
                        "sdiv" | "srem" => {
                            extend(text, x, "%a", true);
                            extend(text, y, "%b", true);
                            let op = if op == "sdiv" { "div" } else { "rem" };
                            writeln!(
                                text,
                                " {op}.s64 {dest}, %a, %b;\n and.b64 {dest}, {dest}, {};",
                                mask(bits)
                            )
                            .unwrap();
                            continue;
                        }
                        _ => return Err(format!("unsupported PTX operation {op}")),
                    };
                    format!("{op} {dest}, {}, {};", reg(x), reg(y))
                }
                I::Compare(op, x, y) => {
                    let signed = op.starts_with('s');
                    extend(text, x, "%a", signed);
                    extend(text, y, "%b", signed);
                    let cc = op.trim_start_matches(['u', 's']);
                    let ty = if signed { "s64" } else { "u64" };
                    format!("setp.{cc}.{ty} %p, %a, %b;\n selp.u64 {dest}, 1, 0, %p;")
                }
                I::Checked(op, x, y) => {
                    let signed = op.starts_with('s');
                    extend(text, x, "%a", signed);
                    extend(text, y, "%b", signed);
                    let op = &op[1..];
                    let ins = if op == "mul" { "mul.lo" } else { op };
                    writeln!(
                        text,
                        " {ins}.u64 %raw, %a, %b;\n and.b64 {dest}, %raw, {};",
                        mask(bits)
                    )
                    .unwrap();
                    if bits < 64 {
                        extend(text, i.outputs[0], "%hi", signed);
                        writeln!(text, " setp.ne.u64 %p, %raw, %hi;").unwrap();
                    } else if op == "mul" {
                        let ty = if signed { "s64" } else { "u64" };
                        writeln!(text, " mul.hi.{ty} %hi, %a, %b;").unwrap();
                        if signed {
                            text.push_str(
                                " shr.s64 %raw, %raw, 63;\n setp.ne.u64 %p, %hi, %raw;\n",
                            );
                        } else {
                            text.push_str(" setp.ne.u64 %p, %hi, 0;\n");
                        }
                    } else if signed {
                        let rhs = if op == "add" { "%raw" } else { "%a" };
                        writeln!(text," xor.b64 %hi, %a, %raw;\n xor.b64 %b, %b, {rhs};\n and.b64 %hi, %hi, %b;\n setp.lt.s64 %p, %hi, 0;").unwrap();
                    } else if op == "add" {
                        text.push_str(" setp.lt.u64 %p, %raw, %a;\n");
                    } else {
                        text.push_str(" setp.lt.u64 %p, %a, %b;\n");
                    }
                    format!("selp.u64 {}, 1, 0, %p;", reg(i.outputs[1]))
                }
                I::Cast(op @ ("trunc" | "zext" | "sext" | "bitcast"), v) => {
                    extend(text, v, "%a", op == "sext");
                    format!("mov.u64 {dest}, %a;")
                }
                I::Cast(op, _) => return Err(format!("unsupported PTX cast {op}")),
                I::Select(c, x, y) => format!(
                    "setp.ne.u64 %p, {}, 0;\n selp.u64 {dest}, {}, {}, %p;",
                    reg(c),
                    reg(x),
                    reg(y)
                ),
                _ => return Err(format!("unsupported PTX instruction {:?}", i.kind)),
            };
            writeln!(text, " {line}").unwrap();
            if bits < 64 && !output.unwrap().ty.float() {
                writeln!(text, " and.b64 {dest}, {dest}, {};", mask(bits)).unwrap();
            }
        }
        let term = b.term.as_ref().unwrap();
        let edge = |text: &mut String, (to, args): &silex_ir::Edge| {
            // Each edge is a parallel assignment, including loop-carried swaps.
            for (index, v) in args.iter().enumerate() {
                if v.ty == IrType::F32 {
                    writeln!(text, " mov.b32 %small{index}, {};", reg(*v)).unwrap();
                } else {
                    writeln!(text, " mov.u64 %edge{index}, {};", reg(*v)).unwrap();
                }
            }
            for (index, v) in function.blocks[*to].params.iter().enumerate() {
                if v.ty == IrType::F32 {
                    writeln!(text, " mov.b32 {}, %small{index};", reg(*v)).unwrap();
                } else {
                    writeln!(text, " mov.u64 {}, %edge{index};", reg(*v)).unwrap();
                }
            }
            writeln!(text, " bra L{to};").unwrap();
        };
        match term {
            T::Jump(target) => edge(text, target),
            T::Branch(cond, yes, no) => {
                writeln!(
                    text,
                    " setp.ne.u64 %p, {}, 0;\n @%p bra THEN{id};",
                    reg(*cond)
                )
                .unwrap();
                edge(text, no);
                writeln!(text, "THEN{id}:").unwrap();
                edge(text, yes);
            }
            T::Trap if shared => text.push_str(" bra FAIL;\n"),
            T::Return(_) if shared => text.push_str(" mov.pred %failed, 0;\n bra WIPE;\n"),
            T::Trap => text.push_str(" trap;\n"),
            T::Return(_) => text.push_str(" ret;\n"),
        }
    }
    if shared {
        text.push_str("FAIL:\n mov.pred %failed, 1;\nWIPE:\n");
        wipe(text, function, true);
        text.push_str(" bar.sync 0;\n @%failed trap;\n ret;\n}\n");
    } else {
        text.push_str("FAIL:\n trap;\n}\n");
    }
    Ok(())
}
fn extend(s: &mut String, v: Value, d: &str, signed: bool) {
    let shift = 64 - v.ty.bits();
    if signed && shift > 0 {
        writeln!(
            s,
            " shl.b64 {d}, {}, {shift};\n shr.s64 {d}, {d}, {shift};",
            reg(v)
        )
        .unwrap();
    } else {
        writeln!(s, " mov.u64 {d}, {};", reg(v)).unwrap();
    }
}
pub(super) fn workgroup_sizes(ir: &IrProgram) -> BTreeMap<usize, BTreeSet<u32>> {
    collect_workgroup_sizes(ir, |n| u32::try_from(n).unwrap_or(0))
}

fn collect_workgroup_sizes<T: Ord + Default>(
    ir: &IrProgram,
    convert: impl Fn(i64) -> T,
) -> BTreeMap<usize, BTreeSet<T>> {
    let mut sizes = BTreeMap::<_, BTreeSet<_>>::new();
    for f in &ir.functions {
        let insts = || f.blocks.iter().flat_map(|b| &b.insts);
        let constants: BTreeMap<_, _> = insts()
            .filter_map(|i| match i.kind {
                I::Const(n) => Some((i.outputs[0].id, n)),
                _ => None,
            })
            .collect();
        for i in insts() {
            if let I::GpuLaunch {
                kernel, block_x, ..
            } = i.kind
            {
                let n = constants
                    .get(&block_x.id)
                    .copied()
                    .map(&convert)
                    .unwrap_or_default();
                sizes.entry(kernel).or_default().insert(n);
            }
        }
    }
    sizes
}
fn checked_workgroup_sizes(ir: &IrProgram) -> Result<BTreeMap<usize, BTreeSet<u64>>, String> {
    // block_x is a 64-bit usize. Check it before narrowing or merging launch sizes.
    let sizes = collect_workgroup_sizes(ir, i64::cast_unsigned);
    if let Some(n) = sizes
        .values()
        .filter_map(BTreeSet::last)
        .find(|&&n| n > 1024)
    {
        return Err(format!("PTX block_x {n} exceeds the maximum of 1024"));
    }
    Ok(sizes)
}

fn requires_warp(f: &IrFunction) -> bool {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .any(|i| matches!(i.kind, I::GpuWarpShuffleXor(..)))
}

pub fn emit_ptx(ir: &IrProgram) -> Result<String, String> {
    emit_ptx_with_metadata(ir).map(|(text, _)| text)
}

/// Return PTX and its JSON kernel array from the same emission pass.
pub fn emit_ptx_with_metadata(ir: &IrProgram) -> Result<(String, String), String> {
    use silex_ir::GpuParamKind;
    let mut json = silex_diag::json::JsonWriter::new();
    json.begin_array();
    if ir.target_layout.is_32bit() {
        return Err("E0604_UNSUPPORTED_TARGET: GPU emission requires a 64-bit target".into());
    }
    let mut s = String::from(".version 8.0\n.target sm_80\n.address_size 64\n");
    check_kernels(ir, "PTX")?;
    let sizes = checked_workgroup_sizes(ir)?;
    for (id, f) in ir
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.linkage == Linkage::GpuKernel)
    {
        // Validate the final symbol, including any collision suffix from lowering.
        if !(1..=256).contains(&f.name.len())
            || !f.name.bytes().enumerate().all(|(i, c)| {
                c == b'_' || c.is_ascii_alphabetic() || (i != 0 && c.is_ascii_digit())
            })
        {
            return Err(
                "invalid PTX entry name: expected an ASCII identifier of 1..256 bytes".into(),
            );
        }
        let dims = sizes.get(&id);
        let params = f
            .params
            .iter()
            .map(|v| format!(".param .u64 arg{}", v.id))
            .collect::<Vec<_>>()
            .join(", ");
        let fixed = dims.filter(|set| !set.contains(&0));
        let req = fixed
            .filter(|set| set.len() == 1)
            .and_then(BTreeSet::first)
            .copied()
            .unwrap_or(0);
        let max = fixed
            .filter(|set| set.len() > 1)
            .and_then(BTreeSet::last)
            .copied()
            .unwrap_or(1024);
        let warp = requires_warp(f);
        let directive = if req != 0 {
            format!(".reqntid {req},1,1")
        } else {
            ".maxntid 1024,1,1".into()
        };
        let mut line = format!(
            "// silex.abi.v2 {} block={req}:{max}:{} ",
            f.name,
            u8::from(warp)
        );
        let args = f.gpu_args()?;
        if args.is_empty() {
            line.push_str("none");
        }
        json.begin_object();
        json.field_str("entry", &f.name);
        json.key("args");
        json.begin_array();
        for (i, arg) in args.iter().enumerate() {
            if i != 0 {
                line.push(',');
            }
            let (token, kind) = match arg.kind {
                GpuParamKind::SliceRo => ("ro", "slice_ro"),
                GpuParamKind::SliceRw => ("rw", "slice_rw"),
                GpuParamKind::ScalarU64 => ("u64", "scalar_u64"),
            };
            line.push_str(token);
            if arg.elem_bytes != 0 {
                write!(line, "{}", arg.elem_bytes).unwrap();
            }
            json.begin_object();
            json.field_str("name", &arg.name);
            json.field_str("kind", kind);
            json.field_u64("elem_bytes", arg.elem_bytes);
            json.end_object();
        }
        json.end_array();
        json.field_str("abi_line", &line);
        json.field_usize("flattened_param_words", f.params.len());
        json.field_u64(
            "static_shared_bytes",
            f.locals.iter().filter(|l| l.shared).map(|l| l.size).sum(),
        );
        json.field_u64("required_block_x", req);
        json.field_u64("max_block_x", max);
        json.field_bool("requires_warp_multiple", warp);
        json.end_object();
        writeln!(s, "{line}").unwrap();
        writeln!(s, ".visible .entry {}({params})\n{directive} {{", f.name).unwrap();
        ptx_body(&mut s, &f.scalar_kernel()?, dims)?;
    }
    json.end_array();
    Ok((s, json.finish()))
}

mod spirv;
pub use spirv::{SpirvKernelAbiRecord, emit_spirv_mlir, emit_spirv_mlir_with_metadata};
