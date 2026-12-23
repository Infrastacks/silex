//! Device text targets. The PTX ABI uses one 64-bit word per flattened argument.
use silex_ir::{IrFunction, IrInst as I, IrProgram, IrTerminator as T, Linkage, Value, verify_ir};
use std::fmt::Write;

fn kernels<'a>(ir: &'a IrProgram, target: &str) -> Result<Vec<&'a IrFunction>, String> {
    verify_ir(ir).map_err(|e| e.join("\n"))?;
    let list: Vec<_> = ir
        .functions
        .iter()
        .filter(|f| f.linkage == Linkage::GpuKernel)
        .collect();
    if list.is_empty() {
        return Err(format!("no kernel fn found for {target} emission"));
    }
    Ok(list)
}
fn reg(v: Value) -> String {
    format!("%d{}", v.id)
}
fn mask(bits: u8) -> u64 {
    u64::MAX >> (64 - bits)
}
fn ptx_body(text: &mut String, function: &IrFunction) -> Result<(), String> {
    let globals = function.kernel_addresses();
    let max_args = function
        .blocks
        .iter()
        .map(|b| b.params.len())
        .max()
        .unwrap_or(0);
    if max_args > 0 {
        writeln!(text, " .reg .b64 %edge<{max_args}>;").unwrap();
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
        " .reg .b64 %d<{count}>;\n .reg .b64 %a, %b, %hi, %raw;\n .reg .b32 %r;\n .reg .pred %p;"
    )
    .unwrap();
    for l in &function.locals {
        writeln!(
            text,
            " .local .align {} .b8 slot{}[{}];",
            l.align, l.ptr.id, l.size
        )
        .unwrap();
    }
    for v in &function.params {
        writeln!(text, " ld.param.u64 {}, [arg{}];", reg(*v), v.id).unwrap();
        if v.ty.bits() < 64 {
            writeln!(text, " and.b64 {0}, {0}, {1};", reg(*v), mask(v.ty.bits())).unwrap();
        }
    }
    for l in &function.locals {
        writeln!(text, " cvta.local.u64 {}, slot{};", reg(l.ptr), l.ptr.id).unwrap();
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
                I::Cast(op, v) => {
                    extend(text, v, "%a", op == "sext");
                    format!("mov.u64 {dest}, %a;")
                }
                I::Select(c, x, y) => format!(
                    "setp.ne.u64 %p, {}, 0;\n selp.u64 {dest}, {}, {}, %p;",
                    reg(c),
                    reg(x),
                    reg(y)
                ),
                _ => return Err(format!("unsupported PTX instruction {:?}", i.kind)),
            };
            writeln!(text, " {line}").unwrap();
            if bits < 64 {
                writeln!(text, " and.b64 {dest}, {dest}, {};", mask(bits)).unwrap();
            }
        }
        let term = b.term.as_ref().unwrap();
        let edge = |text: &mut String, (to, args): &silex_ir::Edge| {
            // Each edge is a parallel assignment, including loop-carried swaps.
            for (index, v) in args.iter().enumerate() {
                writeln!(text, " mov.u64 %edge{index}, {};", reg(*v)).unwrap();
            }
            for (index, v) in function.blocks[*to].params.iter().enumerate() {
                writeln!(text, " mov.u64 {}, %edge{index};", reg(*v)).unwrap();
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
            T::Trap => text.push_str(" trap;\n"),
            T::Return(_) => text.push_str(" ret;\n"),
        }
    }
    text.push_str("FAIL:\n trap;\n}\n");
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
pub fn emit_ptx(ir: &IrProgram) -> Result<String, String> {
    if ir.target_layout.is_32bit() {
        return Err("E0604_UNSUPPORTED_TARGET: GPU emission requires a 64-bit target".into());
    }
    let mut s = String::from(".version 8.0\n.target sm_80\n.address_size 64\n");
    for f in kernels(ir, "PTX")? {
        let params = f
            .params
            .iter()
            .map(|v| format!(".param .u64 arg{}", v.id))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(s, ".visible .entry {}({params}) {{", f.name).unwrap();
        ptx_body(&mut s, f)?;
    }
    Ok(s)
}

mod spirv;
pub use spirv::emit_spirv_mlir;
