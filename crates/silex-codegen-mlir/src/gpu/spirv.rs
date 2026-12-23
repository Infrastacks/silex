//! Logical shader ABI. Each flattened argument has its own storage buffer
//! binding in set 0. Scalars and lengths occupy word zero. Slice elements
//! occupy one 64-bit word each, with the payload in the low bits.
use super::{I, T, kernels};
use silex_ir::{Instruction, IrFunction, IrProgram, Value};
use std::{collections::BTreeMap, fmt::Write};

const BUFFER: &str =
    "!spirv.ptr<!spirv.struct<(!spirv.rtarray<i64, stride=8> [0])>, StorageBuffer>";
const BUILTINS: [&str; 3] = ["LocalInvocationId", "WorkgroupId", "NumWorkgroups"];

struct Shader<'a> {
    f: &'a IrFunction,
    text: String,
    // Keep the logical buffer identity separate from its byte offset.
    bases: BTreeMap<usize, usize>,
    serial: usize,
}
impl Shader<'_> {
    fn init(&mut self, size: u32) {
        let text = &mut self.text;
        for l in &self.f.locals {
            writeln!(
                text,
                "    {} = spirv.Variable : !spirv.ptr<i{}, Function>",
                l.ptr,
                l.size * 8
            )
            .unwrap();
        }
        for b in BUILTINS {
            writeln!(text,"    %p{b} = spirv.mlir.addressof @{b} : !spirv.ptr<vector<3xi32>, Input>\n    %v{b} = spirv.Load \"Input\" %p{b} : vector<3xi32>\n    %x{b} = spirv.CompositeExtract %v{b}[0 : i32] : vector<3xi32>").unwrap();
        }
        // WorkgroupSize is constant for this entry point, not an Input variable.
        writeln!(text, "    %WorkgroupSize = spirv.Constant dense<[{size}, 1, 1]> : vector<3xi32>\n    %xWorkgroupSize = spirv.CompositeExtract %WorkgroupSize[0 : i32] : vector<3xi32>\n    %zero = spirv.Constant 0 : i32\n    %one_i8 = spirv.Constant 1 : i8\n    %zero_i8 = spirv.Constant 0 : i8").unwrap();
        for (v, pointer) in self.f.params.iter().zip(&self.f.pointers) {
            writeln!(
                text,
                "    {v}buf = spirv.mlir.addressof @{}_arg{} : {BUFFER}",
                self.f.name, v.id
            )
            .unwrap();
            if *pointer {
                self.bases.insert(v.id, v.id);
                writeln!(text, "    {v} = spirv.Constant 0 : i64").unwrap();
            } else {
                writeln!(
                    text,
                    "    {v}ptr = spirv.AccessChain {v}buf[%zero, %zero] : {BUFFER}, i32, i32"
                )
                .unwrap();
                if v.ty.bits() == 64 {
                    writeln!(text, "    {v} = spirv.Load \"StorageBuffer\" {v}ptr : i64").unwrap();
                } else {
                    writeln!(text,"    {v}raw = spirv.Load \"StorageBuffer\" {v}ptr : i64\n    {v} = spirv.UConvert {v}raw : i64 to {}",v.ty).unwrap();
                }
            }
        }
    }
    fn memory(&mut self, addr: Value, v: Value, store: bool) -> Result<(), String> {
        let text = &mut self.text;
        if let Some(base) = self.bases.get(&addr.id) {
            let key = self.serial;
            writeln!(text,"    %size{key} = spirv.Constant {} : i64\n    %idx{key} = spirv.UDiv {addr}, %size{key} : i64\n    %addr{key} = spirv.AccessChain %v{base}buf[%zero, %idx{key}] : {BUFFER}, i32, i64",v.ty.bytes()).unwrap();
            if store {
                let value = if v.ty.bits() == 64 {
                    v.to_string()
                } else {
                    writeln!(
                        text,
                        "    %wide{key} = spirv.UConvert {v} : {} to i64",
                        v.ty
                    )
                    .unwrap();
                    format!("%wide{key}")
                };
                writeln!(
                    text,
                    "    spirv.Store \"StorageBuffer\" %addr{key}, {value} : i64"
                )
                .unwrap();
            } else if v.ty.bits() == 64 {
                writeln!(
                    text,
                    "    {v} = spirv.Load \"StorageBuffer\" %addr{key} : i64"
                )
                .unwrap();
            } else {
                writeln!(text,"    {v}raw = spirv.Load \"StorageBuffer\" %addr{key} : i64\n    {v} = spirv.UConvert {v}raw : i64 to {}",v.ty).unwrap();
            }
        } else if self
            .f
            .locals
            .iter()
            .any(|l| l.ptr == addr && l.size == u64::from(v.ty.bytes()))
        {
            if store {
                writeln!(text, "    spirv.Store \"Function\" {addr}, {v} : {}", v.ty).unwrap();
            } else {
                writeln!(text, "    {v} = spirv.Load \"Function\" {addr} : {}", v.ty).unwrap();
            }
        } else {
            return Err("unsupported SPIR-V pointer provenance".into());
        }
        Ok(())
    }
    fn instruction(&mut self, i: &Instruction) -> Result<(), String> {
        self.serial += 1;
        let key = self.serial;
        let text = &mut self.text;
        match i.kind {
            I::BoundsCheck { .. } => (),
            I::Load(addr, 0) => self.memory(addr, i.outputs[0], false)?,
            I::Store(v, addr, 0) => self.memory(addr, v, true)?,
            I::TrapIf { cond, .. } => {
                let cond = predicate(text, cond, key);
                // Abort this invocation before any subsequent access.
                writeln!(text,"    spirv.mlir.selection {{\n      spirv.BranchConditional {cond}, ^fail{key}, ^merge{key}\n    ^fail{key}:\n      spirv.Return\n    ^merge{key}:\n      spirv.mlir.merge\n    }}").unwrap();
            }
            I::Const(n) => {
                let v = i.outputs[0];
                writeln!(text, "    {v} = spirv.Constant {n} : {}", v.ty).unwrap();
            }
            I::GpuThreadIdX | I::GpuBlockIdX | I::GpuBlockDimX | I::GpuGridDimX => {
                let name = match i.kind {
                    I::GpuThreadIdX => BUILTINS[0],
                    I::GpuBlockIdX => BUILTINS[1],
                    I::GpuBlockDimX => "WorkgroupSize",
                    _ => BUILTINS[2],
                };
                writeln!(
                    text,
                    "    {} = spirv.UConvert %x{name} : i32 to i64",
                    i.outputs[0]
                )
                .unwrap();
            }
            I::Cast(op, x) => {
                let out = i.outputs[0];
                let cast = if op == "sext" { "SConvert" } else { "UConvert" };
                writeln!(
                    text,
                    "    {out} = spirv.{cast} {x} : {} to {}",
                    x.ty, out.ty
                )
                .unwrap();
            }
            I::Compare(op, x, y) => {
                let cmp = match op {
                    "eq" => "IEqual",
                    "ne" => "INotEqual",
                    "ult" => "ULessThan",
                    "ule" => "ULessThanEqual",
                    "ugt" => "UGreaterThan",
                    "uge" => "UGreaterThanEqual",
                    "slt" => "SLessThan",
                    "sle" => "SLessThanEqual",
                    "sgt" => "SGreaterThan",
                    "sge" => "SGreaterThanEqual",
                    _ => return Err("invalid comparison".into()),
                };
                writeln!(
                    text,
                    "    %cmp{key} = spirv.{cmp} {x}, {y} : {}\n    {} = spirv.Select %cmp{key}, %one_i8, %zero_i8 : i1, i8",
                    x.ty,i.outputs[0]
                )
                .unwrap();
            }
            I::Binary(op, x, y) | I::Checked(op, x, y) => {
                let out = i.outputs[0];
                let ty = x.ty;
                let name = match op {
                    "add" | "uadd" | "sadd" => "IAdd",
                    "sub" | "usub" | "ssub" => "ISub",
                    "mul" | "umul" | "smul" => "IMul",
                    "and" => "BitwiseAnd",
                    "or" => "BitwiseOr",
                    "xor" => "BitwiseXor",
                    "udiv" => "UDiv",
                    "urem" => "UMod",
                    "sdiv" => "SDiv",
                    "srem" => "SRem",
                    _ => return Err(format!("unsupported SPIR-V arithmetic {op}")),
                };
                if op == "add"
                    && let Some(&base) = self.bases.get(&x.id)
                {
                    self.bases.insert(out.id, base);
                }
                writeln!(text, "    {out} = spirv.{name} {x}, {y} : {ty}").unwrap();
                if let Some(flag) = i.outputs.get(1) {
                    let result = match op {
                        "uadd" => writeln!(
                            text,
                            "    %overflow{key} = spirv.ULessThan {out}, {x} : {ty}"
                        ),
                        "usub" => {
                            writeln!(text, "    %overflow{key} = spirv.ULessThan {x}, {y} : {ty}")
                        }
                        "umul" | "smul" => {
                            let mul = if op == "umul" {
                                "UMulExtended"
                            } else {
                                "SMulExtended"
                            };
                            writeln!(text,"    {out}pair = \"spirv.{mul}\"({x}, {y}) : ({ty}, {ty}) -> !spirv.struct<({ty}, {ty})>\n    {out}hi = spirv.CompositeExtract {out}pair[1 : i32] : !spirv.struct<({ty}, {ty})>").unwrap();
                            if op == "umul" {
                                writeln!(text, "    {out}ext = spirv.Constant 0 : {ty}").unwrap();
                            } else {
                                writeln!(text,"    {out}shift = spirv.Constant {} : {ty}\n    {out}ext = spirv.ShiftRightArithmetic {out}, {out}shift : {ty}, {ty}",ty.bits()-1).unwrap();
                            }
                            writeln!(
                                text,
                                "    %overflow{key} = spirv.INotEqual {out}hi, {out}ext : {ty}"
                            )
                        }
                        "sadd" | "ssub" => {
                            let rhs = if op == "sadd" { out } else { x };
                            writeln!(
                                text,
                                "    {out}a = spirv.BitwiseXor {x}, {out} : {ty}\n    {out}b = spirv.BitwiseXor {y}, {rhs} : {ty}\n    {out}sign = spirv.BitwiseAnd {out}a, {out}b : {ty}\n    {out}zero = spirv.Constant 0 : {ty}\n    %overflow{key} = spirv.SLessThan {out}sign, {out}zero : {ty}"
                            )
                        }
                        _ => return Err("unsupported SPIR-V overflow check".into()),
                    };
                    result.unwrap();
                    writeln!(
                        text,
                        "    {flag} = spirv.Select %overflow{key}, %one_i8, %zero_i8 : i1, i8"
                    )
                    .unwrap();
                }
            }
            _ => return Err(format!("unsupported SPIR-V instruction {:?}", i.kind)),
        }
        Ok(())
    }
    // The prototype accepts straight-line regions and if/else diamonds. Reject
    // other CFGs before emission instead of silently dropping an edge.
    fn body(&mut self) -> Result<(), String> {
        let mut id = 0;
        let mut seen = std::collections::BTreeSet::new();
        while seen.insert(id) {
            let b = &self.f.blocks[id];
            if !b.params.is_empty() {
                return Err("SPIR-V block arguments are unsupported".into());
            }
            for inst in &b.insts {
                self.instruction(inst)?;
            }
            match b.term.as_ref().unwrap() {
                T::Jump((next, _)) => id = *next,
                T::Return(None) => return Ok(()),
                T::Branch(cond, (yes, _), (no, _)) => {
                    self.serial += 1;
                    let cond = predicate(&mut self.text, *cond, self.serial);
                    let arm = |n: usize| {
                        let b = &self.f.blocks[n];
                        if b.params.is_empty()
                            && let Some(T::Jump((to, _))) = &b.term
                        {
                            Some(*to)
                        } else {
                            None
                        }
                    };
                    let Some(join) = arm(*yes).filter(|j| Some(*j) == arm(*no)) else {
                        return Err("SPIR-V requires a structured selection".into());
                    };
                    writeln!(self.text,"    spirv.mlir.selection {{\n      spirv.BranchConditional {cond}, ^yes{id}, ^no{id}").unwrap();
                    for (label, n) in [("yes", *yes), ("no", *no)] {
                        writeln!(self.text, "    ^{label}{id}:").unwrap();
                        for op in &self.f.blocks[n].insts {
                            self.instruction(op)?;
                        }
                        writeln!(self.text, "      spirv.Branch ^join{id}").unwrap();
                    }
                    writeln!(self.text, "    ^join{id}:\n      spirv.mlir.merge\n    }}").unwrap();
                    id = join;
                }
                _ => return Err("unsupported SPIR-V control flow".into()),
            }
        }
        Err("SPIR-V loops are unsupported".into())
    }
}
fn predicate(text: &mut String, v: Value, key: usize) -> String {
    writeln!(text,"    %zero{key} = spirv.Constant 0 : {0}\n    %pred{key} = spirv.INotEqual {v}, %zero{key} : {0}",v.ty).unwrap();
    format!("%pred{key}")
}
fn workgroup_sizes(ir: &IrProgram) -> Result<BTreeMap<usize, u32>, String> {
    let mut sizes = BTreeMap::new();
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
                    .and_then(|n| u32::try_from(*n).ok())
                    .filter(|n| *n > 0)
                    .ok_or("SPIR-V requires a positive constant block_x that fits u32")?;
                if sizes.insert(kernel, n).is_some_and(|old| old != n) {
                    return Err("conflicting SPIR-V block_x values for one kernel".into());
                }
            }
        }
    }
    Ok(sizes)
}
pub fn emit_spirv_mlir(ir: &IrProgram) -> Result<String, String> {
    if ir.target_layout.is_32bit() {
        return Err("E0604_UNSUPPORTED_TARGET: GPU emission requires a 64-bit target".into());
    }
    let mut text = String::from(
        "spirv.module Logical GLSL450 requires #spirv.vce<v1.5, [Shader, Int64, Int8, Int16], []> {\n",
    );
    for b in BUILTINS {
        writeln!(
            text,
            "  spirv.GlobalVariable @{b} built_in(\"{b}\") : !spirv.ptr<vector<3xi32>, Input>"
        )
        .unwrap();
    }
    kernels(ir, "SPIR-V")?;
    let sizes = workgroup_sizes(ir)?;
    for (id, f) in ir
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.linkage == silex_ir::Linkage::GpuKernel)
    {
        let size = sizes.get(&id).copied().unwrap_or(64);
        let mut interface = String::from("@LocalInvocationId, @WorkgroupId, @NumWorkgroups");
        for v in &f.params {
            writeln!(
                text,
                "  spirv.GlobalVariable @{}_arg{} bind(0, {}) : {BUFFER}",
                f.name, v.id, v.id
            )
            .unwrap();
            write!(interface, ", @{}_arg{}", f.name, v.id).unwrap();
        }
        writeln!(text, "  spirv.func @{}() \"None\" {{", f.name).unwrap();
        let mut shader = Shader {
            f,
            text: String::new(),
            bases: BTreeMap::new(),
            serial: 0,
        };
        shader.init(size);
        shader.body()?;
        text.push_str(&shader.text);
        writeln!(text,"    spirv.Return\n  }}\n  spirv.EntryPoint \"GLCompute\" @{}, {interface}\n  spirv.ExecutionMode @{} \"LocalSize\", {size}, 1, 1",f.name,f.name).unwrap();
    }
    text.push_str("}\n");
    Ok(text)
}
