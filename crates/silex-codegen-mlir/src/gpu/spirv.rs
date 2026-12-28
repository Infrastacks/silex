//! Logical shader ABI. Each flattened argument has its own storage buffer
//! binding in set 0. Scalars and lengths occupy word zero. Slice elements
//! occupy one 64-bit word each, with the payload in the low bits.
use super::{I, T, check_kernels};
use silex_ir::{Instruction, IrFunction, IrProgram, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const BUFFER: &str =
    "!spirv.ptr<!spirv.struct<(!spirv.rtarray<i64, stride=8> [0])>, StorageBuffer>";
const READ_ONLY: &str =
    "!spirv.ptr<!spirv.struct<(!spirv.rtarray<i64, stride=8> [0, NonWritable])>, StorageBuffer>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpirvKernelAbiRecord {
    pub name: String,
    pub local_size_x: u64,
    pub shared_bytes: u64,
    pub args: Vec<String>,
}

const BUILTINS: [&str; 3] = ["LocalInvocationId", "WorkgroupId", "NumWorkgroups"];

struct Shader<'a> {
    f: &'a IrFunction,
    buffers: BTreeMap<usize, &'static str>,
    text: String,
    // Keep the logical buffer identity separate from its byte offset.
    bases: BTreeMap<usize, usize>,
    serial: usize,
}
const BARRIER: &str =
    "    spirv.ControlBarrier <Workgroup>, <Workgroup>, <AcquireRelease|WorkgroupMemory>\n";
fn array(l: &silex_ir::Slot) -> String {
    format!(
        "!spirv.ptr<!spirv.array<{} x i{}>, Workgroup>",
        l.size / l.align,
        l.align * 8
    )
}
fn wipe(text: &mut String, f: &IrFunction, key: &str, exit: bool) {
    if !f.locals.iter().any(|l| l.shared) {
        return;
    }
    if exit {
        text.push_str(BARRIER);
    }
    for l in f.locals.iter().filter(|l| l.shared) {
        let id = l.ptr.id;
        let k = format!("z{key}_{id}");
        let width = l.align * 8;
        let volatile = if exit { " [\"Volatile\"]" } else { "" };
        writeln!(
            text,
            "    %{k}len = spirv.Constant {} : i32
    %{k}zero = spirv.Constant 0 : i{width}
    spirv.mlir.loop {{
      spirv.Branch ^{k}head(%xLocalInvocationId : i32)
    ^{k}head(%{k}i: i32):
      %{k}more = spirv.ULessThan %{k}i, %{k}len : i32
      spirv.BranchConditional %{k}more, ^{k}body, ^{k}end
    ^{k}body:
      %{k}ptr = spirv.AccessChain %v{id}buf[%{k}i] : {}, i32
      spirv.Store \"Workgroup\" %{k}ptr, %{k}zero{volatile} : i{width}
      spirv.Branch ^{k}step
    ^{k}step:
      %{k}next = spirv.IAdd %{k}i, %xWorkgroupSize : i32
      spirv.Branch ^{k}head(%{k}next : i32)
    ^{k}end:
      spirv.mlir.merge
    }}",
            l.size / l.align,
            array(l)
        )
        .unwrap();
    }
    if !exit {
        text.push_str(BARRIER);
    }
}
impl Shader<'_> {
    fn init(&mut self, size: u64) {
        let text = &mut self.text;
        for l in self.f.locals.iter().filter(|l| !l.shared) {
            for off in (0..l.size).step_by(usize::try_from(l.align).unwrap()) {
                writeln!(
                    text,
                    "    {}slot{off} = spirv.Variable : !spirv.ptr<i{}, Function>",
                    l.ptr,
                    l.align * 8
                )
                .unwrap();
            }
        }
        for l in self.f.locals.iter().filter(|l| l.shared) {
            let v = l.ptr;
            self.bases.insert(v.id, v.id);
            writeln!(text,"    {v}buf = spirv.mlir.addressof @{}_tile{} : {}\n    {v} = spirv.Constant 0 : i64",self.f.name,v.id,array(l)).unwrap();
        }
        for b in BUILTINS {
            writeln!(text,"    %p{b} = spirv.mlir.addressof @{b} : !spirv.ptr<vector<3xi32>, Input>\n    %v{b} = spirv.Load \"Input\" %p{b} : vector<3xi32>\n    %x{b} = spirv.CompositeExtract %v{b}[0 : i32] : vector<3xi32>").unwrap();
        }
        // LocalSize fixes thread y/z. Reject a multidimensional grid uniformly
        // before any buffer access or workgroup synchronization.
        text.push_str(
            r"    %unitDim = spirv.Constant 1 : i32
    %gridY = spirv.CompositeExtract %vNumWorkgroups[1 : i32] : vector<3xi32>
    %gridZ = spirv.CompositeExtract %vNumWorkgroups[2 : i32] : vector<3xi32>
    %badY = spirv.INotEqual %gridY, %unitDim : i32
    %badZ = spirv.INotEqual %gridZ, %unitDim : i32
    %predBadGrid = spirv.LogicalOr %badY, %badZ : i1
    spirv.mlir.selection {
      spirv.BranchConditional %predBadGrid, ^rejectGrid, ^validGrid
    ^rejectGrid:
      spirv.Return
    ^validGrid:
      spirv.mlir.merge
    }
",
        );
        // WorkgroupSize is constant for this entry point, not an Input variable.
        writeln!(text, "    %WorkgroupSize = spirv.Constant dense<[{size}, 1, 1]> : vector<3xi32>\n    %xWorkgroupSize = spirv.CompositeExtract %WorkgroupSize[0 : i32] : vector<3xi32>\n    %zero = spirv.Constant 0 : i32\n    %one_i8 = spirv.Constant 1 : i8\n    %zero_i8 = spirv.Constant 0 : i8").unwrap();
        for (v, pointer) in self.f.params.iter().zip(&self.f.pointers) {
            let buffer = self.buffers[&v.id];
            writeln!(
                text,
                "    {v}buf = spirv.mlir.addressof @{}_arg{} : {buffer}",
                self.f.name, v.id
            )
            .unwrap();
            if *pointer {
                self.bases.insert(v.id, v.id);
                writeln!(text, "    {v} = spirv.Constant 0 : i64").unwrap();
            } else {
                writeln!(
                    text,
                    "    {v}ptr = spirv.AccessChain {v}buf[%zero, %zero] : {buffer}, i32, i32"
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
    fn memory(&mut self, addr: Value, v: Value, store: bool, offset: i32) -> Result<(), String> {
        let text = &mut self.text;
        let k = self.serial;
        let bits = v.ty.bits();
        if v.ty.vector() {
            return Err("vector storage requires a packed buffer ABI".into());
        }
        let (class, ptr, width) = if let Some(base) = self.bases.get(&addr.id) {
            let address = if offset == 0 {
                addr.to_string()
            } else {
                writeln!(text,"    %delta{k} = spirv.Constant {offset} : i64\n    %lane{k} = spirv.IAdd {addr}, %delta{k} : i64").unwrap();
                format!("%lane{k}")
            };
            writeln!(text,"    %size{k} = spirv.Constant {} : i64\n    %idx{k} = spirv.UDiv {address}, %size{k} : i64",v.ty.bytes()).unwrap();
            if let Some(l) = self.f.locals.iter().find(|l| l.ptr.id == *base) {
                if l.align != u64::from(v.ty.bytes()) {
                    return Err("unsupported shared element width".into());
                }
                writeln!(
                    text,
                    "    %addr{k} = spirv.AccessChain %v{base}buf[%idx{k}] : {}, i64",
                    array(l)
                )
                .unwrap();
                ("Workgroup", format!("%addr{k}"), bits)
            } else {
                let buffer = self.buffers[base];
                writeln!(text,"    %addr{k} = spirv.AccessChain %v{base}buf[%zero, %idx{k}] : {buffer}, i32, i64").unwrap();
                ("StorageBuffer", format!("%addr{k}"), 64)
            }
        } else if self.f.locals.iter().any(|l| {
            l.ptr == addr
                && l.align == u64::from(v.ty.bytes())
                && offset >= 0
                && offset
                    .cast_unsigned()
                    .is_multiple_of(u32::from(v.ty.bytes()))
                && u64::from(offset.cast_unsigned()) < l.size
        }) {
            ("Function", format!("{addr}slot{offset}"), bits)
        } else {
            return Err("unsupported SPIR-V pointer provenance".into());
        };
        if store {
            let mut input = v.to_string();
            if v.ty.float() {
                writeln!(
                    text,
                    "    %bits{k} = spirv.Bitcast {v} : f{bits} to i{bits}"
                )
                .unwrap();
                input = format!("%bits{k}");
            }
            if width != bits {
                writeln!(
                    text,
                    "    %wide{k} = spirv.UConvert {input} : i{bits} to i{width}"
                )
                .unwrap();
                input = format!("%wide{k}");
            }
            writeln!(
                text,
                "    spirv.Store \"{class}\" {ptr}, {input} : i{width}"
            )
            .unwrap();
        } else {
            let raw = if v.ty.float() {
                format!("%bits{k}")
            } else {
                v.to_string()
            };
            if width == bits {
                writeln!(text, "    {raw} = spirv.Load \"{class}\" {ptr} : i{bits}").unwrap();
            } else {
                writeln!(text,"    %wide{k} = spirv.Load \"{class}\" {ptr} : i{width}\n    {raw} = spirv.UConvert %wide{k} : i{width} to i{bits}").unwrap();
            }
            if v.ty.float() {
                writeln!(text, "    {v} = spirv.Bitcast {raw} : i{bits} to f{bits}").unwrap();
            }
        }
        Ok(())
    }
    fn instruction(&mut self, i: &Instruction) -> Result<(), String> {
        self.serial += 1;
        let key = self.serial;
        let text = &mut self.text;
        match i.kind {
            I::GpuMmaStep(a, b, c) => {
                writeln!(
                    text,
                    "    {} = spirv.GL.Fma {a}, {b}, {c} : f32",
                    i.outputs[0]
                )
                .unwrap();
            }
            I::GpuBarrier => text.push_str(BARRIER),
            I::GpuWarpShuffleXor(..) => {
                return Err("cannot guarantee 32-lane SPIR-V subgroups".into());
            }
            I::BoundsCheck { .. } => (),
            I::Load(addr, offset) => self.memory(addr, i.outputs[0], false, offset)?,
            I::Store(v, addr, offset) => self.memory(addr, v, true, offset)?,
            I::TrapIf { cond, .. } => {
                let cond = predicate(text, cond, key);
                writeln!(text,"    spirv.mlir.selection {{\n      spirv.BranchConditional {cond}, ^fail{key}, ^merge{key}\n    ^fail{key}:").unwrap();
                wipe(text, self.f, &format!("fail{key}"), true);
                writeln!(
                    text,
                    "      spirv.Return\n    ^merge{key}:\n      spirv.mlir.merge\n    }}"
                )
                .unwrap();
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
            I::Select(cond, x, y) => {
                let c = predicate(text, cond, key);
                let ty = if x.ty.float() {
                    format!("f{}", x.ty.bits())
                } else {
                    x.ty.to_string()
                };
                writeln!(
                    text,
                    "    {} = spirv.Select {c}, {x}, {y} : i1, {ty}",
                    i.outputs[0]
                )
                .unwrap();
            }
            I::Binary(op @ ("shl" | "lshr" | "ashr"), x, y) => {
                let name = match op {
                    "shl" => "ShiftLeftLogical",
                    "lshr" => "ShiftRightLogical",
                    _ => "ShiftRightArithmetic",
                };
                writeln!(
                    text,
                    "    {} = spirv.{name} {x}, {y} : {}, {}",
                    i.outputs[0], x.ty, y.ty
                )
                .unwrap();
            }
            I::Binary(op, x, y) if x.ty.float() => {
                let name = match op {
                    // LLVM 18 cannot serialize the NoContraction decoration.
                    "fadd" | "fmul" => {
                        return Err("SPIR-V requires NoContraction for fadd/fmul".into());
                    }
                    "fsub" => "FSub",
                    "fdiv" => "FDiv",
                    _ => return Err("unsupported float op".into()),
                };
                writeln!(
                    text,
                    "    {} = spirv.{name} {x}, {y} : f{}",
                    i.outputs[0],
                    x.ty.bits()
                )
                .unwrap();
            }
            I::Cast(op, x) if x.ty.float() || i.outputs[0].ty.float() => {
                let out = i.outputs[0];
                let ty = |v: Value| {
                    if v.ty.float() {
                        format!("f{}", v.ty.bits())
                    } else {
                        v.ty.to_string()
                    }
                };
                let name = match op {
                    "bitcast" => "Bitcast",
                    "sitofp" => "ConvertSToF",
                    "uitofp" => "ConvertUToF",
                    "fpext" | "fptrunc" => "FConvert",
                    _ => return Err("unsupported floating cast".into()),
                };
                writeln!(
                    text,
                    "    {out} = spirv.{name} {x} : {} to {}",
                    ty(x),
                    ty(out)
                )
                .unwrap();
            }
            I::Cast("bitcast", x) if x.ty.bits() == i.outputs[0].ty.bits() => {
                // Half storage and its bit representation both use i16.
                writeln!(
                    text,
                    "    {} = spirv.BitwiseOr {x}, {x} : i{}",
                    i.outputs[0],
                    x.ty.bits()
                )
                .unwrap();
            }
            I::Cast(op, x) => {
                let out = i.outputs[0];
                let cast = match op {
                    "sext" => "SConvert",
                    "zext" | "trunc" => "UConvert",
                    _ => return Err(format!("unsupported SPIR-V cast {op}")),
                };
                writeln!(
                    text,
                    "    {out} = spirv.{cast} {x} : {} to {}",
                    x.ty, out.ty
                )
                .unwrap();
            }
            I::Compare(op, x, y) => {
                let cmp = match op {
                    "oeq" => "FOrdEqual",
                    "une" => "FUnordNotEqual",
                    "olt" => "FOrdLessThan",
                    "ole" => "FOrdLessThanEqual",
                    "ogt" => "FOrdGreaterThan",
                    "oge" => "FOrdGreaterThanEqual",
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
                    if x.ty.float(){format!("f{}",x.ty.bits())}else{x.ty.to_string()},i.outputs[0]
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
    // Recognize natural while loops with a linear body. More complex
    // backedges require structurization and must fail before emission.
    fn body(&mut self) -> Result<(), String> {
        let mut id = 0;
        let mut seen = std::collections::BTreeSet::new();
        while seen.insert(id) {
            let b = &self.f.blocks[id];
            if !b.params.is_empty() {
                return Err("SPIR-V block arguments are unsupported".into());
            }
            if let Some(T::Branch(cond, (body, _), (exit, _))) = &b.term {
                let mut path = vec![];
                let mut next = *body;
                while next != id && !path.contains(&next) && !seen.contains(&next) {
                    let step = &self.f.blocks[next];
                    if !step.params.is_empty() {
                        break;
                    }
                    let Some(T::Jump((to, _))) = &step.term else {
                        break;
                    };
                    path.push(next);
                    next = *to;
                }
                if next == id && !path.is_empty() {
                    writeln!(
                        self.text,
                        "    spirv.mlir.loop {{\n      spirv.Branch ^head{id}\n    ^head{id}:"
                    )
                    .unwrap();
                    for op in &b.insts {
                        self.instruction(op)?;
                    }
                    self.serial += 1;
                    let pred = predicate(&mut self.text, *cond, self.serial);
                    writeln!(
                        self.text,
                        "      spirv.BranchConditional {pred}, ^body{id}, ^end{id}\n    ^body{id}:"
                    )
                    .unwrap();
                    for n in path {
                        seen.insert(n);
                        for op in &self.f.blocks[n].insts {
                            self.instruction(op)?;
                        }
                    }
                    writeln!(self.text,"      spirv.Branch ^step{id}\n    ^step{id}:\n      spirv.Branch ^head{id}\n    ^end{id}:\n      spirv.mlir.merge\n    }}").unwrap();
                    id = *exit;
                    continue;
                }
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
pub fn emit_spirv_mlir(ir: &IrProgram) -> Result<String, String> {
    emit_spirv_mlir_with_metadata(ir).map(|(text, _, _)| text)
}

/// Return SPIR-V MLIR and the kernel array in descriptor binding order.
pub fn emit_spirv_mlir_with_metadata(
    ir: &IrProgram,
) -> Result<(String, String, Vec<SpirvKernelAbiRecord>), String> {
    use silex_ir::GpuParamKind;
    let mut records = Vec::new();
    let mut json = silex_diag::json::JsonWriter::new();
    json.begin_array();
    if ir.target_layout.is_32bit() {
        return Err("E0604_UNSUPPORTED_TARGET: GPU emission requires a 64-bit target".into());
    }
    let mut text = String::from(
        "spirv.module Logical GLSL450 requires #spirv.vce<v1.5, [Shader, Int64, Int8, Int16, Float64], []> {\n",
    );
    for b in BUILTINS {
        writeln!(
            text,
            "  spirv.GlobalVariable @{b} built_in(\"{b}\") : !spirv.ptr<vector<3xi32>, Input>"
        )
        .unwrap();
    }
    check_kernels(ir, "SPIR-V")?;
    let sizes = super::checked_workgroup_sizes(ir)?;
    for (id, f) in ir
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.linkage == silex_ir::Linkage::GpuKernel)
    {
        // Scalarization would erase the distinction between packed vector
        // windows and the existing private i32 dot accumulators.
        use silex_ir::IrType::{V4I32, V8Bf16};
        // Aggregate copies also use V4I32. Only SIMD windows check
        // the same address addition before forming the final pointer.
        let mut checked = BTreeSet::new();
        let mut windows = BTreeSet::new();
        for block in &f.blocks {
            let mut dot = None;
            for inst in &block.insts {
                let result = inst.outputs.first().copied();
                let unsupported = match inst.kind {
                    I::Checked("uadd", p, bytes) => {
                        checked.insert((p.id, bytes.id));
                        false
                    }
                    I::Binary("add", p, bytes) if checked.contains(&(p.id, bytes.id)) => {
                        if let Some(addr) = result {
                            windows.insert(addr.id);
                        }
                        false
                    }
                    // Private BF16 slots are packed too. Reject before scalarization
                    // erases their vector type and the storage distinction.
                    I::Cast(I::SIMD_BF16X8_TO_F32X8, _) => true,
                    I::Load(ptr, _) => result.is_some_and(|v| {
                        v.ty == V8Bf16 || (v.ty == V4I32 && windows.contains(&ptr.id))
                    }),
                    I::Store(v, ptr, _) => {
                        v.ty == V8Bf16 || (v.ty == V4I32 && windows.contains(&ptr.id))
                    }
                    I::Binary("add", a, _) => a.ty == V4I32 && Some(a) != dot,
                    _ => false,
                };
                if unsupported {
                    return Err(
                        "E0604_UNSUPPORTED_TARGET: unsupported packed SIMD operation on SPIR-V"
                            .into(),
                    );
                }
                dot = if matches!(inst.kind, I::Binary(I::SIMD_DOT_ACC_I8X16, ..)) {
                    result
                } else {
                    None
                };
            }
        }
        let f = &f.scalar_kernel()?;
        if f.locals
            .iter()
            .any(|l| !l.shared && (l.size > 32 || l.align > 8))
        {
            return Err("E0604_UNSUPPORTED_TARGET: unsupported SPIR-V private allocation".into());
        }
        let size = match sizes.get(&id) {
            None => 64,
            Some(set) if set.contains(&0) => {
                return Err("SPIR-V requires a positive constant block_x that fits u32".into());
            }
            Some(set) if set.len() == 1 => *set.first().unwrap(),
            _ => return Err("conflicting SPIR-V block_x values for one kernel".into()),
        };
        let mut interface = String::from("@LocalInvocationId, @WorkgroupId, @NumWorkgroups");
        for l in f.locals.iter().filter(|l| l.shared) {
            if l.align > 8 {
                return Err("E0604: vector shared storage is unsupported".into());
            }
            writeln!(
                text,
                "  spirv.GlobalVariable @{}_tile{} : {}",
                f.name,
                l.ptr.id,
                array(l)
            )
            .unwrap();
            write!(interface, ", @{}_tile{}", f.name, l.ptr.id).unwrap();
        }
        json.begin_object();
        json.field_str("name", &f.name);
        json.field_u64("local_size_x", size);
        json.field_u64("storage_stride_bytes", 8);
        json.key("bindings");
        json.begin_array();
        let mut buffers = BTreeMap::new();
        let mut args = Vec::new();
        let words = f.gpu_args()?.iter().flat_map(|arg| {
            let kind = match arg.kind {
                GpuParamKind::SliceRo => "slice_ro",
                GpuParamKind::SliceRw => "slice_rw",
                GpuParamKind::ScalarU64 => "scalar_u64",
            };
            let length = (arg.kind != GpuParamKind::ScalarU64).then_some(("slice_len", 8));
            std::iter::once((kind, arg.elem_bytes)).chain(length)
        });
        for (v, (kind, width)) in f.params.iter().zip(words) {
            let buffer = if kind == "slice_rw" {
                BUFFER
            } else {
                READ_ONLY
            };
            buffers.insert(v.id, buffer);
            let space = v.space.name();
            match kind {
                "slice_ro" => args.push(format!("ro{width}@{space}")),
                "slice_rw" => args.push(format!("rw{width}@{space}")),
                "scalar_u64" => args.push("u64@host".into()),
                _ => {}
            }
            json.begin_object();
            json.field_usize("binding", v.id);
            json.field_str("kind", kind);
            json.field_str("space", v.space.name());
            json.field_u64("elem_bytes", width);
            json.end_object();
            writeln!(
                text,
                "  spirv.GlobalVariable @{}_arg{} bind(0, {}) : {buffer}",
                f.name, v.id, v.id
            )
            .unwrap();
            write!(interface, ", @{}_arg{}", f.name, v.id).unwrap();
        }
        writeln!(text, "  spirv.func @{}() \"None\" {{", f.name).unwrap();
        json.end_array();
        json.end_object();
        records.push(SpirvKernelAbiRecord {
            name: f.name.clone(),
            local_size_x: size,
            shared_bytes: f.locals.iter().filter(|l| l.shared).map(|l| l.size).sum(),
            args,
        });
        let mut shader = Shader {
            buffers,
            f,
            text: String::new(),
            bases: BTreeMap::new(),
            serial: 0,
        };
        shader.init(size);
        wipe(&mut shader.text, f, "entry", false);
        shader
            .body()
            .map_err(|e| format!("E0604_UNSUPPORTED_TARGET: {e}"))?;
        wipe(&mut shader.text, f, "exit", true);
        text.push_str(&shader.text);
        writeln!(text,"    spirv.Return\n  }}\n  spirv.EntryPoint \"GLCompute\" @{}, {interface}\n  spirv.ExecutionMode @{} \"LocalSize\", {size}, 1, 1",f.name,f.name).unwrap();
    }
    text.push_str("}\n");
    json.end_array();
    Ok((text, json.finish(), records))
}
