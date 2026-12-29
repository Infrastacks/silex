mod abi;
mod arena;
mod expr;
mod numeric;
mod ops;
use crate::{
    IrType as Type, Res,
    ir::{
        Block, GpuParam, GpuParamKind, I8, I32, I64, Instruction, IrBlock, IrFunction, IrInst,
        IrProgram, IrTerminator, Linkage, MemorySpace, Slot, TrapReason, Value,
    },
    layout::{Layout, layout},
};
use silex_ast::{BinOp, ParamMode, UnOp};
use silex_typeck::types::SpacedTy;
use silex_typeck::{
    hir::{
        Callee, EnumCtorKind, HirBlock, HirCallArg, HirExpr, HirExprKind as E, HirPattern,
        HirPatternKind as P, HirStmtKind as S, MonoFn, TypedProgram,
    },
    intrinsics::IntrinsicKind as K,
    types::{ConstVal, Ty},
};
fn signature<'a>(
    p: &TypedProgram,
    name: String,
    linkage: Linkage,
    ret: &SpacedTy,
    kernel: Option<&MonoFn>,
    args: impl Iterator<Item = (&'a SpacedTy, ParamMode)>,
) -> Res<IrFunction> {
    let word = Type::Int(p.target_layout.pointer_bytes * 8);
    let signed = |ty: &Ty| -> Res<bool> {
        Ok(match ty {
            Ty::AssocProj { .. } => return Err("unresolved projection in ABI signature".into()),
            Ty::Enum { id, .. } => p.enums[id.0 as usize]
                .repr_int
                .is_some_and(|i| Ty::Prim(silex_ast::PrimType::Int(i)).is_signed_int()),
            _ => ty.is_signed_int(),
        })
    };
    let l = layout(p, &ret.ty)?;
    let mut f = IrFunction {
        debug: crate::FunctionDebug::default(),
        gpu_params: vec![],
        source_name: name.clone(),
        name,
        linkage,
        params: vec![],
        param_signed: vec![],
        ret_signed: signed(&ret.ty)?,
        pointers: vec![],
        ret: l.scalar,
        ret_space: ret.space.into(),
        sret: l.indirect().then_some(l.size),
        locals: vec![],
        blocks: vec![],
        stack_probe: true,
        span: silex_diag::Span::dummy(),
    };
    let mut add = |ty, space, pointer, is_signed| {
        let value = Value {
            id: f.params.len(),
            ty,
            space,
        };
        f.params.push(value);
        f.pointers.push(pointer);
        f.param_signed.push(is_signed);
        value
    };
    if l.indirect() {
        add(word, ret.space.into(), true, false);
    }
    let mut addresses = Vec::new();
    for (index, (t, m)) in args.enumerate() {
        let l = layout(p, &t.ty)?;
        if l.size == 0 {
            continue;
        }
        let space = t.space.into();
        let first = if matches!(t.ty, Ty::Slice(_) | Ty::MutSlice(_)) {
            let ptr = add(word, space, true, false);
            add(
                word,
                if linkage == Linkage::GpuKernel {
                    MemorySpace::Host
                } else {
                    space
                },
                false,
                false,
            );
            ptr
        } else if m == ParamMode::Inout || l.indirect() {
            add(word, space, true, false)
        } else {
            add(l.scalar.unwrap(), space, false, signed(&t.ty)?)
        };
        if let Some(kernel) = kernel {
            let (kind, elem_bytes) = match &t.ty {
                Ty::Slice(elem) => (GpuParamKind::SliceRo, layout(p, elem)?.size),
                Ty::MutSlice(elem) => (GpuParamKind::SliceRw, layout(p, elem)?.size),
                Ty::Prim(silex_ast::PrimType::Int(_) | silex_ast::PrimType::Bool)
                    if l.size <= 8 =>
                {
                    (GpuParamKind::ScalarU64, 0)
                }
                _ => return Err("invalid GPU parameter".into()),
            };
            let local = &kernel.locals[kernel.params[index].0 as usize];
            f.gpu_params.push(GpuParam {
                name: local.name.clone(),
                kind,
                elem_bytes,
            });
            addresses.push(first);
        }
    }
    if let Some(kernel) = kernel {
        f.debug = crate::debug::describe(p, kernel, &addresses)?;
    }
    Ok(f)
}
pub fn compile(
    p: &TypedProgram,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    budget: &mut crate::DataBudget,
) -> Res<IrProgram> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn_scoped(scope, || {
                compile_inner(p, proofs, budget).map_err(|e| e.to_string())
            })
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
    })
    .unwrap_or_else(|_| {
        Err("E0113_NESTING_LIMIT_EXCEEDED: could not reserve bounded IR stack".into())
    })
    .map_err(Into::into)
}

fn compile_inner(
    p: &TypedProgram,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    budget: &mut crate::DataBudget,
) -> Res<IrProgram> {
    if p.mono_fns.iter().any(|f| !f.within_depth_limit()) {
        return Err("E0113_NESTING_LIMIT_EXCEEDED: IR input depth exceeds 128".into());
    }
    if p.mono_fns.iter().any(MonoFn::has_unresolved_types) {
        return Err("unresolved type at IR boundary".into());
    }
    let mut data = DataPool::default();
    let mut functions = vec![];
    for f in &p.extern_fns {
        functions.push(signature(
            p,
            f.name.clone(),
            Linkage::ExternC,
            &f.ret,
            None,
            f.params.iter().map(|a| (&a.ty, a.mode)),
        )?);
    }
    // Reserve device builtins, PTX keywords and generated SPIR-V buffer symbols.
    let mut names: std::collections::BTreeSet<String> =
        "LocalInvocationId WorkgroupId NumWorkgroups WorkgroupSize silex_kernels
         add sub mul div rem and or xor mov ret bra call trap ld st setp selp cvt cvta
         shl shr bar exit entry func global local shared param reg tex surf const pred
         align version target abs addc atom bfe bfi bfind brev brkpt clz copysign cos
         ex2 fma isspacep lg2 mad madc max membar min mul24 neg not popc prmt rcp
         red rsqrt sad set shfl sin slct sqrt subc suld sust testp tex tld4 trap vote"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
    names.extend(p.extern_fns.iter().map(|f| f.name.clone()));
    names.extend(
        p.mono_fns
            .iter()
            .filter(|f| f.is_export_c)
            .map(|f| f.name.clone()),
    );
    for (i, f) in p.mono_fns.iter().enumerate() {
        let (name, linkage) = if f.is_kernel {
            let mut name = f.name.clone();
            if names.contains(&name)
                || name
                    .rsplit_once("_arg")
                    .is_some_and(|(_, n)| n.parse::<usize>().is_ok())
            {
                name = format!("{name}_sx{i}");
                while names.contains(&name) {
                    name.push('_');
                }
            }
            names.insert(name.clone());
            (name, Linkage::GpuKernel)
        } else if p.executable
            && f.name == "main"
            && f.defining_package == silex_typeck::PackageId::Root
        {
            ("silex_main".into(), Linkage::Entry)
        } else if f.is_export_c && !p.executable {
            (f.name.clone(), Linkage::ExportC)
        } else {
            (format!("sx.{i}"), Linkage::InternalFast)
        };
        let mut fun = signature(
            p,
            name,
            linkage,
            &f.ret,
            f.is_kernel.then_some(f),
            f.params.iter().map(|i| {
                let a = &f.locals[i.0 as usize];
                (&a.ty, a.param_mode.unwrap())
            }),
        )?;
        fun.source_name.clone_from(&f.name);
        fun.span = f.span;
        fun.blocks.push(IrBlock::default());
        let b = Builder {
            span: f.span,
            next: fun.params.len(),
            fun: &mut fun,
            current: 0,
            space: MemorySpace::Host,
        };
        let mut cx = Cx {
            word: Type::Int(p.target_layout.pointer_bytes * 8),
            data: &mut data,
            budget,
            proofs,
            p,
            f,
            b,
            locals: vec![],
            loops: vec![],
            arenas: vec![],
            sret: None,
            frame: 0,
        };
        cx.entry()?;
        if !f.is_kernel {
            cx.b.fun.debug = crate::debug::describe(p, f, &cx.locals)?;
        }
        let value = cx.lower_block(&f.body, true, cx.sret)?;
        if f.body.ty.ty.is_never() {
            cx.b.trap();
        } else {
            cx.ret(value)?;
        }
        // Include each alignment gap in the preceding allocation so the
        // budget and both wipes cover exactly the same bytes.
        let mut end = 0u64;
        let mut previous: Option<&mut Slot> = None;
        for slot in fun.locals.iter_mut().filter(|s| s.shared) {
            if slot.size > 96 * 1024 {
                return Err("E0238_GPU_SHARED_BUDGET: shared allocation exceeds 96 KiB".into());
            }
            let start = end
                .checked_next_multiple_of(slot.align)
                .ok_or("shared alignment overflow")?;
            if let Some(last) = previous {
                last.size = last
                    .size
                    .checked_add(start - end)
                    .ok_or("shared padding overflow")?;
            }
            end = start
                .checked_add(slot.size)
                .ok_or("shared allocation overflow")?;
            previous = Some(slot);
        }
        secure_exits(&mut fun);
        functions.push(fun);
    }
    // APs invoke the actual function with the System V calling convention.
    let workers: Vec<_> = functions
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.insts)
        .filter_map(|i| {
            if let IrInst::TeeSmpRun { worker_idx, .. } = i.kind {
                Some(worker_idx)
            } else {
                None
            }
        })
        .collect();
    for id in workers {
        functions[id].linkage = Linkage::InternalC;
    }
    let mut trampolines = std::collections::BTreeMap::new();
    let base = functions.len();
    let mut extra = vec![];
    for inst in functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
    {
        let (worker, trampoline, parallel) = match &mut inst.kind {
            IrInst::ParForChunks {
                worker_idx,
                trampoline_idx,
                ..
            } => (*worker_idx, trampoline_idx, true),
            IrInst::ThreadSpawn {
                worker_idx,
                trampoline_idx,
                ..
            } => (*worker_idx, trampoline_idx, false),
            _ => continue,
        };
        if let std::collections::btree_map::Entry::Vacant(entry) =
            trampolines.entry((worker, parallel))
        {
            entry.insert(base + extra.len());
            extra.push(if parallel {
                par_trampoline(p, worker)?
            } else {
                thread_trampoline(p, worker)?
            });
        }
        *trampoline = trampolines[&(worker, parallel)];
    }
    functions.extend(extra);
    Ok(IrProgram {
        target_layout: p.target_layout,
        source_triple: p.target_layout.triple,
        rodata: data.blobs,
        functions,
        module_path: p.module_path.clone(),
        source_file: p.source_file.clone(),
    })
}
pub fn par_trampoline(p: &TypedProgram, index: usize) -> Res<IrFunction> {
    let worker = index
        .checked_sub(p.extern_fns.len())
        .and_then(|n| p.mono_fns.get(n))
        .ok_or("invalid parallel worker")?;
    let packed = silex_typeck::layout::par_layout(p, worker)?;
    let mut fun = signature(
        p,
        format!("__silex_par_trampoline_{index}"),
        Linkage::InternalC,
        &SpacedTy::unit(),
        None,
        std::iter::empty(),
    )?;
    fun.span = worker.span;
    let params = [0, 1, 2, 3].map(|id| Value {
        id,
        ty: I64,
        space: MemorySpace::Host,
    });
    fun.params = params.to_vec();
    fun.pointers = vec![false, true, false, true];
    fun.param_signed = vec![false; 4];
    fun.blocks.push(IrBlock::default());
    let mut b = Builder {
        fun: &mut fun,
        space: MemorySpace::Host,
        current: 0,
        next: 4,
        span: worker.span,
    };
    let mut args = params[..3].to_vec();
    for (id, off) in worker.params.iter().skip(2).zip(packed.fields) {
        let local = &worker.locals[id.0 as usize];
        let ty = &local.ty.ty;
        let l = layout(p, ty)?;
        if l.size == 0 {
            continue;
        }
        let addr = b.imm("add", params[3], i64::try_from(off)?);
        if matches!(ty, Ty::Slice(_)) {
            args.push(b.load(I64, addr, 0));
            args.push(b.load(I64, addr, 8));
        } else if let Some(t) = l.scalar {
            args.push(b.load(t, addr, 0));
        } else if local.param_mode == Some(ParamMode::Copy) {
            // A copy parameter can be mutated by this invocation only.
            let ptr = b.fresh(I64);
            b.fun.locals.push(Slot {
                ptr,
                size: l.size,
                align: l.align,
                arena: false,
                shared: false,
            });
            let size = b.iconst(I64, i64::try_from(l.size)?);
            b.effect(IrInst::Move(ptr, addr, size));
            args.push(ptr);
        } else {
            args.push(addr);
        }
    }
    b.effect(IrInst::Call(index, args));
    b.end(IrTerminator::Return(None));
    Ok(fun)
}
pub fn thread_trampoline(p: &TypedProgram, index: usize) -> Res<IrFunction> {
    let worker = index
        .checked_sub(p.extern_fns.len())
        .and_then(|n| p.mono_fns.get(n))
        .ok_or("invalid worker")?;
    let (packed, r) = silex_typeck::layout::thread_layout(p, worker)?;
    let mut fun = signature(
        p,
        format!("sx.thread.{index}"),
        Linkage::InternalC,
        &SpacedTy::unit(),
        None,
        std::iter::empty(),
    )?;
    fun.span = worker.span;
    let ptr = |id| Value {
        id,
        ty: I64,
        space: MemorySpace::Host,
    };
    let (input, out) = (ptr(0), ptr(1));
    fun.params = vec![input, out];
    fun.pointers = vec![true, true];
    fun.param_signed = vec![false, false];
    fun.blocks.push(IrBlock::default());
    let mut b = Builder {
        fun: &mut fun,
        space: MemorySpace::Host,
        current: 0,
        next: 2,
        span: worker.span,
    };
    let mut args = vec![];
    if r.indirect() {
        args.push(out);
    }
    for (id, off) in worker.params.iter().zip(packed.fields) {
        let l = layout(p, &worker.locals[id.0 as usize].ty.ty)?;
        if l.size != 0 {
            let addr = b.imm("add", input, i64::try_from(off)?);
            args.push(if let Some(t) = l.scalar {
                b.load(t, addr, 0)
            } else {
                addr
            });
        }
    }
    let call = IrInst::Call(index, args);
    if let Some(t) = r.scalar {
        let v = b.one(t, call);
        b.store(v, out, 0);
    } else {
        b.effect(call);
    }
    b.end(IrTerminator::Return(None));
    Ok(fun)
}
struct Builder<'a> {
    span: silex_diag::Span,
    fun: &'a mut IrFunction,
    current: Block,
    next: usize,
    space: MemorySpace,
}
impl Builder<'_> {
    fn fresh(&mut self, ty: Type) -> Value {
        let id = self.next;
        self.next += 1;
        Value {
            id,
            ty,
            space: self.space,
        }
    }
    fn emit(&mut self, kind: IrInst, outputs: Vec<Value>) {
        self.fun.blocks[self.current].insts.push(Instruction {
            span: self.span,
            outputs,
            kind,
        });
    }
    fn effect(&mut self, kind: IrInst) {
        self.emit(kind, vec![]);
    }
    fn one(&mut self, ty: Type, kind: IrInst) -> Value {
        let mut v = self.fresh(ty);
        if matches!(kind, IrInst::DeclassifyBarrier { .. }) || kind.enclave_dst() {
            v.space = MemorySpace::Host;
        } else if !matches!(kind, IrInst::Call(..))
            && kind
                .inputs()
                .iter()
                .any(|x| x.space == MemorySpace::Enclave)
        {
            v.space = MemorySpace::Enclave;
        }
        self.emit(kind, vec![v]);
        v
    }
    fn create_block(&mut self) -> Block {
        let i = self.fun.blocks.len();
        self.fun.blocks.push(IrBlock::default());
        i
    }
    fn append_block_param(&mut self, b: Block, t: Type) -> Value {
        let v = self.fresh(t);
        self.fun.blocks[b].params.push(v);
        v
    }
    fn end(&mut self, t: IrTerminator) {
        self.fun.blocks[self.current].term_span = Some(self.span);
        assert!(self.fun.blocks[self.current].term.replace(t).is_none());
    }
    fn jump(&mut self, b: Block, a: &[Value]) {
        self.end(IrTerminator::Jump((b, a.to_vec())));
    }
    fn brif(&mut self, c: Value, yes: Block, a: &[Value], no: Block, e: &[Value]) {
        self.end(IrTerminator::Branch(c, (yes, a.to_vec()), (no, e.to_vec())));
    }
    fn trap(&mut self) {
        self.end(IrTerminator::Trap);
    }
    fn iconst(&mut self, t: Type, n: i64) -> Value {
        self.one(t, IrInst::Const(n))
    }
    fn load(&mut self, t: Type, p: Value, o: i32) -> Value {
        self.one(t, IrInst::Load(p, o))
    }
    fn store(&mut self, v: Value, p: Value, o: i32) {
        self.effect(IrInst::Store(v, p, o));
    }
    fn select(&mut self, c: Value, x: Value, y: Value) -> Value {
        self.one(x.ty, IrInst::Select(c, x, y))
    }
    fn icmp(&mut self, op: &'static str, x: Value, y: Value) -> Value {
        self.one(I8, IrInst::Compare(op, x, y))
    }
    fn icmp_imm(&mut self, op: &'static str, x: Value, n: i64) -> Value {
        let y = self.iconst(x.ty, n);
        self.icmp(op, x, y)
    }
    fn binary(&mut self, op: &'static str, x: Value, y: Value) -> Value {
        self.one(x.ty, IrInst::Binary(op, x, y))
    }
    fn checked(&mut self, op: &'static str, x: Value, y: Value) -> (Value, Value) {
        let old = self.space;
        if [x, y].iter().any(|v| v.space == MemorySpace::Enclave) {
            self.space = MemorySpace::Enclave;
        }
        let v = self.fresh(x.ty);
        let flag = self.fresh(I8);
        self.space = old;
        self.emit(IrInst::Checked(op, x, y), vec![v, flag]);
        (v, flag)
    }
    fn imm(&mut self, op: &'static str, x: Value, n: i64) -> Value {
        let y = self.iconst(x.ty, n);
        self.binary(op, x, y)
    }
    fn bswap(&mut self, x: Value) -> Value {
        if x.ty == I8 {
            x
        } else {
            self.one(x.ty, IrInst::Swap(x))
        }
    }
    fn guard(&mut self, cond: Value, reason: TrapReason) {
        self.effect(IrInst::TrapIf { cond, reason });
    }
}
#[derive(Default)]
struct DataPool {
    constants: std::collections::HashMap<usize, Option<usize>>,
    blobs: Vec<Vec<u8>>,
}
struct Cx<'a, 'b> {
    word: Type,
    data: &'b mut DataPool,
    budget: &'b mut crate::DataBudget,
    proofs: Option<&'a silex_refine::RefinementProofs<'a>>,
    p: &'a TypedProgram,

    f: &'a MonoFn,
    b: Builder<'b>,

    locals: Vec<Value>,
    loops: Vec<(Block, Block, usize)>,
    arenas: Vec<(Value, u64)>,
    sret: Option<Value>,
    frame: u64,
}
fn literal(n: u128, neg: bool) -> i64 {
    let bits = i64::from_ne_bytes(u64::try_from(n).unwrap().to_ne_bytes());
    if neg { bits.wrapping_neg() } else { bits }
}
fn variant(k: &EnumCtorKind) -> usize {
    match k {
        EnumCtorKind::User { variant_idx, .. } => *variant_idx,
        EnumCtorKind::OptionSome(_) | EnumCtorKind::ResultOk { .. } => 0,
        EnumCtorKind::OptionNone(_) | EnumCtorKind::ResultErr { .. } => 1,
    }
}
impl Cx<'_, '_> {
    fn slot(&mut self, l: &Layout) -> Res<Value> {
        if l.size == 0 {
            return Ok(self.zero());
        }
        self.frame = self
            .frame
            .checked_add(
                l.size
                    .checked_add(l.align.saturating_sub(16))
                    .ok_or("stack alignment overflow")?
                    .checked_next_multiple_of(16)
                    .ok_or("stack overflow")?,
            )
            .ok_or("stack overflow")?;
        // Reserve space for backend spills, saved registers and outgoing arguments.
        if self.frame > 1 << 28 {
            return Err(format!(
                "stack frame too large for {} ({} bytes)",
                self.f.name, self.frame
            )
            .into());
        }
        let mut ptr = self.b.fresh(self.word);
        if self.f.is_kernel {
            ptr.space = MemorySpace::Gpu;
        }
        self.b.fun.locals.push(Slot {
            shared: false,
            ptr,
            size: l.size,
            align: l.align,
            arena: false,
        });
        Ok(ptr)
    }
    // Dead blocks still need well-typed operands for the SSA verifier.
    fn placeholder(&mut self, repr: &Layout) -> Value {
        let t = repr.scalar.unwrap_or(self.word);
        if t.float() {
            let zero = self.b.iconst(Type::Int(t.bits()), 0);
            self.b.one(t, IrInst::Cast("bitcast", zero))
        } else {
            self.b.iconst(t, 0)
        }
    }
    fn zero(&mut self) -> Value {
        self.b.iconst(self.word, 0)
    }
    fn offset(&mut self, v: Value, n: u64) -> Value {
        let old = self.b.space;
        self.b.space = v.space;
        let addr = self.b.imm("add", v, i64::try_from(n).unwrap());
        self.b.space = old;
        addr
    }
    fn load(&mut self, ptr: Value, l: &Layout) -> Value {
        if let Some(ty) = l.scalar {
            self.b.load(ty, ptr, 0)
        } else {
            ptr
        }
    }
    fn put(&mut self, dst: Value, v: Value, l: &Layout) {
        if l.scalar.is_some() {
            self.b.store(v, dst, 0);
        } else if self.f.is_kernel && dst != v && matches!(l.size, 16 | 32) {
            // Kernel aggregates are limited to SIMD temporaries. Keep their full
            // byte footprint explicit for the race checker and device backends.
            let t = l.vector.unwrap_or(match (l.size, l.align) {
                (32, _) => Type::V8F32,
                (_, 1) => Type::V16I8,
                (_, 2) => Type::V8F16,
                _ => Type::V4I32,
            });
            let x = self.b.load(t, v, 0);
            self.b.store(x, dst, 0);
        } else if l.size != 0 && dst != v {
            let n = self.b.iconst(self.word, i64::try_from(l.size).unwrap());
            self.b.effect(IrInst::Move(dst, v, n));
        }
    }
    fn pair(&mut self, addr: Value, ptr: Value, len: Value) {
        self.b.store(ptr, addr, 0);
        self.b.store(len, addr, i32::from(self.word.bytes()));
    }
    fn parts(&mut self, v: Value, t: &Ty) -> Res<(Value, Value, Layout)> {
        match t {
            Ty::AssocProj { .. } => Err("unresolved projection in array operation".into()),
            Ty::Array { elem, len } => Ok((
                v,
                self.b.iconst(self.word, literal(u128::from(*len), false)),
                layout(self.p, elem)?,
            )),
            Ty::Slice(e) | Ty::MutSlice(e)
                if v.space == MemorySpace::Gpu && self.b.fun.params.get(v.id) == Some(&v) =>
            {
                Ok((v, self.b.fun.params[v.id + 1], layout(self.p, e)?))
            }
            Ty::Slice(e) | Ty::MutSlice(e) => {
                let old = self.b.space;
                self.b.space = v.space;
                let ptr = self.b.load(self.word, v, 0);
                let len = self.b.load(self.word, v, i32::from(self.word.bytes()));
                self.b.space = old;
                Ok((ptr, len, layout(self.p, e)?))
            }
            _ => Err("expected array or slice".into()),
        }
    }
    fn at(&mut self, base: Value, index: Value, size: u64) -> Value {
        let delta = self.b.imm("mul", index, i64::try_from(size).unwrap());
        let old = self.b.space;
        self.b.space = base.space;
        let addr = self.b.binary("add", base, delta);
        self.b.space = old;
        addr
    }
    fn trap(&mut self, c: Value) {
        self.b.guard(c, TrapReason::Overflow);
    }
    fn jump(&mut self, to: Block) {
        self.b.jump(to, &[]);
    }
    fn branch(&mut self, c: Value, yes: Block, no: Block) {
        self.b.brif(c, yes, &[], no, &[]);
    }
    fn switch(&mut self, b: Block) {
        self.b.current = b;
    }
    fn dead(&mut self) {
        let b = self.b.create_block();
        self.switch(b);
    }
}

// Slots are allocated at entry. Wait until all temporaries are known, then
// protect even exits emitted before their allocation was discovered.
fn secure_exits(fun: &mut IrFunction) {
    let wipes: Vec<_> = fun
        .locals
        .iter()
        .filter(|s| s.ptr.space == MemorySpace::Enclave)
        .map(|s| Instruction {
            span: fun.span,
            outputs: vec![],
            kind: IrInst::VolatileZeroize {
                ptr: s.ptr,
                len: s.size,
            },
        })
        .collect();
    if wipes.is_empty() {
        return;
    }
    let mut cleanup = None;
    for start in 0..fun.blocks.len() {
        let mut current = start;
        let term_span = fun.blocks[start].term_span.take();
        let term = fun.blocks[start].term.take();
        for inst in std::mem::take(&mut fun.blocks[start].insts) {
            if let IrInst::TrapIf { cond, .. } = inst.kind {
                let trap = trap_block(fun, &mut cleanup, &wipes);
                let next = fun.blocks.len();
                fun.blocks.push(IrBlock::default());
                fun.blocks[current].term_span = Some(inst.span);
                fun.blocks[current].term =
                    Some(IrTerminator::Branch(cond, (trap, vec![]), (next, vec![])));
                current = next;
            } else {
                fun.blocks[current].insts.push(inst);
            }
        }
        fun.blocks[current].term_span = term_span;
        fun.blocks[current].term = match term {
            Some(IrTerminator::Trap) => Some(IrTerminator::Jump((
                trap_block(fun, &mut cleanup, &wipes),
                vec![],
            ))),
            Some(IrTerminator::Return(v)) => {
                fun.blocks[current].insts.extend_from_slice(&wipes);
                Some(IrTerminator::Return(v))
            }
            other => other,
        };
    }
}

fn trap_block(fun: &mut IrFunction, cleanup: &mut Option<Block>, wipes: &[Instruction]) -> Block {
    *cleanup.get_or_insert_with(|| {
        let id = fun.blocks.len();
        fun.blocks.push(IrBlock {
            term_span: Some(fun.span),
            params: vec![],
            insts: wipes.to_vec(),
            term: Some(IrTerminator::Trap),
        });
        id
    })
}
