pub use silex_typeck::intrinsics::Ordering as AtomicOrdering;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemorySpace {
    Host,
    Enclave,
    DmaShared,
    Gpu,
}
impl From<silex_ast::MemorySpace> for MemorySpace {
    fn from(s: silex_ast::MemorySpace) -> Self {
        match s {
            silex_ast::MemorySpace::Host => Self::Host,
            silex_ast::MemorySpace::Enclave => Self::Enclave,
            silex_ast::MemorySpace::GpuShared | silex_ast::MemorySpace::Gpu => Self::Gpu,
            silex_ast::MemorySpace::DmaShared => Self::DmaShared,
        }
    }
}
impl MemorySpace {
    pub fn name(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Enclave => "enclave",
            Self::DmaShared => "dma_shared",
            Self::Gpu => "gpu",
        }
    }
}
pub use silex_typeck::layout::{I8, I32, I64, IrType};
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Value {
    pub id: usize,
    pub ty: IrType,
    pub space: MemorySpace,
}
impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "%v{}", self.id)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linkage {
    Entry,
    ExportC,
    ExternC,
    InternalFast,
    InternalC,
    GpuKernel,
}
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TrapReason {
    Alignment,
    Length,
    Null,
    AddressOverflow,
    Overlap,
    Discriminant,
    Overflow,
    DivisionByZero,
    Shift,
    Bounds,
    DmaLength,
    LaunchDimension,
}
#[derive(Debug, Clone, PartialEq)]
pub enum IrInst {
    TeeSmpRun {
        worker_idx: usize,
        args: [Value; 4],
    },
    ParForChunks {
        trampoline_idx: usize,
        worker_idx: usize,
        // Thread count, chunk length, output address and length, context address.
        args: [Value; 5],
        elem_size: u64,
    },
    ThreadSpawn {
        trampoline_idx: usize,
        worker_idx: usize,
        arg_ptr: Value,
        arg_size: u64,
        arg_align: u64,
        ret_size: u64,
        ret_align: u64,
    },
    ThreadJoin {
        handle: Value,
        ret_ptr: Value,
        ret_size: u64,
        ret_align: u64,
    },
    Proc(
        silex_typeck::intrinsics::ProcOp,
        silex_ast::CapKind,
        Vec<Value>,
    ),
    Net(
        silex_typeck::intrinsics::NetOp,
        silex_ast::CapKind,
        Option<silex_ast::CapKind>,
        Vec<Value>,
    ),
    Host(silex_typeck::intrinsics::HostOp, Vec<Value>),
    Fs(
        silex_typeck::intrinsics::FsOp,
        silex_ast::CapKind,
        Vec<Value>,
    ),
    GpuBarrier,
    GpuMmaStep(Value, Value, Value),
    GpuWarpShuffleXor(Value, Value),
    GpuThreadIdX,
    GpuBlockIdX,
    GpuBlockDimX,
    GpuGridDimX,
    GpuCopyTo {
        src_ptr: Value,
        src_len: Value,
        dst_ptr: Value,
        dst_len: Value,
        confidential: bool,
    },
    GpuCopyFrom {
        src_ptr: Value,
        src_len: Value,
        dst_ptr: Value,
        dst_len: Value,
        confidential: bool,
    },
    GpuLaunch {
        confidential: bool,
        kernel: usize,
        grid_x: Value,
        block_x: Value,
        args: Vec<Value>,
    },
    CtEq(Value, Value),
    CtSelect(Value, Value, Value),
    CtEqBytes(Value, Value, Value, Value),
    DmaAtomicLoad(Value, AtomicOrdering),
    DmaAtomicStore(Value, Value, AtomicOrdering),
    DmaAtomicFetchAdd(Value, Value, AtomicOrdering),
    DmaAtomicCas(Value, Value, Value, AtomicOrdering, AtomicOrdering),
    AtomicLoad(Value, AtomicOrdering),
    AtomicStore(Value, Value, AtomicOrdering),
    AtomicFetchAdd(Value, Value, AtomicOrdering),
    AtomicCas(Value, Value, Value, AtomicOrdering, AtomicOrdering),
    /// Clock id and success payload address. Returns errno.
    WasiClockTimeGet(Value, Value),
    /// Exclusive byte range (pointer, length). Returns errno.
    WasiRandomGet(Value, Value),
    /// Descriptor, validated byte range (pointer, length), success payload address. Returns errno.
    WasiFdRead(Value, Value, Value, Value),
    WasiFdWrite(Value, Value, Value, Value),
    WasiPathOpenRo(Value, Value, Value, Value, String),
    WasiPathOpenCreate(Value, Value, Value, Value, String),
    WasiFdReadHandle(Value, Value, Value, Value, String),
    WasiFdWriteHandle(Value, Value, Value, Value, String),
    WasiFdClose(Value, String),
    /// Volatile device operations shared by checked DMA slices and MMIO regions.
    MmioRead(Value),
    MmioWrite(Value, Value),
    TeeVmgexit(Value),
    /// Checked GPA, output pointer and length. Width is in bytes.
    TeeTdxMmioRead {
        width: u8,
        args: [Value; 3],
    },
    /// Checked GPA, width-typed payload, output pointer and length.
    TeeTdxMmioWrite {
        width: u8,
        args: [Value; 4],
    },
    /// Checked GPA, output pointer and length. Width is in bytes.
    TeeSnpMmioRead {
        width: u8,
        args: [Value; 3],
    },
    /// Checked GPA, width-typed payload, output pointer and length.
    TeeSnpMmioWrite {
        width: u8,
        args: [Value; 4],
    },
    TeePvalidate(Value, Value, Value),
    /// RTMR index, host digest address and byte length (x86-64 words).
    TeeTdcallRtmrExtend([Value; 3]),
    /// Host report-data address/len and host output address/len (TDG.MR.REPORT leaf 4; callers may retry when `(rax >> 32) == 0x8000_0200`).
    TeeTdxGetReport([Value; 4]),
    /// Host VMPCK index, enclave destination address and byte length.
    TeeSnpTakeVmpck([Value; 3]),
    /// `GetQuote`: DMA pointer/length, buffer offset/size, host status pointer/length.
    TeeTdxGetQuote([Value; 6]),
    /// DMA pointer/length, request, response and certificate offsets, certificate page count, host output pointer/length.
    TeeSnpExtendedGuestRequest([Value; 8]),
    /// SNP guest request: DMA pointer/length, request and response offsets, host output pointer/length.
    TeeSnpGuestRequest([Value; 6]),
    /// Leaf, RCX, RDX, R8, R9, output address and element count.
    TeeTdcall([Value; 7]),
    PioIn(Value),
    PioOut(Value, Value),
    MmioFence,
    /// MMIO width mask before conversion to the target word.
    MmioWidths(i64),
    Const(i64),
    Bytes(usize),
    Binary(&'static str, Value, Value),
    Compare(&'static str, Value, Value),
    Checked(&'static str, Value, Value),
    Cast(&'static str, Value),
    Swap(Value),
    Select(Value, Value, Value),
    Load(Value, i32),
    Store(Value, Value, i32),
    Move(Value, Value, Value),
    InitArena(Value, u64),
    EndArena(Value),
    Call(usize, Vec<Value>),
    SecureZero {
        ptr: Value,
        len_bytes: Value,
    },
    VolatileZeroize {
        ptr: Value,
        len: u64,
    },
    DmaCopyFrom {
        src_ptr: Value,
        src_len: Value,
        dst_ptr: Value,
        dst_len: Value,
    },
    DmaCopyTo {
        src_ptr: Value,
        src_len: Value,
        dst_ptr: Value,
        dst_len: Value,
    },
    DeclassifyBarrier {
        value: Value,
        ty: IrType,
    },
    BoundsCheck {
        index: Value,
        len: Value,
        elidable: bool,
    },
    TrapIf {
        cond: Value,
        reason: TrapReason,
    },
}
#[derive(Clone, Debug, PartialEq)]
pub struct Instruction {
    pub span: silex_diag::Span,
    pub outputs: Vec<Value>,
    pub kind: IrInst,
}
pub type Block = usize;
pub type Edge = (Block, Vec<Value>);
#[derive(Clone, Debug, PartialEq)]
pub enum IrTerminator {
    Jump(Edge),
    Branch(Value, Edge, Edge),
    Return(Option<Value>),
    Trap,
}
impl IrTerminator {
    pub fn edges(&self) -> Vec<&Edge> {
        match self {
            Self::Jump(e) => vec![e],
            Self::Branch(_, a, b) => vec![a, b],
            _ => vec![],
        }
    }
}
#[derive(Default, Clone, Debug, PartialEq)]
pub struct IrBlock {
    pub term_span: Option<silex_diag::Span>,
    pub params: Vec<Value>,
    pub insts: Vec<Instruction>,
    pub term: Option<IrTerminator>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Slot {
    pub shared: bool,
    pub ptr: Value,
    pub size: u64,
    pub align: u64,
    pub arena: bool,
}
#[derive(Clone, Debug)]
pub struct IrFunction {
    pub debug: crate::FunctionDebug,
    /// Source parameters before GPU slices are flattened into pointer/length pairs.
    pub gpu_params: Vec<GpuParam>,
    /// Source spelling for diagnostics, independent of ABI symbol mangling.
    pub source_name: String,
    pub name: String,
    pub linkage: Linkage,
    pub params: Vec<Value>,
    pub param_signed: Vec<bool>,
    pub ret_signed: bool,
    pub pointers: Vec<bool>,
    pub ret: Option<IrType>,
    pub ret_space: MemorySpace,
    pub sret: Option<u64>,
    pub locals: Vec<Slot>,
    pub blocks: Vec<IrBlock>,
    pub stack_probe: bool,
    pub span: silex_diag::Span,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuParamKind {
    SliceRo,
    SliceRw,
    ScalarU64,
}

#[derive(Clone, Debug)]
pub struct GpuParam {
    pub name: String,
    pub kind: GpuParamKind,
    pub elem_bytes: u64,
}

impl IrFunction {
    pub fn gpu_args(&self) -> Result<&[GpuParam], &'static str> {
        let mut words = self.pointers.as_slice();
        for param in &self.gpu_params {
            match param.kind {
                GpuParamKind::SliceRo | GpuParamKind::SliceRw => {
                    if !matches!(param.elem_bytes, 1 | 2 | 4 | 8 | 16 | 32) {
                        return Err("invalid GPU element size");
                    }
                    words = words
                        .strip_prefix(&[true, false])
                        .ok_or("invalid GPU slice ABI")?;
                }
                GpuParamKind::ScalarU64 => {
                    if param.elem_bytes != 0 {
                        return Err("invalid GPU scalar ABI");
                    }
                    words = words
                        .strip_prefix(&[false])
                        .ok_or("invalid GPU scalar ABI")?;
                }
            }
        }
        if !words.is_empty() || self.pointers.len() != self.params.len() || self.params.len() > 64 {
            return Err("invalid GPU parameter word count");
        }
        Ok(&self.gpu_params)
    }
}

#[derive(Clone, Debug)]
pub struct IrProgram {
    pub target_layout: silex_ast::TargetLayout,
    /// Original target of the typed program, retained across IR transformations.
    pub source_triple: &'static str,
    pub rodata: Vec<Vec<u8>>,
    pub functions: Vec<IrFunction>,
    pub module_path: Vec<String>,
    pub source_file: Option<String>,
}
impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}:{}@{}", self.ty, self.space.name())
    }
}

impl IrInst {
    pub(crate) fn enclave_dst(&self) -> bool {
        matches!(
            self,
            Self::TeeSnpTakeVmpck(..)
                | Self::Host(silex_typeck::intrinsics::HostOp::RngFillEnclave, ..)
        ) || matches!(self, Self::Fs(op, ..) if op.enclave_dst())
    }

    /// Widen eight BF16 storage lanes to their exact F32 bit patterns.
    pub const SIMD_BF16X8_TO_F32X8: &'static str = "SimdBf16x8ToF32x8";

    /// Unpack eight biased Q4 bytes, low nibble first.
    pub const SIMD_UNPACK_Q4X16: &'static str = "SimdUnpackQ4x16";

    /// Group four signed byte products per i32 lane. The accumulator is
    /// represented by the following wrapping vector add in binary SSA.
    pub const SIMD_DOT_ACC_I8X16: &'static str = "SimdDotAccI8x16";

    /// A proven SIMD window uses this width-tagged subtraction between
    /// its two `BoundsCheck` nodes. The verifier checks the complete triple.
    pub fn window_width(&self) -> Option<i64> {
        match self {
            Self::Binary("remaining4", ..) => Some(4),
            Self::Binary("remaining8", ..) => Some(8),
            Self::Binary("remaining16", ..) => Some(16),
            _ => None,
        }
    }
    pub fn native_call(&self) -> Option<(&'static str, &[Value])> {
        match self {
            Self::Proc(op, _, args) => Some((op.symbol(), args)),
            Self::Net(op, _, _, args) => Some((op.symbol(), args)),
            Self::Host(op, args) => Some((op.symbol(), args)),
            Self::Fs(op, _, args) => Some((op.symbol(), args)),
            _ => None,
        }
    }
}

/// Expand block-local vector SSA for scalar targets. Stack storage and
/// secure-exit wipes have already been allocated by the common lowering.
pub fn scalarize(
    insts: &[Instruction],
) -> Result<std::borrow::Cow<'_, [Instruction]>, &'static str> {
    let mut next = usize::MAX;
    scalarize_from(insts, &mut next)
}

fn scalarize_from<'a>(
    insts: &'a [Instruction],
    next: &mut usize,
) -> Result<std::borrow::Cow<'a, [Instruction]>, &'static str> {
    use IrInst::{Binary, Cast, Load, Store};
    if !insts
        .iter()
        .any(|i| i.outputs.iter().any(|v| v.ty.vector()))
    {
        return Ok(insts.into());
    }
    let mut lanes = std::collections::HashMap::new();
    let mut code = vec![];
    for i in insts {
        let v = match i.kind {
            Store(v, ..) => Some(v),
            _ => i.outputs.first().copied(),
        };
        let Some(v) = v.filter(|v| v.ty.vector()) else {
            code.push(i.clone());
            continue;
        };
        let ty = v.ty.element();
        if let Store(val, ptr, offset) = i.kind {
            for j in 0..v.ty.bytes() / ty.bytes() {
                let lane = *lanes.get(&(val.id, j)).ok_or("missing vector lane")?;
                let off = offset
                    .checked_add(i32::from(j * ty.bytes()))
                    .ok_or("vector offset overflow")?;
                code.push(Instruction {
                    span: i.span,
                    kind: Store(lane, ptr, off),
                    outputs: vec![],
                });
            }
            continue;
        }
        let mut typed = |ty, kind| {
            let result = Value {
                id: *next,
                ty,
                space: v.space,
            };
            *next = next.checked_sub(1).ok_or("vector ID overflow")?;
            code.push(Instruction {
                span: i.span,
                kind,
                outputs: vec![result],
            });
            Ok::<_, &'static str>(result)
        };
        if let Cast(IrInst::SIMD_BF16X8_TO_F32X8, src) = i.kind {
            if src.ty != IrType::V8Bf16 || v.ty != IrType::V8F32 || src.space != v.space {
                return Err("invalid BF16 widening");
            }
            let shift = typed(I32, IrInst::Const(16))?;
            for j in 0..8 {
                let h = *lanes.get(&(src.id, j)).ok_or("missing BF16 lane")?;
                let wide = typed(I32, Cast("zext", h))?;
                let bits = typed(I32, Binary("shl", wide, shift))?;
                lanes.insert((v.id, j), typed(IrType::F32, Cast("bitcast", bits))?);
            }
            continue;
        }
        let mut emit = |kind| typed(ty, kind);
        if let Cast(IrInst::SIMD_UNPACK_Q4X16, raw) = i.kind {
            if raw.ty != IrType::V8I8 || v.ty != IrType::V16I8 || raw.space != v.space {
                return Err("invalid Q4 unpack");
            }
            // The output element type selects i8 for all intermediates.
            let mask = emit(IrInst::Const(15))?;
            let shift = emit(IrInst::Const(4))?;
            let bias = emit(IrInst::Const(8))?;
            for j in 0..16 {
                let byte = *lanes.get(&(raw.id, j / 2)).ok_or("missing Q4 byte")?;
                let nibble = emit(if j % 2 == 0 {
                    Binary("and", byte, mask)
                } else {
                    Binary("lshr", byte, shift)
                })?;
                lanes.insert((v.id, j), emit(Binary("sub", nibble, bias))?);
            }
            continue;
        }
        for j in 0..v.ty.bytes() / ty.bytes() {
            let off = i32::from(j * ty.bytes());
            let lane = |x: Value| lanes.get(&(x.id, j)).copied().ok_or("missing vector lane");
            let kind = match i.kind {
                Load(ptr, o) => Load(ptr, o.checked_add(off).ok_or("vector offset overflow")?),
                Binary(IrInst::SIMD_DOT_ACC_I8X16, left, right) => {
                    let mut product = |r| {
                        let mut widen = |x: Value| {
                            let byte = *lanes.get(&(x.id, j * 4 + r)).ok_or("missing dot lane")?;
                            emit(Cast("sext", byte))
                        };
                        let x = widen(left)?;
                        let y = widen(right)?;
                        emit(Binary("mul", x, y))
                    };
                    let [p0, p1, p2, p3] = [product(0)?, product(1)?, product(2)?, product(3)?];
                    let lo = emit(Binary("add", p0, p1))?;
                    let hi = emit(Binary("add", p2, p3))?;
                    Binary("add", lo, hi)
                }
                Binary(op, a, b) => Binary(op, lane(a)?, lane(b)?),
                Cast("splat", x) => {
                    lanes.insert((v.id, j), x);
                    continue;
                }
                _ => return Err("invalid vector operation"),
            };
            lanes.insert((v.id, j), emit(kind)?);
        }
    }
    Ok(code.into())
}

impl IrFunction {
    /// Assign fresh lane IDs across the entire function for text backends.
    pub fn scalar_kernel(&self) -> Result<Self, &'static str> {
        let mut f = self.clone();
        let mut next = self
            .params
            .iter()
            .chain(self.locals.iter().map(|l| &l.ptr))
            .chain(self.blocks.iter().flat_map(|b| {
                b.params
                    .iter()
                    .chain(b.insts.iter().flat_map(|i| &i.outputs))
            }))
            .map(|v| v.id)
            .max()
            .unwrap_or(0);
        let orig_max = next;
        for b in &self.blocks {
            // Each of four groups needs eight extensions, four products and
            // two partial sums in addition to the usual output lane.
            for i in &b.insts {
                if matches!(i.kind, IrInst::Cast(IrInst::SIMD_BF16X8_TO_F32X8, _)) {
                    // One shared shift count and two integer temporaries per lane.
                    next = next.checked_add(17).ok_or("vector ID overflow")?;
                }
                if matches!(i.kind, IrInst::Cast(IrInst::SIMD_UNPACK_Q4X16, _)) {
                    next = next.checked_add(19).ok_or("vector ID overflow")?;
                }
                if matches!(i.kind, IrInst::Binary(IrInst::SIMD_DOT_ACC_I8X16, ..)) {
                    next = next.checked_add(4 * 14).ok_or("vector ID overflow")?;
                }
            }
            for v in b
                .insts
                .iter()
                .flat_map(|i| &i.outputs)
                .filter(|v| v.ty.vector())
            {
                next = next
                    .checked_add(usize::from(v.ty.bytes() / v.ty.element().bytes()))
                    .ok_or("vector ID overflow")?;
            }
        }
        for b in &mut f.blocks {
            if let std::borrow::Cow::Owned(code) = scalarize_from(&b.insts, &mut next)? {
                b.insts = code;
            }
            for i in &mut b.insts {
                if i.kind.window_width().is_some()
                    && let IrInst::Binary(op, ..) = &mut i.kind
                {
                    *op = "sub";
                }
            }
        }
        // IDs descend monotonically. The last issued ID is next + 1.
        if next < orig_max {
            return Err("vector ID overflow");
        }
        Ok(f)
    }
}
