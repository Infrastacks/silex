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
            silex_ast::MemorySpace::Gpu => Self::Gpu,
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
pub use silex_typeck::layout::{I8, I32, I64, ScalarWidth as IrType};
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
    pub ptr: Value,
    pub size: u64,
    pub align: u64,
    pub arena: bool,
}
#[derive(Clone, Debug)]
pub struct IrFunction {
    pub debug: crate::FunctionDebug,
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
