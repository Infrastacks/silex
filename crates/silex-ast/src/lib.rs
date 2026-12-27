#![forbid(unsafe_code)]
//! Canonical Silex v0.1 AST definitions and deterministic JSON dumper.

pub mod json;

use silex_diag::Span;

/// Stable unique node identifier within a parsed module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u32);

/// Monotonic generator for [`NodeId`]s.
#[derive(Debug, Default)]
pub struct NodeIdGen {
    next: u32,
}

impl NodeIdGen {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_id(&mut self) -> NodeId {
        let id = NodeId(self.next);
        self.next = self.next.checked_add(1).expect("AST NodeId overflow");
        id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub id: NodeId,
    pub path: Vec<Ident>,
    pub imports: Vec<ImportDecl>,
    pub items: Vec<TopItem>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDecl {
    pub id: NodeId,
    pub path: Vec<Ident>,
    pub names: Vec<Ident>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopItem {
    Trait(TraitDecl),
    Impl(ImplDecl),
    Struct(StructDecl),
    Enum(EnumDecl),
    TypeAlias(TypeAlias),
    Const(ConstDecl),
    Fn(FnDecl),
    ExportFn(ExportFnDecl),
    Test(TestDecl),
    ExternBlock(ExternBlock),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestDecl {
    pub params: Vec<Param>,
    pub id: NodeId,
    pub name: String,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitAssocType {
    pub name: String,
    pub bounds: Vec<TraitBound>,
    pub span: Span,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitDecl {
    pub is_pub: bool,
    pub name: Ident,
    pub type_params: Vec<GenericParam>,
    pub consts: Vec<TraitConst>,
    pub assoc_types: Vec<TraitAssocType>,
    pub methods: Vec<TraitMethodSig>,
    pub span: Span,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitConst {
    pub name: Ident,
    pub ty: BaseType,
    pub span: Span,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitMethodSig {
    pub type_params: Vec<GenericParam>,
    pub return_refinement: Option<Box<Expr>>,
    pub requires: Vec<Expr>,
    pub ensures: Vec<Expr>,
    pub body: Option<Block>,
    pub name: Ident,
    pub params: Vec<Param>,
    pub ret: Option<SpacedType>,
    pub span: Span,
}
pub type TraitRef = BaseType;
pub type TypeExpr = BaseType;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplDecl {
    pub type_params: Vec<GenericParam>,
    pub trait_ref: Option<TraitRef>,
    pub target: TypeExpr,
    pub consts: Vec<ConstDecl>,
    pub assoc_types: Vec<AssocBinding>,
    pub methods: Vec<FnDecl>,
    pub span: Span,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssocBinding {
    pub name: Ident,
    pub ty: SpacedType,
    pub span: Span,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitBound {
    pub reference: TraitRef,
    pub equalities: Vec<AssocBinding>,
    pub span: Span,
}
impl std::ops::Deref for TraitBound {
    type Target = TraitRef;
    fn deref(&self) -> &TraitRef {
        &self.reference
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericParam {
    pub bounds: Vec<TraitBound>,
    pub name: String,
    pub span: Span,
    pub is_const: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent source modifiers"
)]
pub struct StructDecl {
    pub constraint: Option<Expr>,
    pub id: NodeId,
    pub is_pub: bool,
    pub is_repr_c: bool,
    pub is_scoped: bool,
    pub alignment: Option<u64>,
    pub is_linear: bool,
    pub name: Ident,
    pub type_params: Vec<GenericParam>,
    pub fields: Vec<StructField>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructField {
    pub id: NodeId,
    pub is_pub: bool,
    pub name: Ident,
    pub ty: SpacedType,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumDecl {
    pub id: NodeId,
    pub is_pub: bool,
    pub repr_int: Option<IntPrim>,
    pub is_linear: bool,
    pub name: Ident,
    pub type_params: Vec<GenericParam>,
    pub variants: Vec<EnumVariant>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumVariant {
    pub id: NodeId,
    pub name: Ident,
    pub fields: Vec<BaseType>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeAlias {
    pub id: NodeId,
    pub is_pub: bool,
    pub name: Ident,
    pub type_params: Vec<GenericParam>,
    pub target: BaseType,
    pub refinement: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstDecl {
    pub id: NodeId,
    pub is_pub: bool,
    pub name: Ident,
    pub ty: BaseType,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternBlock {
    pub id: NodeId,
    pub caps: Vec<CapKind>,
    pub fns: Vec<ExternFnDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternFnDecl {
    pub return_refinement: Option<Box<Expr>>,
    pub requires: Vec<Expr>,
    pub ensures: Vec<Expr>,
    pub id: NodeId,
    pub is_pub: bool,
    pub name: Ident,
    pub params: Vec<Param>,
    pub ret: Option<SpacedType>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFnDecl {
    pub decreases: Option<Box<Expr>>,
    pub return_refinement: Option<Box<Expr>>,
    pub requires: Vec<Expr>,
    pub ensures: Vec<Expr>,
    pub id: NodeId,
    pub name: Ident,
    pub params: Vec<Param>,
    pub ret: Option<SpacedType>,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnDecl {
    pub decreases: Option<Box<Expr>>,
    pub return_refinement: Option<Box<Expr>>,
    pub requires: Vec<Expr>,
    pub ensures: Vec<Expr>,
    pub is_comptime: bool,
    pub is_kernel: bool,
    pub id: NodeId,
    pub is_pub: bool,
    pub name: Ident,
    pub type_params: Vec<GenericParam>,
    pub params: Vec<Param>,
    pub ret: Option<SpacedType>,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub id: NodeId,
    pub mode: ParamMode,
    pub name: Ident,
    pub ty: SpacedType,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParamMode {
    Let,
    Inout,
    Sink,
    Copy,
}

impl ParamMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Let => "let",
            Self::Inout => "inout",
            Self::Sink => "sink",
            Self::Copy => "copy",
        }
    }
}

/// Outermost type with optional `@host` / `@enclave` / `@dma_shared` memory-space annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpacedType {
    pub base: BaseType,
    pub space: Option<MemorySpace>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseType {
    pub kind: BaseTypeKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrayLen {
    Associated { base: Ident, member: Ident },
    Literal(u64),
    Named(Ident),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseTypeKind {
    ConstValue(u64),
    Arena {
        capacity: u64,
    },
    Prim(PrimType),
    Never,
    Unit,
    Array {
        elem: Box<BaseType>,
        len: ArrayLen,
    },
    Slice(Box<BaseType>),
    MutSlice(Box<BaseType>),
    Cap(CapKind),
    RootCap,
    ProcHandle(ProcHandle, CapKind),
    NetHandle(NetHandle, CapKind),
    FileHandle(CapKind),
    MmapRo(CapKind),
    WasiFd(String),
    Named {
        name: Ident,
        args: Vec<BaseType>,
    },
    AssocProj {
        base: Ident,
        member: Ident,
        tail: Vec<Ident>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrimType {
    Float(FloatPrim),
    Vector(VectorPrim),
    Bool,
    Int(IntPrim),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloatPrim {
    F16,
    Bf16,
    F32,
    F64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorPrim {
    V4F32,
    V8F32,
    V8Bf16,
    V8F16,
    V16I8,
    V4I32,
}
impl PrimType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Float(FloatPrim::F16) => "f16",
            Self::Float(FloatPrim::Bf16) => "bf16",
            Self::Float(FloatPrim::F32) => "f32",
            Self::Float(FloatPrim::F64) => "f64",
            Self::Vector(VectorPrim::V4F32) => "v4f32",
            Self::Vector(VectorPrim::V8F32) => "v8f32",
            Self::Vector(VectorPrim::V8Bf16) => "v8bf16",
            Self::Vector(VectorPrim::V8F16) => "v8f16",
            Self::Vector(VectorPrim::V16I8) => "v16i8",
            Self::Vector(VectorPrim::V4I32) => "v4i32",
            Self::Int(i) => i.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntPrim {
    U8,
    U16,
    U32,
    U64,
    Usize,
    Isize,
    I8,
    I16,
    I32,
    I64,
}

impl IntPrim {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::Isize => "isize",
            Self::Usize => "usize",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemorySpace {
    Host,
    Enclave,
    DmaShared,
    GpuShared,
    Gpu,
}

impl MemorySpace {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Enclave => "enclave",
            Self::Gpu => "gpu",
            Self::GpuShared => "gpu_shared",
            Self::DmaShared => "dma_shared",
        }
    }
}

mod policy;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcHandle {
    ProcessHandle,
    Stdin,
    Stdout,
    PipeRead,
    PipeWrite,
    PipePair,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetHandle {
    TcpStream,
    TcpListener,
    UdpSocket,
    Reactor,
}
pub use policy::{
    CapPolicy, CapPolicy as CapKind, FsMode, policy_subsumes, valid_exec_path, valid_fs_root,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub id: NodeId,
    pub stmts: Vec<Stmt>,
    pub tail: Option<Box<Expr>>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stmt {
    pub id: NodeId,
    pub kind: StmtKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StmtKind {
    Let {
        pattern: Pattern,
        ty: Option<SpacedType>,
        init: Expr,
    },
    Var {
        name: Ident,
        ty: Option<SpacedType>,
        init: Expr,
    },
    Assign {
        target: Expr,
        value: Expr,
    },
    Expr(Expr),
    Return(Option<Expr>),
    Break,
    Continue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub id: NodeId,
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    Literal(Literal),
    Unit,
    Ident(Ident),
    EnumVariantPath {
        type_args: Vec<BaseType>,
        enum_name: Ident,
        variant: Ident,
    },
    ArrayRepeat {
        value: Box<Expr>,
        len: ArrayLen,
    },
    ArrayLit(Vec<Expr>),
    StructLit {
        type_args: Vec<BaseType>,
        name: Ident,
        fields: Vec<StructFieldInit>,
    },
    Unary {
        op: UnOp,
        operand: Box<Expr>,
    },
    Sink(Box<Expr>),
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Call {
        type_args: Vec<BaseType>,
        callee: Box<Expr>,
        args: Vec<CallArg>,
    },
    Field {
        inout_receiver: bool,
        base: Box<Expr>,
        field: Ident,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Slice {
        base: Box<Expr>,
        start: Option<Box<Expr>>,
        end: Option<Box<Expr>>,
    },
    Old(Box<Expr>),
    Forall {
        binder: Ident,
        start: Box<Expr>,
        end: Box<Expr>,
        body: Box<Expr>,
    },
    Try(Box<Expr>),
    Cast {
        expr: Box<Expr>,
        target: PrimType,
    },
    Block(Block),
    If {
        cond: Box<Expr>,
        then_block: Block,
        else_branch: Option<ElseBranch>,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchArm>,
    },
    While {
        decreases: Option<Box<Expr>>,
        invariants: Vec<Expr>,
        cond: Box<Expr>,
        body: Block,
    },
    Loop {
        body: Block,
    },
    ForRange {
        invariants: Vec<Expr>,
        binding: Ident,
        start: Box<Expr>,
        end: Box<Expr>,
        body: Block,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructFieldInit {
    pub name: Ident,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElseBranch {
    If(Box<Expr>),
    Block(Block),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchArm {
    pub id: NodeId,
    pub pattern: Pattern,
    pub body: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallArg {
    pub is_inout: bool,
    pub expr: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    Not,
    Neg,
}

impl UnOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Not => "!",
            Self::Neg => "-",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Mul,
    Div,
    Rem,
    Add,
    Sub,
    Shl,
    Shr,
    BitAnd,
    BitXor,
    BitOr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

impl BinOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Add => "+",
            Self::Sub => "-",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::BitAnd => "&",
            Self::BitXor => "^",
            Self::BitOr => "|",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::And => "&&",
            Self::Or => "||",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    pub id: NodeId,
    pub kind: PatternKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternKind {
    Wildcard,
    Literal(Literal),
    Ident(Ident),
    EnumVariant {
        enum_name: Ident,
        variant: Ident,
        args: Vec<Pattern>,
    },
    Struct {
        name: Ident,
        fields: Vec<StructFieldPattern>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructFieldPattern {
    pub name: Ident,
    pub pattern: Option<Pattern>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Literal {
    Int {
        value: u128,
        negative: bool,
        suffix: Option<IntPrim>,
    },
    Bool(bool),
    Byte(u8),
    ByteStr(Vec<u8>),
    StaticStr(Vec<u8>),
}

/// Serialize a parsed [`Module`] into deterministic canonical JSON (`--ast=json`).
pub fn to_json(module: &Module) -> String {
    json::module_to_json(module)
}

pub mod depth;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    Little,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TargetLayout {
    pub triple: &'static str,
    pub pointer_bytes: u8,
    pub pointer_align: u8,
    pub endian: Endian,
}
impl Default for TargetLayout {
    fn default() -> Self {
        // Intermediate tables use Default before installing the selected layout.
        // Keep an unsupported host invalid until a target is supplied.
        let word = u8::try_from(size_of::<usize>()).unwrap_or_default();
        Self::from_triple(None).unwrap_or(Self {
            triple: Self::HOST,
            pointer_bytes: word,
            pointer_align: word,
            endian: Endian::Little,
        })
    }
}
/// Exact linker names before platform decoration. Reserve the union on all targets.
pub fn compiler_runtime_helpers(target: &str) -> impl Iterator<Item = &'static str> {
    let common = [
        "memset", "memcpy", "memmove", "memcmp", "bcmp", "bzero", "__bzero",
    ];
    let extra: &[&str] = match target {
        "aarch64-apple-darwin" => &["memset_pattern16"],
        "thumbv7em-none-eabihf" => &[
            "__aeabi_memcpy",
            "__aeabi_memcpy4",
            "__aeabi_memcpy8",
            "__aeabi_memmove",
            "__aeabi_memmove4",
            "__aeabi_memmove8",
            "__aeabi_memset",
            "__aeabi_memset4",
            "__aeabi_memset8",
            "__aeabi_memclr",
            "__aeabi_memclr4",
            "__aeabi_memclr8",
            "__aeabi_uldivmod",
            "__aeabi_ldivmod",
            "__aeabi_uidivmod",
            "__aeabi_idivmod",
            "__aeabi_llsl",
            "__aeabi_llsr",
            "__aeabi_lasr",
            "__aeabi_lmul",
        ],
        "riscv32imac-unknown-none-elf" => &[
            "__ashldi3",
            "__lshrdi3",
            "__ashrdi3",
            "__muldi3",
            "__udivdi3",
            "__umoddi3",
            "__divdi3",
            "__moddi3",
        ],
        _ => &[],
    };
    common.into_iter().chain(extra.iter().copied())
}

impl TargetLayout {
    pub const HOST: &'static str = env!("SILEX_HOST");
    pub const TARGETS: [&'static str; 9] = [
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "riscv32imac-unknown-none-elf",
        "thumbv7em-none-eabihf",
        "wasm32-unknown-unknown",
        "wasm32-wasip1",
        "x86_64-unknown-none-elf",
        "aarch64-unknown-none-elf",
    ];
    pub fn from_triple(triple: Option<&str>) -> Result<Self, String> {
        let name = triple.unwrap_or(Self::HOST);
        let triple = Self::TARGETS
            .into_iter()
            .find(|t| *t == name)
            .ok_or_else(|| {
                format!(
                    "unsupported target `{name}`; expected {}",
                    Self::TARGETS.join(", ")
                )
            })?;
        let pointer_bytes = if matches!(
            triple,
            "riscv32imac-unknown-none-elf"
                | "thumbv7em-none-eabihf"
                | "wasm32-unknown-unknown"
                | "wasm32-wasip1"
        ) {
            4
        } else {
            8
        };
        Ok(Self {
            triple,
            pointer_bytes,
            pointer_align: pointer_bytes,
            endian: Endian::Little,
        })
    }
    pub fn host() -> Self {
        Self::default()
    }
    pub fn valid(self) -> bool {
        Self::from_triple(Some(self.triple)) == Ok(self)
    }
    pub const fn pointer_bits(self) -> u32 {
        self.pointer_bytes as u32 * 8
    }
    pub const fn is_32bit(self) -> bool {
        self.pointer_bytes == 4
    }
    pub const fn is_bare_metal(self) -> bool {
        self.is_32bit() && !self.is_wasm()
            || matches!(
                self.triple.as_bytes(),
                b"x86_64-unknown-none-elf" | b"aarch64-unknown-none-elf"
            )
    }
    pub const fn is_wasm(self) -> bool {
        matches!(
            self.triple.as_bytes(),
            b"wasm32-unknown-unknown" | b"wasm32-wasip1"
        )
    }
    pub const fn supports_atomic_u64(self) -> bool {
        !self.is_32bit()
    }
    pub const fn default_max_stack_bytes(self) -> Option<u64> {
        if self.is_32bit() {
            Some(4096)
        } else if self.is_bare_metal() {
            Some(16384)
        } else {
            None
        }
    }
}

pub fn is_embedded_root(name: &str) -> bool {
    name.eq_ignore_ascii_case("core") || name.eq_ignore_ascii_case("std")
}

pub fn is_embedded_module(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(root, rest)| is_embedded_root(root) && !rest.is_empty())
}

pub fn embedded_source_path(path: &str) -> Option<String> {
    let name = path.strip_prefix('<')?.strip_suffix('>')?;
    is_embedded_module(name).then(|| format!("{}.sx", name.replace('.', "/")))
}
