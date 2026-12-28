#![forbid(unsafe_code)]
//! Silex diagnostics, source spans, stable error codes, and `--diag=json` schema v1.

pub mod json;

use std::fmt;

use crate::json::JsonWriter;

pub const COMPILER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DIAG_SCHEMA_VERSION: u64 = 1;

/// Unique identifier for a source file in a [`SourceMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId(pub u32);

/// Byte-offset span within a single source file (`start..end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub file: FileId,
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub const fn new(file: FileId, start: u32, end: u32) -> Self {
        Self { file, start, end }
    }

    pub const fn dummy() -> Self {
        Self {
            file: FileId(u32::MAX),
            start: 0,
            end: 0,
        }
    }

    pub const fn is_dummy(self) -> bool {
        self.file.0 == u32::MAX
    }

    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        if self.is_dummy() {
            return other;
        }
        if other.is_dummy() {
            return self;
        }
        debug_assert_eq!(
            self.file, other.file,
            "cannot merge spans from different files"
        );
        Self {
            file: self.file,
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

/// 1-indexed line and column location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineCol {
    pub line: u32,
    pub col: u32,
}

/// A loaded source file with precomputed line-start byte offsets.
#[derive(Debug, Clone)]
pub struct SourceFile {
    pub id: FileId,
    pub path: String,
    pub content: String,
    line_starts: Vec<u32>,
}

impl SourceFile {
    fn new(id: FileId, path: String, content: String) -> Self {
        let mut line_starts = vec![0u32];
        for (idx, b) in content.bytes().enumerate() {
            if b == b'\n'
                && let Ok(next) = u32::try_from(idx + 1)
            {
                line_starts.push(next);
            }
        }
        Self {
            id,
            path,
            content,
            line_starts,
        }
    }

    pub fn line_col(&self, byte_offset: u32) -> LineCol {
        let clamped = byte_offset.min(u32::try_from(self.content.len()).unwrap_or(u32::MAX));
        let line_idx = match self.line_starts.binary_search(&clamped) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx];
        let col = clamped.saturating_sub(line_start) + 1;
        LineCol {
            line: u32::try_from(line_idx + 1).unwrap_or(u32::MAX),
            col,
        }
    }

    pub fn line_text(&self, line_1_based: u32) -> Option<&str> {
        let idx = usize::try_from(line_1_based.checked_sub(1)?).ok()?;
        let start = usize::try_from(*self.line_starts.get(idx)?).ok()?;
        let end = self
            .line_starts
            .get(idx + 1)
            .and_then(|&n| usize::try_from(n).ok())
            .unwrap_or(self.content.len());
        let slice = self.content.get(start..end)?;
        Some(slice.trim_end_matches(['\r', '\n']))
    }
}

/// Collection of source files for span resolution and diagnostic rendering.
#[derive(Debug, Default, Clone)]
pub struct SourceMap {
    files: Vec<SourceFile>,
}

impl SourceMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_file(&mut self, path: impl Into<String>, content: impl Into<String>) -> FileId {
        let id = FileId(u32::try_from(self.files.len()).expect("too many source files"));
        self.files
            .push(SourceFile::new(id, path.into(), content.into()));
        id
    }

    pub fn get(&self, id: FileId) -> Option<&SourceFile> {
        usize::try_from(id.0).ok().and_then(|i| self.files.get(i))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObligationKind {
    Syntax,
    Type,
    MvsAlias,
    LinearState,
    MemorySpace,
    Capability,
    Abi,
    Refinement,
}

impl ObligationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Type => "type",
            Self::MvsAlias => "mvs_alias",
            Self::LinearState => "linear_state",
            Self::MemorySpace => "memory_space",
            Self::Capability => "capability",
            Self::Abi => "abi",
            Self::Refinement => "refinement",
        }
    }
}

/// Machine-readable proof obligation metadata for agent-first diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterexampleBinding {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obligation {
    pub counterexample: Option<Vec<CounterexampleBinding>>,
    pub kind: ObligationKind,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub required_capability: Option<String>,
}

/// Secondary span label attached to a diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    pub span: Span,
    pub message: String,
}

// Generate the inventory and the enum together so a new code cannot omit help.
macro_rules! error_codes {
 ($($code:ident => $help:literal,)* ) => {
 #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
 #[allow(non_camel_case_types)]
 pub enum ErrorCode { $($code,)* }
 impl ErrorCode {
 pub const ALL: &'static [Self] = &[$(Self::$code,)*];
 pub const fn as_str(self) -> &'static str {match self {$(Self::$code => stringify!($code),)*}}
 pub const fn explanation(self) -> &'static str {match self {$(Self::$code => $help,)*}}
 }
 };
}
error_codes! {
    E0101_INVALID_UTF8_BOM => "Remove the byte order mark and save as UTF-8.",
    E0102_UNEXPECTED_TOKEN => "Check the syntax at the indicated token.",
    E0103_UNTERMINATED_LITERAL => "Close the literal or block comment.",
    E0104_INVALID_ESCAPE => "Use a supported escape sequence.",
    E0105_INVALID_INT_LITERAL => "Check the integer digits, range and suffix.",
    E0106_EXPECTED_ITEM => "Supply a module declaration or a valid top-level item.",
    E0107_EXPECTED_EXPR => "Supply an expression at this position.",
    E0108_EXPECTED_TYPE => "Supply a valid type here.",
    E0109_RESERVED_GPU_SPACE => "Check the GPU space annotation.",
    E0110_NESTED_MEMORY_SPACE => "Put the memory space on the outer type only.",
    E0111_EXPECTED_PATTERN => "Supply a binding or match pattern.",
    E0113_NESTING_LIMIT_EXCEEDED => "Reduce nesting or split the expression. Parser and AST depth are limited to 128.",
    E0112_INVALID_CALL_ARG_MODE => "Use a call mode supported by the parameter.",
    E0201_SECOND_CLASS_FORBIDDEN => "Keep borrowed views within their permitted scope.",
    E0202_TYPE_MISMATCH => "Make the expression type agree with the expected type.",
    E0218_ALIAS_CONFLICT => "Give GPU launch arguments disjoint storage.",
    E0219_GPU_DATA_RACE => "Prove GPU global accesses disjoint launch-wide and shared accesses disjoint within each barrier epoch.",
    E0203_ALIAS_CONFLICT => "Separate overlapping borrows before mutation.",
    E0204_BORROWED_MUTATION => "End the live borrow before changing its root.",
    E0205_MUT_SLICE_FROM_IMMUT => "Create a mutable slice from writable storage.",
    E0206_SECOND_CLASS_ASSIGN => "Do not store a borrowed view in this location.",
    E0207_BORROW_OUTLIVES_ROOT => "Keep the root alive for the entire borrow.",
    E0217_TYPE_MISMATCH => "Check the constructor and its type arguments.",
    E0208_UNKNOWN_IDENT => "Declare or import the identifier before use.",
    E0209_MONO_DEPTH_EXCEEDED => "Reduce recursive generic specialization.",
    E0210_NON_EXHAUSTIVE_MATCH => "Add arms for all remaining cases.",
    E0211_INVALID_PLACE => "Use an addressable value here.",
    E0212_IMMUTABLE_ASSIGN => "Use a mutable binding for assignment.",
    E0213_NOT_COPY => "Move the value or use a copyable type.",
    E0214_INVALID_CONST => "Supply a valid compile-time constant.",
    E0215_ARG_COUNT_MISMATCH => "Match the argument count to the declaration.",
    E0216_INVALID_TRY_CONTEXT => "Use ? only with a compatible return type.",
    E0220_IMPORT_CYCLE => "Break the cycle in the module imports.",
    E0221_PRIVATE_ITEM => "Export the item with pub before importing it.",
    E0222_UNKNOWN_MODULE => "Check the module path and package sources.",
    E0223_UNKNOWN_IMPORT_SYMBOL => "Check the spelling of the imported declaration.",
    E0229_MISSING_ASSOC_TYPE => "Use a unique declared associated type and a supported projection.",
    E0230_UNKNOWN_ASSOC_TYPE => "Use a unique declared associated type and a supported projection.",
    E0231_DUPLICATE_ASSOC_TYPE => "Use a unique declared associated type and a supported projection.",
    E0232_AMBIGUOUS_ASSOC_TYPE => "Use a unique declared associated type and a supported projection.",
    E0235_BUILTIN_TRAIT_FORBIDDEN => "Copy is compiler-owned. Remove the declaration or implementation.",
    E0236_INVALID_DYN_TRAIT => "Use 1 to 64 distinct concrete implementations of a dispatch-safe trait.",
    E0237_GPU_BARRIER_DIVERGENCE => "Invoke GPU barriers and warp collectives only under workgroup-uniform control flow with valid warp parameters.",
    E0238_GPU_SHARED_BUDGET => "Keep total @gpu_shared workgroup SRAM allocations within the configured kernel budget.",
    E0234_ASSOC_TYPE_MISMATCH => "Use the associated type required by the trait bound.",
    E0233_UNSUPPORTED_ASSOC_PROJECTION => "Use a unique declared associated type and a supported projection.",
    E0228_TRAIT_CONTRACT_MISMATCH => "Satisfy every bound and match all method names, parameter modes, types, spaces, refinements and capabilities exactly.",
    E0227_TRAIT_IMPL_OVERLAP => "Remove overlapping implementations. Alias expansion and generic substitution must leave one matching impl.",
    E0226_TRAIT_ORPHAN_IMPL => "Implement a trait on a nominal type in the module that defines the trait or type.",
    E0225_INVALID_ARENA_CAPACITY => "Supply a supported constant arena capacity.",
    E0224_TEST_SIGNATURE => "Use a test with no parameters or one shared RootCap and a unit result.",
    E0301_LINEAR_NOT_CONSUMED => "Consume the linear value on every exit.",
    E0302_LINEAR_USE_AFTER_MOVE => "The value has moved. Use its new owner.",
    E0303_LINEAR_OVERWRITE => "Consume the previous value before assignment.",
    E0304_LINEAR_BRANCH_MISMATCH => "Consume the same linear values on all branches.",
    E0306_LINEAR_SHADOW => "Consume the live binding before shadowing it.",
    E0307_LINEAR_IN_NON_LINEAR => "Declare the container linear or remove its linear field.",
    E0308_PRIVATE_FIELD => "Access the field through its defining module.",
    E0309_LINEAR_UNUSED_EXPR => "Bind and consume the linear result.",
    E0310_LINEAR_ARRAY_UNSUPPORTED => "Use a supported container for linear values.",
    E0311_LINEAR_PARTIAL_MOVE => "Move the entire linear value.",
    E0401_SPACE_MISMATCH => "Use compatible memory spaces for this operation.",
    E0406_SPACE_ON_TYPE_PARAM => "Apply the space to a concrete outer type.",
    E0412_SPACE_LEAK => "Data would escape its protected memory space. Keep it in that space or use an authorized transfer.",
    E0415_GPU_HOST_DEREF => "Use an explicit transfer before host access to GPU data.",
    E0416_KERNEL_FORBIDDEN_OP => "Check the kernel signature and permitted operations.",
    E0417_GPU_CONFIDENTIAL_REQUIRED => "Use confidential GPU authority for enclave data.",
    E0414_DMA_DIRECT_ACCESS => "Use the supported DMA access operation.",
    E0501_CAP_FORGE => "Obtain authority from a valid capability source.",
    E0508_CAP_UNAUTHORIZED => "The build policy does not authorize this capability.",
    E0502_MISSING_CAP => "Pass the required capability explicitly.",
    E0503_MANIFEST_CAP_DENIED => "Check the capability grant in the package manifest.",
    E0504_UNTRUSTED_FFI => "Bind the external function to a trusted FFI declaration.",
    E0505_FFI_SYMBOL_COLLISION => "Use distinct names for external symbols.",
    E0507_CAP_ESCALATION => "Attenuation must preserve or reduce authority.",
    E0509_INVALID_CAP_POLICY => "Check policy arguments, their canonical order and the package name.",
    E0512_INVALID_CONFIG => "Use a literal key with a matching value in the root config table.",
    E0513_INVALID_WORKSPACE => "Use a valid virtual [workspace] manifest with clean, unique, confined member directories.",
    E0511_NET_CAP_MISMATCH => "Use a matching network policy with an explicit host and port for restricted native operations.",
    E0510_FS_CAP_MISMATCH => "Use the exact file handle root and mode. Writes require ReadWrite.",
    E0506_INVALID_MANIFEST => "Correct the package manifest at the indicated field.",
    E0601_ABI_FORBIDDEN_TYPE => "Use a type supported by the C ABI.",
    E0602_REPR_C_PADDING => "Make C layout padding explicit.",
    E0605_CODEGEN_ERROR => "Check GPU dispatch, target support and validator tools.",
    E0603_CODEGEN_ERROR => "Check the backend diagnostic and target configuration.",
    W0701_VACUOUS_REQUIRES => "Remove or relax conflicting requires clauses so that at least one input can satisfy them.",
    W0601_LARGE_HOST_STACK => "The estimated call chain may exhaust the host stack. Reduce local storage or increase the stack available to this entry point.",
    E0606_STACK_BUDGET_EXCEEDED => "Thread arguments and results each permit 65536 bytes and 4096-byte alignment. Static stack usage exceeds the budget or cannot be bounded. Remove recursion and calls to external functions, reduce local allocations, or increase --max-stack-bytes. The default is 4096 bytes on 32-bit targets and 16384 bytes on 64-bit bare-metal targets. The estimate reserves 256 bytes per function for sequential memory move, arena clear, zeroize, constant-time and DMA helpers, and for 64-bit division or remainder on 32-bit targets. Freestanding ELF builds also check each machine frame in .stack_sizes. Allow additional space for interrupts and runtime code.",
    E0607_BINARY_VERIFY_FAILED => "Native verification failed. Check the target, capability grants, symbols, archive index and executable loader. Only standard startup code is allowed. No artifacts were published.",
    E0608_NATIVE_RT_LINK_FAILED => "Check the native Clang toolchain, SDK and runtime link.",
    E0609_BOOT_IMAGE_LINK_FAILED => "Check freestanding ELF sections, relocations, undefined symbols, and boot memory limits.",
    E0604_UNSUPPORTED_TARGET => "Select a supported target triple.",
    E0901_FMT_INVALID_INPUT => "Correct the source syntax before formatting.",
    E0902_FMT_AST_MISMATCH => "Formatting did not preserve the syntax tree. Report this formatter bug.",
    E0903_FMT_IO_ERROR => "Check format arguments, permissions and paths. Symlinks are forbidden.",
    E0801_COMPTIME_FUEL_EXCEEDED => "Reduce the work done during constant evaluation.",
    E0802_COMPTIME_FORBIDDEN_OP => "Remove operations forbidden during constant evaluation.",
    E0803_COMPTIME_TRAP => "Check constant operands for arithmetic traps.",
    E0805_GENERIC_INSTANTIATION_LIMIT => "Reduce the number of generic instantiations.",
    E0806_GENERIC_FFI_FORBIDDEN => "Expose a concrete function at the FFI boundary.",
    E0807_INVALID_LAYOUT_ATTR => "Check the representation and alignment attributes.",
    E0808_INVALID_ATOMIC_ORDER => "Choose a memory order valid for this atomic operation.",
    E0804_COMPTIME_CYCLE => "Break the cycle in constant evaluation.",
    E0701_REFINEMENT_TIMEOUT => "Simplify the refinement to fit the proof budget.",
    E0702_REFINEMENT_UNPROVEN => "Establish the required predicate on every path.",
    E0705_LOOP_INVARIANT_ENTRY => "Establish the invariant before entering the loop.",
    E0708_UNSUPPORTED_RECURSION_DESCENT => "Use a concrete function with direct recursion on the same instance.",
    E0707_DECREASES_DESCENT => "Prove strict unsigned descent without wraparound on every loop back edge and direct recursive call.",
    E0706_LOOP_INVARIANT_PRESERVATION => "Restore the invariant before continuing the loop.",
    E0704_CONTRACT_BOUNDARY_FORBIDDEN => "Remove the contract from this boundary or use explicit returns.",
    E0703_REFINEMENT_INVALID_PREDICATE => "Use a supported refinement expression.",
}

#[test]
fn unique_explained_codes() {
    let mut names = std::collections::HashSet::new();
    let mut numbers = std::collections::HashSet::new();
    for code in ErrorCode::ALL {
        let name = code.as_str();
        let (number, _) = name.split_once('_').unwrap();
        assert!(
            number.len() == 5
                && (number.starts_with("E0") || number.starts_with("W0"))
                && number[2..].bytes().all(|b| b.is_ascii_digit())
        );
        assert!(names.insert(name) && numbers.insert(number), "{name}");
        assert_eq!(code.is_warning(), number.starts_with('W'));
        assert!(!code.explanation().trim().is_empty());
    }
}

impl ErrorCode {
    pub const fn is_warning(self) -> bool {
        matches!(
            self,
            Self::W0601_LARGE_HOST_STACK | Self::W0701_VACUOUS_REQUIRES
        )
    }

    pub const fn default_obligation_kind(self) -> ObligationKind {
        match self {
            Self::E0901_FMT_INVALID_INPUT
            | Self::E0902_FMT_AST_MISMATCH
            | Self::E0903_FMT_IO_ERROR
            | Self::E0101_INVALID_UTF8_BOM
            | Self::E0102_UNEXPECTED_TOKEN
            | Self::E0103_UNTERMINATED_LITERAL
            | Self::E0104_INVALID_ESCAPE
            | Self::E0105_INVALID_INT_LITERAL
            | Self::E0106_EXPECTED_ITEM
            | Self::E0107_EXPECTED_EXPR
            | Self::E0108_EXPECTED_TYPE
            | Self::E0109_RESERVED_GPU_SPACE
            | Self::E0110_NESTED_MEMORY_SPACE
            | Self::E0111_EXPECTED_PATTERN
            | Self::E0113_NESTING_LIMIT_EXCEEDED
            | Self::E0112_INVALID_CALL_ARG_MODE => ObligationKind::Syntax,

            Self::E0201_SECOND_CLASS_FORBIDDEN
            | Self::E0218_ALIAS_CONFLICT
            | Self::E0219_GPU_DATA_RACE
            | Self::E0237_GPU_BARRIER_DIVERGENCE
            | Self::E0238_GPU_SHARED_BUDGET
            | Self::E0203_ALIAS_CONFLICT
            | Self::E0204_BORROWED_MUTATION
            | Self::E0205_MUT_SLICE_FROM_IMMUT
            | Self::E0206_SECOND_CLASS_ASSIGN
            | Self::E0207_BORROW_OUTLIVES_ROOT => ObligationKind::MvsAlias,

            Self::E0202_TYPE_MISMATCH
            | Self::E0217_TYPE_MISMATCH
            | Self::E0208_UNKNOWN_IDENT
            | Self::E0209_MONO_DEPTH_EXCEEDED
            | Self::E0210_NON_EXHAUSTIVE_MATCH
            | Self::E0211_INVALID_PLACE
            | Self::E0212_IMMUTABLE_ASSIGN
            | Self::E0213_NOT_COPY
            | Self::E0801_COMPTIME_FUEL_EXCEEDED
            | Self::E0802_COMPTIME_FORBIDDEN_OP
            | Self::E0803_COMPTIME_TRAP
            | Self::E0805_GENERIC_INSTANTIATION_LIMIT
            | Self::E0808_INVALID_ATOMIC_ORDER
            | Self::E0804_COMPTIME_CYCLE
            | Self::E0214_INVALID_CONST
            | Self::E0215_ARG_COUNT_MISMATCH
            | Self::E0216_INVALID_TRY_CONTEXT
            | Self::E0220_IMPORT_CYCLE
            | Self::E0221_PRIVATE_ITEM
            | Self::E0222_UNKNOWN_MODULE
            | Self::E0223_UNKNOWN_IMPORT_SYMBOL
            | Self::E0229_MISSING_ASSOC_TYPE
            | Self::E0230_UNKNOWN_ASSOC_TYPE
            | Self::E0231_DUPLICATE_ASSOC_TYPE
            | Self::E0232_AMBIGUOUS_ASSOC_TYPE
            | Self::E0235_BUILTIN_TRAIT_FORBIDDEN
            | Self::E0236_INVALID_DYN_TRAIT
            | Self::E0234_ASSOC_TYPE_MISMATCH
            | Self::E0233_UNSUPPORTED_ASSOC_PROJECTION
            | Self::E0228_TRAIT_CONTRACT_MISMATCH
            | Self::E0227_TRAIT_IMPL_OVERLAP
            | Self::E0226_TRAIT_ORPHAN_IMPL
            | Self::E0225_INVALID_ARENA_CAPACITY
            | Self::E0224_TEST_SIGNATURE => ObligationKind::Type,

            Self::E0301_LINEAR_NOT_CONSUMED
            | Self::E0302_LINEAR_USE_AFTER_MOVE
            | Self::E0303_LINEAR_OVERWRITE
            | Self::E0304_LINEAR_BRANCH_MISMATCH
            | Self::E0306_LINEAR_SHADOW
            | Self::E0307_LINEAR_IN_NON_LINEAR
            | Self::E0308_PRIVATE_FIELD
            | Self::E0309_LINEAR_UNUSED_EXPR
            | Self::E0310_LINEAR_ARRAY_UNSUPPORTED
            | Self::E0311_LINEAR_PARTIAL_MOVE => ObligationKind::LinearState,

            Self::E0401_SPACE_MISMATCH
            | Self::E0406_SPACE_ON_TYPE_PARAM
            | Self::E0412_SPACE_LEAK
            | Self::E0415_GPU_HOST_DEREF
            | Self::E0416_KERNEL_FORBIDDEN_OP
            | Self::E0417_GPU_CONFIDENTIAL_REQUIRED
            | Self::E0414_DMA_DIRECT_ACCESS => ObligationKind::MemorySpace,

            Self::E0501_CAP_FORGE
            | Self::E0508_CAP_UNAUTHORIZED
            | Self::E0502_MISSING_CAP
            | Self::E0503_MANIFEST_CAP_DENIED
            | Self::E0504_UNTRUSTED_FFI
            | Self::E0505_FFI_SYMBOL_COLLISION
            | Self::E0507_CAP_ESCALATION
            | Self::E0509_INVALID_CAP_POLICY
            | Self::E0512_INVALID_CONFIG
            | Self::E0513_INVALID_WORKSPACE
            | Self::E0511_NET_CAP_MISMATCH
            | Self::E0510_FS_CAP_MISMATCH
            | Self::E0506_INVALID_MANIFEST => ObligationKind::Capability,

            Self::E0601_ABI_FORBIDDEN_TYPE
            | Self::E0602_REPR_C_PADDING
            | Self::E0605_CODEGEN_ERROR
            | Self::W0601_LARGE_HOST_STACK
            | Self::E0606_STACK_BUDGET_EXCEEDED
            | Self::E0607_BINARY_VERIFY_FAILED
            | Self::E0608_NATIVE_RT_LINK_FAILED
            | Self::E0609_BOOT_IMAGE_LINK_FAILED
            | Self::E0604_UNSUPPORTED_TARGET
            | Self::E0806_GENERIC_FFI_FORBIDDEN
            | Self::E0807_INVALID_LAYOUT_ATTR
            | Self::E0603_CODEGEN_ERROR => ObligationKind::Abi,
            Self::W0701_VACUOUS_REQUIRES
            | Self::E0701_REFINEMENT_TIMEOUT
            | Self::E0702_REFINEMENT_UNPROVEN
            | Self::E0705_LOOP_INVARIANT_ENTRY
            | Self::E0707_DECREASES_DESCENT
            | Self::E0708_UNSUPPORTED_RECURSION_DESCENT
            | Self::E0706_LOOP_INVARIANT_PRESERVATION
            | Self::E0704_CONTRACT_BOUNDARY_FORBIDDEN
            | Self::E0703_REFINEMENT_INVALID_PREDICATE => ObligationKind::Refinement,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A structured compiler diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: ErrorCode,
    pub severity: Severity,
    pub message: String,
    pub span: Span,
    pub labels: Vec<Label>,
    pub obligation: Obligation,
    pub suggested_fix: Option<String>,
}

impl Diagnostic {
    pub fn error(code: ErrorCode, span: Span, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: if code.is_warning() {
                Severity::Warning
            } else {
                Severity::Error
            },
            message: message.into(),
            span,
            labels: Vec::new(),
            obligation: Obligation {
                kind: code.default_obligation_kind(),
                expected: None,
                actual: None,
                required_capability: None,
                counterexample: None,
            },
            suggested_fix: None,
        }
    }

    #[must_use]
    pub fn with_label(mut self, span: Span, message: impl Into<String>) -> Self {
        self.labels.push(Label {
            span,
            message: message.into(),
        });
        self
    }

    #[must_use]
    pub fn with_expected_actual(
        mut self,
        expected: impl Into<String>,
        actual: impl Into<String>,
    ) -> Self {
        self.obligation.expected = Some(expected.into());
        self.obligation.actual = Some(actual.into());
        self
    }

    #[must_use]
    pub fn with_required_capability(mut self, cap: impl Into<String>) -> Self {
        self.obligation.required_capability = Some(cap.into());
        self
    }

    #[must_use]
    pub fn with_suggested_fix(mut self, fix: impl Into<String>) -> Self {
        self.suggested_fix = Some(fix.into());
        self
    }
}

/// Pre-optimization stack estimate for a hosted entry point.
#[derive(Debug, Clone)]
pub struct HostStack {
    pub entry: String,
    pub thread: bool,
    pub frame_bytes: Option<u64>,
    pub max_call_chain_bytes: Option<u64>,
}

/// Accumulator for compiler diagnostics.
#[derive(Debug, Default, Clone)]
pub struct DiagBag {
    items: Vec<Diagnostic>,
    // Shared by all consumers of a generic declaration, including initializers.
    requires: std::collections::HashMap<Span, bool>,
    pub artifact_path: Option<String>,
    pub host_stack: Vec<HostStack>,
}

impl DiagBag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, diag: Diagnostic) {
        self.items.push(diag);
    }

    pub fn record_requires(&mut self, span: Span, contradiction: bool) {
        let code = ErrorCode::W0701_VACUOUS_REQUIRES;
        match self.requires.entry(span) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(contradiction);
                if contradiction {
                    self.push(
                        Diagnostic::error(code, span, "no input satisfies these requires clauses")
                            .with_suggested_fix(code.explanation()),
                    );
                }
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                if *e.get() && !contradiction {
                    e.insert(false);
                    self.items
                        .retain(|item| item.code != code || item.span != span);
                }
            }
        }
    }

    pub fn extend(&mut self, other: Self) {
        for item in other.items {
            if item.code == ErrorCode::W0701_VACUOUS_REQUIRES {
                self.record_requires(item.span, true);
            } else {
                self.push(item);
            }
        }
        for (span, contradiction) in other.requires {
            if !contradiction {
                self.record_requires(span, false);
            }
        }
        self.host_stack.extend(other.host_stack);
    }

    pub fn items(&self) -> &[Diagnostic] {
        &self.items
    }

    pub fn error_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }

    /// Render diagnostics in deterministic `--diag=json` schema v1 format.
    pub fn render_json(&self, sources: &SourceMap) -> String {
        let mut w = JsonWriter::new();
        w.begin_object();
        w.field_u64("schema_version", DIAG_SCHEMA_VERSION);
        w.field_str("compiler_version", COMPILER_VERSION);
        w.field_usize("error_count", self.error_count());
        w.field_usize("warning_count", self.warning_count());
        if let Some(path) = &self.artifact_path {
            w.key("artifact_path");
            w.str_val(path);
        }
        if !self.host_stack.is_empty() {
            w.key("host_stack");
            w.begin_array();
            for entry in &self.host_stack {
                w.begin_object();
                w.field_str("entry", &entry.entry);
                w.field_bool("thread", entry.thread);
                for (key, value) in [
                    ("frame_bytes", entry.frame_bytes),
                    ("max_call_chain_bytes", entry.max_call_chain_bytes),
                ] {
                    w.key(key);
                    if let Some(n) = value {
                        w.u64_val(n);
                    } else {
                        w.str_val("unbounded");
                    }
                }
                w.end_object();
            }
            w.end_array();
        }
        w.key("diagnostics");
        w.begin_array();
        for d in &self.items {
            write_diagnostic_json(&mut w, d, sources);
        }
        w.end_array();
        w.end_object();
        w.finish()
    }

    /// Render human-readable compiler diagnostics.
    pub fn render_human(&self, sources: &SourceMap) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        for d in &self.items {
            let _ = writeln!(out, "{}[{}]: {}", d.severity.as_str(), d.code, d.message);
            if let Some(file) = sources.get(d.span.file) {
                let start = file.line_col(d.span.start);
                let _ = writeln!(out, "  --> {}:{}:{}", file.path, start.line, start.col);
                if let Some(line_str) = file.line_text(start.line) {
                    let _ = writeln!(out, "   |");
                    let _ = writeln!(out, "{:>2} | {}", start.line, line_str);
                }
            }
            for label in &d.labels {
                if let Some(file) = sources.get(label.span.file) {
                    let lc = file.line_col(label.span.start);
                    let _ = writeln!(
                        out,
                        "  note ({}:{}:{}): {}",
                        file.path, lc.line, lc.col, label.message
                    );
                } else {
                    let _ = writeln!(out, "  note: {}", label.message);
                }
            }
            if let Some(bindings) = &d.obligation.counterexample {
                for binding in bindings {
                    let _ = writeln!(
                        out,
                        "  counterexample: {} = {}",
                        binding.name, binding.value
                    );
                }
            }
            if let Some(fix) = &d.suggested_fix {
                let _ = writeln!(out, "  help: {fix}");
            }
        }
        out
    }
}

fn write_span_json(w: &mut JsonWriter, span: Span, sources: &SourceMap) {
    w.begin_object();
    if let Some(file) = sources.get(span.file) {
        let start = file.line_col(span.start);
        let end = file.line_col(span.end);
        w.field_str("file", &file.path);
        w.field_u64("start_byte", u64::from(span.start));
        w.field_u64("end_byte", u64::from(span.end));
        w.field_u64("start_line", u64::from(start.line));
        w.field_u64("start_col", u64::from(start.col));
        w.field_u64("end_line", u64::from(end.line));
        w.field_u64("end_col", u64::from(end.col));
    } else {
        w.field_str("file", "<unknown>");
        w.field_u64("start_byte", u64::from(span.start));
        w.field_u64("end_byte", u64::from(span.end));
        w.field_u64("start_line", 0);
        w.field_u64("start_col", 0);
        w.field_u64("end_line", 0);
        w.field_u64("end_col", 0);
    }
    w.end_object();
}

fn write_diagnostic_json(w: &mut JsonWriter, d: &Diagnostic, sources: &SourceMap) {
    w.begin_object();
    w.field_str("code", d.code.as_str());
    w.field_str("severity", d.severity.as_str());
    w.field_str("message", &d.message);
    w.key("span");
    write_span_json(w, d.span, sources);
    w.key("labels");
    w.begin_array();
    for label in &d.labels {
        w.begin_object();
        w.key("span");
        write_span_json(w, label.span, sources);
        w.field_str("message", &label.message);
        w.end_object();
    }
    w.end_array();
    write_properties(w, d);
    w.end_object();
}

pub fn write_properties(w: &mut JsonWriter, d: &Diagnostic) {
    w.key("obligation");
    w.begin_object();
    w.field_str("kind", d.obligation.kind.as_str());
    if let Some(bindings) = &d.obligation.counterexample {
        w.key("counterexample");
        w.begin_array();
        for binding in bindings {
            w.begin_object();
            w.field_str("name", &binding.name);
            w.field_str("value", &binding.value);
            w.end_object();
        }
        w.end_array();
    }
    w.field_opt_str("expected", d.obligation.expected.as_deref());
    w.field_opt_str("actual", d.obligation.actual.as_deref());
    w.field_opt_str(
        "required_capability",
        d.obligation.required_capability.as_deref(),
    );
    w.end_object();
    w.field_opt_str("suggested_fix", d.suggested_fix.as_deref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e0503_has_no_implicit_manifest_hint() {
        let mut sm = SourceMap::new();
        let span = Span::new(sm.add_file("m.sx", "test"), 0, 4);
        let denial = Diagnostic::error(
            ErrorCode::E0503_MANIFEST_CAP_DENIED,
            span,
            "test capability denied",
        );
        assert_eq!(denial.suggested_fix, None);
    }

    #[test]
    fn vacuity_warning_across_consumers() {
        let mut sm = SourceMap::new();
        let span = Span::new(sm.add_file("m.sx", "false"), 0, 5);
        let mut bag = DiagBag::new();
        bag.record_requires(span, true);
        bag.record_requires(span, true);
        assert_eq!(bag.warning_count(), 1);
        assert!(!bag.has_errors());
        let json = bag.render_json(&sm);
        assert!(json.contains("\"severity\":\"warning\""));
        assert!(json.contains(ErrorCode::W0701_VACUOUS_REQUIRES.explanation()));
        let mut feasible = DiagBag::new();
        feasible.record_requires(span, false);
        bag.extend(feasible);
        bag.record_requires(span, true);
        assert_eq!(bag.warning_count(), 0);
    }

    #[test]
    fn diag_json_matches_schema_v1() {
        let mut sm = SourceMap::new();
        let fid = sm.add_file("src/test.sx", "module test\nlet x: u8@enclave = 1;\n");
        let mut bag = DiagBag::new();
        bag.push(
            Diagnostic::error(
                ErrorCode::E0412_SPACE_LEAK,
                Span::new(fid, 12, 34),
                "cannot pass `@enclave` where `@dma_shared` is expected",
            )
            .with_label(Span::new(fid, 16, 17), "originates in `@enclave`")
            .with_expected_actual("@dma_shared", "@enclave")
            .with_required_capability("Crypto | Declassify")
            .with_suggested_fix("encrypt with `cap Crypto`"),
        );

        let rendered = bag.render_json(&sm);
        assert!(rendered.contains("\"schema_version\":1"));
        assert!(rendered.contains("\"error_count\":1"));
        assert!(rendered.contains("\"code\":\"E0412_SPACE_LEAK\""));
        assert!(rendered.contains("\"kind\":\"memory_space\""));
        assert!(rendered.contains("\"expected\":\"@dma_shared\""));
        assert!(rendered.contains("\"actual\":\"@enclave\""));
        assert!(rendered.contains("\"required_capability\":\"Crypto | Declassify\""));
        assert!(rendered.contains("\"start_line\":2"));
        assert!(rendered.contains("\"start_col\":1"));
    }

    #[test]
    fn human_renderer_includes_file_and_line() {
        let mut sm = SourceMap::new();
        let fid = sm.add_file("src/demo.sx", "module demo\nfn main() {}\n");
        let mut bag = DiagBag::new();
        bag.push(Diagnostic::error(
            ErrorCode::E0102_UNEXPECTED_TOKEN,
            Span::new(fid, 12, 14),
            "unexpected token",
        ));
        let human = bag.render_human(&sm);
        assert!(human.contains("error[E0102_UNEXPECTED_TOKEN]: unexpected token"));
        assert!(human.contains("src/demo.sx:2:1"));
    }
}
