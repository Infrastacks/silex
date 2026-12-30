//! Built-in Silex v0.1 compiler intrinsics registry.

use silex_ast::{IntPrim, MemorySpace, ParamMode, PrimType};

use crate::types::{CapPolicyId, SpacedTy, Ty};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ordering {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
}

impl Ordering {
    pub fn parse(e: &silex_ast::Expr) -> Option<Self> {
        let silex_ast::ExprKind::Ident(n) = &e.kind else {
            return None;
        };
        Self::from_name(&n.name)
    }
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "Relaxed" => Self::Relaxed,
            "Acquire" => Self::Acquire,
            "Release" => Self::Release,
            "AcqRel" => Self::AcqRel,
            "SeqCst" => Self::SeqCst,
            _ => return None,
        })
    }
    pub fn permits_failure(self, failure: Self) -> bool {
        use Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst};
        match failure {
            Relaxed => true,
            Acquire => matches!(self, Acquire | AcqRel | SeqCst),
            SeqCst => self == SeqCst,
            Release | AcqRel => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostOp {
    ArgsCount,
    ArgsCopy,
    ClockMonotonicNs,
    ClockUtcSecs,
    RngFill,
    RngFillEnclave,
}
impl HostOp {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::ArgsCount => "__silex_args_count",
            Self::ArgsCopy => "__silex_args_copy",
            Self::ClockMonotonicNs => "__silex_clock_monotonic_ns",
            Self::ClockUtcSecs => "__silex_clock_utc_secs",
            Self::RngFill => "__silex_rng_fill",
            Self::RngFillEnclave => "__silex_rng_fill_enclave",
        }
    }
    pub fn clock(self) -> bool {
        matches!(self, Self::ClockMonotonicNs | Self::ClockUtcSecs)
    }
    pub fn token(self) -> CapPolicyId {
        if matches!(self, Self::ArgsCount | Self::ArgsCopy) {
            CapPolicyId::ARGS
        } else if self.clock() {
            CapPolicyId::CLOCK
        } else {
            CapPolicyId::RNG
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsOp {
    Open,
    Read,
    ReadEnclave,
    ReadEnclaveStrict,
    Write,
    Pread,
    Pwrite,
    Sync,
    Close,
    MmapRo,
    MmapRoStrict,
    MmapClose,
}
impl FsOp {
    pub const fn enclave_dst(self) -> bool {
        matches!(self, Self::ReadEnclave | Self::ReadEnclaveStrict)
    }
    pub fn allows_mode(self, mode: silex_ast::FsMode) -> bool {
        use silex_ast::FsMode::{ReadOnly, ReadWrite};
        match self {
            Self::ReadEnclaveStrict | Self::MmapRo | Self::MmapRoStrict | Self::MmapClose => {
                mode == ReadOnly
            }
            Self::Write | Self::Pwrite | Self::Sync => mode == ReadWrite,
            Self::Open | Self::Close | Self::Read | Self::Pread | Self::ReadEnclave => true,
        }
    }
    pub fn writes(self) -> bool {
        matches!(self, Self::Write | Self::Pwrite | Self::Sync)
    }
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Open => "__silex_fs_open",
            Self::Read => "__silex_fs_read",
            Self::ReadEnclave => "__silex_fs_read_enclave",
            Self::ReadEnclaveStrict => "__silex_fs_read_enclave_strict",
            Self::Write => "__silex_fs_write",
            Self::Pread => "__silex_fs_pread",
            Self::Pwrite => "__silex_fs_pwrite",
            Self::Sync => "__silex_fs_sync",
            Self::Close => "__silex_fs_close",
            Self::MmapRo => "__silex_fs_mmap_ro",
            Self::MmapRoStrict => "__silex_fs_mmap_ro_strict",
            Self::MmapClose => "__silex_fs_mmap_close",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcOp {
    WaitTimeout,
    PipeReadTimeout,
    StdioTake,
    StdinRead,
    StdoutWrite,
    StdinClose,
    StdoutClose,

    Pipe,
    Spawn,
    SpawnIo,
    Wait,
    Kill,
    PipeRead,
    PipeWrite,
    PipeReadClose,
    PipeWriteClose,
}
impl ProcOp {
    pub const STDIO: [Self; 5] = [
        Self::StdioTake,
        Self::StdinRead,
        Self::StdoutWrite,
        Self::StdinClose,
        Self::StdoutClose,
    ];
    pub fn stdio(self) -> bool {
        Self::STDIO.contains(&self)
    }
    pub const ALL: [Self; 11] = [
        Self::WaitTimeout,
        Self::PipeReadTimeout,
        Self::Pipe,
        Self::Spawn,
        Self::SpawnIo,
        Self::Wait,
        Self::Kill,
        Self::PipeRead,
        Self::PipeWrite,
        Self::PipeReadClose,
        Self::PipeWriteClose,
    ];
    pub fn symbol(self) -> &'static str {
        match self {
            Self::WaitTimeout => "__silex_proc_wait_timeout",
            Self::PipeReadTimeout => "__silex_proc_pipe_read_timeout",
            Self::StdioTake => "__silex_stdio_take",
            Self::StdinRead => "__silex_stdin_read",
            Self::StdoutWrite => "__silex_stdout_write",
            Self::StdinClose => "__silex_stdin_close",
            Self::StdoutClose => "__silex_stdout_close",
            Self::Pipe => "__silex_proc_pipe",
            Self::Spawn => "__silex_proc_spawn",
            Self::SpawnIo => "__silex_proc_spawn_io",
            Self::Wait => "__silex_proc_wait",
            Self::Kill => "__silex_proc_kill",
            Self::PipeRead => "__silex_proc_pipe_read",
            Self::PipeWrite => "__silex_proc_pipe_write",
            Self::PipeReadClose => "__silex_proc_pipe_read_close",
            Self::PipeWriteClose => "__silex_proc_pipe_write_close",
        }
    }
    pub fn spawns(self) -> bool {
        matches!(self, Self::Spawn | Self::SpawnIo)
    }
    pub fn closes(self) -> bool {
        matches!(
            self,
            Self::PipeReadClose | Self::PipeWriteClose | Self::StdinClose | Self::StdoutClose
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetOp {
    TcpConnect,
    TcpBind,
    TcpAccept,
    TcpRead,
    TcpWrite,
    TcpShutdownWrite,
    TcpClose,
    ListenerClose,
    UdpBind,
    UdpConnect,
    UdpSend,
    UdpRecvFrom,
    UdpClose,
    ReactorNew,
    ReactorRegisterTcpStream,
    ReactorRegisterTcpListener,
    ReactorRegisterUdp,
    ReactorDeregisterTcpStream,
    ReactorDeregisterTcpListener,
    ReactorDeregisterUdp,
    ReactorPoll,
    ReactorClose,
}
impl NetOp {
    pub const ALL: [Self; 22] = [
        Self::TcpConnect,
        Self::TcpBind,
        Self::TcpAccept,
        Self::TcpRead,
        Self::TcpWrite,
        Self::TcpShutdownWrite,
        Self::TcpClose,
        Self::ListenerClose,
        Self::UdpBind,
        Self::UdpConnect,
        Self::UdpSend,
        Self::UdpRecvFrom,
        Self::UdpClose,
        Self::ReactorNew,
        Self::ReactorRegisterTcpStream,
        Self::ReactorRegisterTcpListener,
        Self::ReactorRegisterUdp,
        Self::ReactorDeregisterTcpStream,
        Self::ReactorDeregisterTcpListener,
        Self::ReactorDeregisterUdp,
        Self::ReactorPoll,
        Self::ReactorClose,
    ];
    pub fn symbol(self) -> &'static str {
        match self {
            Self::TcpConnect => "__silex_net_tcp_connect",
            Self::TcpBind => "__silex_net_tcp_bind",
            Self::TcpAccept => "__silex_net_tcp_accept",
            Self::TcpRead => "__silex_net_tcp_read",
            Self::TcpWrite => "__silex_net_tcp_write",
            Self::TcpShutdownWrite => "__silex_net_tcp_shutdown_write",
            Self::TcpClose => "__silex_net_tcp_close",
            Self::ListenerClose => "__silex_net_listener_close",
            Self::UdpBind => "__silex_net_udp_bind",
            Self::UdpConnect => "__silex_net_udp_connect",
            Self::UdpSend => "__silex_net_udp_send",
            Self::UdpRecvFrom => "__silex_net_udp_recv_from",
            Self::UdpClose => "__silex_net_udp_close",
            Self::ReactorNew => "__silex_reactor_new",
            Self::ReactorRegisterTcpStream => "__silex_reactor_register_tcp_stream",
            Self::ReactorRegisterTcpListener => "__silex_reactor_register_tcp_listener",
            Self::ReactorRegisterUdp => "__silex_reactor_register_udp",
            Self::ReactorDeregisterTcpStream => "__silex_reactor_deregister_tcp_stream",
            Self::ReactorDeregisterTcpListener => "__silex_reactor_deregister_tcp_listener",
            Self::ReactorDeregisterUdp => "__silex_reactor_deregister_udp",
            Self::ReactorPoll => "__silex_reactor_poll",
            Self::ReactorClose => "__silex_reactor_close",
        }
    }
    pub fn reactor(self) -> bool {
        self.symbol().starts_with("__silex_reactor_")
    }
    pub fn endpoint(self) -> bool {
        matches!(
            self,
            Self::TcpConnect | Self::UdpConnect | Self::TcpBind | Self::UdpBind
        )
    }
    pub fn accepts(self, p: &silex_ast::CapKind) -> bool {
        use NetOp::{ListenerClose, TcpAccept, TcpBind, TcpConnect, UdpBind, UdpConnect};
        match p.native_net() {
            Some((1, _)) => true,
            Some((2, _)) => !matches!(self, TcpBind | UdpBind | TcpAccept | ListenerClose),
            Some((3, _)) => !matches!(self, TcpConnect | UdpConnect),
            _ => false,
        }
    }
    pub fn socket(self) -> Option<silex_ast::NetHandle> {
        use NetOp::{
            ReactorDeregisterTcpListener, ReactorDeregisterTcpStream, ReactorDeregisterUdp,
            ReactorRegisterTcpListener, ReactorRegisterTcpStream, ReactorRegisterUdp,
        };
        use silex_ast::NetHandle::{TcpListener, TcpStream, UdpSocket};
        Some(match self {
            ReactorRegisterTcpListener | ReactorDeregisterTcpListener => TcpListener,
            ReactorRegisterTcpStream | ReactorDeregisterTcpStream => TcpStream,
            ReactorRegisterUdp | ReactorDeregisterUdp => UdpSocket,
            _ => return None,
        })
    }
    pub fn receiver(self) -> Option<silex_ast::NetHandle> {
        use NetOp::{
            ListenerClose, ReactorNew, TcpAccept, TcpBind, TcpClose, TcpConnect, TcpRead, TcpWrite,
            UdpBind, UdpClose, UdpConnect, UdpRecvFrom, UdpSend,
        };
        use silex_ast::NetHandle::{Reactor, TcpListener, TcpStream, UdpSocket};
        Some(match self {
            TcpBind | UdpBind | TcpConnect | UdpConnect | ReactorNew => return None,
            TcpAccept | ListenerClose => TcpListener,
            TcpRead | TcpWrite | Self::TcpShutdownWrite | TcpClose => TcpStream,
            UdpSend | UdpRecvFrom | UdpClose => UdpSocket,
            _ => Reactor,
        })
    }
    pub fn output(self) -> Option<silex_ast::NetHandle> {
        use NetOp::{ReactorNew, TcpAccept, TcpBind, TcpConnect, UdpBind, UdpConnect};
        use silex_ast::NetHandle::{Reactor, TcpListener, TcpStream, UdpSocket};
        Some(match self {
            TcpConnect | TcpAccept => TcpStream,
            TcpBind => TcpListener,
            UdpConnect | UdpBind => UdpSocket,
            ReactorNew => Reactor,
            _ => return None,
        })
    }
    pub fn closes(self) -> bool {
        matches!(
            self,
            Self::TcpClose | Self::ListenerClose | Self::UdpClose | Self::ReactorClose
        )
    }
    pub fn has_output(self) -> bool {
        self != Self::TcpShutdownWrite && !self.closes() && self.socket().is_none()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThreadOp {
    ParForChunks,
    Spawn,
    Join,
}
impl ThreadOp {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::ParForChunks => "__silex_par_for_chunks",
            Self::Spawn => "__silex_thread_spawn",
            Self::Join => "__silex_thread_join",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntrinsicKind {
    Numeric(Numeric),
    Proc(ProcOp),
    ExtractProc,
    Net(NetOp),
    Host(HostOp),
    Fs(FsOp),
    MmapAsSlice,
    AtomicNew(IntPrim),
    AtomicLoad(IntPrim, Ordering),
    AtomicStore(IntPrim, Ordering),
    AtomicFetchAdd(IntPrim, Ordering),
    AtomicCas(IntPrim, Ordering, Ordering),
    MmioRegion,
    WasiClockTimeGet,
    WasiRandomGet,
    WasiFdRead,
    WasiFdWrite,
    WasiPathOpenRo,
    WasiPathOpenCreate,
    WasiFdReadHandle,
    WasiFdWriteHandle,
    WasiFdClose,
    MmioRead(IntPrim),
    MmioWrite(IntPrim),
    TeeTdxMmioRead(IntPrim),
    TeeSnpMmioRead(IntPrim),
    TeeTdxMmioWrite(IntPrim),
    TeeSnpMmioWrite(IntPrim),
    TeeVmgexit,
    TeePvalidate,
    TeeSnpTakeVmpck,
    TeeSnpExtendedGuestRequest,
    TeeSnpGuestRequest,
    TeeTdxGetQuote,
    TeeTdxGetReport,
    TeeTdcallRtmrExtend,
    TeeTdcall,
    PioIn(IntPrim),
    PioOut(IntPrim),
    MmioFence,
    CtEq,
    CtSelect,
    CtEqBytes,
    ArenaNew,
    ArenaAlloc,
    ArenaReset,
    ArenaUsed,
    ArenaRemaining,
    // RootCap capability extractors
    CapExtract(CapPolicyId),
    ExtractFs,
    Attenuate,
    // Memory-space & DMA intrinsics
    SecureZero,
    Declassify,
    SpscNew,
    SpscSplit,
    SpscPush,
    SpscPop,
    DmaAtomicLoad(IntPrim, Ordering),
    DmaAtomicStore(IntPrim, Ordering),
    DmaAtomicFetchAdd(IntPrim, Ordering),
    DmaAtomicCas(IntPrim, Ordering, Ordering),
    DmaReadPod,
    DmaWritePod,
    DmaRead(IntPrim),
    DmaWrite(IntPrim),
    DmaFence,
    CopyFromDma,
    CopyToDma,
    CopyToGpu,
    CopyFromGpu,
    GpuLaunch(crate::types::MonoFnId),
    GpuThreadIdX,
    GpuBlockIdX,
    GpuBlockDimX,
    GpuGridDimX,
    // Non-trapping arithmetic intrinsics
    CheckedAdd(IntPrim),
    CheckedSub(IntPrim),
    CheckedMul(IntPrim),
    OverflowingSubU64,
    WrappingAdd(IntPrim),
    WrappingMul(IntPrim),
    WrappingSub(IntPrim),
    WrappingCast { src: IntPrim, dst: IntPrim },
    BitcastU64ToI64,
    BitcastI64ToU64,
    DivCeilUsize,
    // Byte-order conversion intrinsics
    FromBeBytes(IntPrim),
    ToBeBytes(IntPrim),
    FromLeBytes(IntPrim),
    ToLeBytes(IntPrim),
}

#[derive(Debug, Clone)]
pub struct IntrinsicParam {
    pub mode: ParamMode,
    pub ty: SpacedTy,
}

#[derive(Debug, Clone)]
pub struct IntrinsicSig {
    pub kind: IntrinsicKind,
    pub is_generic_declassify: bool,
    pub params: Vec<IntrinsicParam>,
    pub ret: SpacedTy,
}

impl IntrinsicKind {
    pub(crate) fn enclave_dst(self) -> bool {
        matches!(
            self,
            Self::TeeSnpTakeVmpck | Self::Host(HostOp::RngFillEnclave)
        ) || matches!(self, Self::Fs(op) if op.enclave_dst())
    }

    /// Handle signatures specify the minimum mode. Only raw stdio fixes the root.
    pub fn wasi_requirement(
        self,
        minimum: &silex_ast::CapKind,
        actual: &silex_ast::CapKind,
    ) -> silex_ast::CapKind {
        use silex_ast::CapKind::Fs;
        match (self, minimum, actual) {
            (
                Self::WasiPathOpenRo
                | Self::WasiPathOpenCreate
                | Self::WasiFdReadHandle
                | Self::WasiFdWriteHandle
                | Self::WasiFdClose,
                Fs { mode, .. },
                Fs { root, .. },
            ) => Fs {
                mode: *mode,
                root: root.clone(),
            },
            _ => minimum.clone(),
        }
    }

    pub fn wasi(self) -> bool {
        matches!(
            self,
            Self::WasiClockTimeGet
                | Self::WasiRandomGet
                | Self::WasiFdRead
                | Self::WasiFdWrite
                | Self::WasiPathOpenRo
                | Self::WasiPathOpenCreate
                | Self::WasiFdReadHandle
                | Self::WasiFdWriteHandle
                | Self::WasiFdClose
        )
    }
    pub fn tee(self) -> bool {
        matches!(
            self,
            Self::TeeVmgexit
                | Self::TeePvalidate
                | Self::TeeTdcall
                | Self::TeeSnpTakeVmpck
                | Self::TeeSnpExtendedGuestRequest
                | Self::TeeSnpGuestRequest
                | Self::TeeTdxGetQuote
                | Self::TeeTdxGetReport
                | Self::TeeTdcallRtmrExtend
                | Self::TeeTdxMmioRead(_)
                | Self::TeeSnpMmioRead(_)
                | Self::TeeTdxMmioWrite(_)
                | Self::TeeSnpMmioWrite(_)
        )
    }
    pub fn mmio(self) -> bool {
        self.tee()
            || matches!(
                self,
                Self::MmioRegion
                    | Self::MmioRead(_)
                    | Self::MmioWrite(_)
                    | Self::PioIn(_)
                    | Self::PioOut(_)
                    | Self::MmioFence
            )
    }
    pub fn atomic_access(self) -> bool {
        matches!(
            self,
            Self::AtomicLoad(..)
                | Self::AtomicStore(..)
                | Self::AtomicFetchAdd(..)
                | Self::AtomicCas(..)
        )
    }
}

// Keep spelling, arity, and parameter modes together. Only mutable
// slices require inout. Numeric values are passed by copy.
macro_rules! numeric_ops {
    ($($id:ident, $name:literal, [$($arg:expr),*], $ret:expr;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Numeric { $($id,)* }

        impl Numeric {
            fn lookup(name: &str) -> Option<Self> {
                Some(match name {
                    $($name => Self::$id,)*
                    _ => return None,
                })
            }

            fn signature(self) -> IntrinsicSig {
                use silex_ast::{FloatPrim::*, VectorPrim::*, IntPrim::*};

                fn f(k: silex_ast::FloatPrim) -> Ty { Ty::Prim(PrimType::Float(k)) }
                fn v(k: silex_ast::VectorPrim) -> Ty { Ty::Prim(PrimType::Vector(k)) }
                fn i(k: IntPrim) -> Ty { Ty::Prim(PrimType::Int(k)) }
                let param = |ty| IntrinsicParam {
                    mode: match ty {
                        Ty::Slice(_) => ParamMode::Let,
                        Ty::MutSlice(_) => ParamMode::Inout,
                        _ => ParamMode::Copy,
                    },
                    ty: SpacedTy::host(ty),
                };
                let (params, ret) = match self {
                    $(Self::$id => (vec![$(param($arg)),*], $ret),)*
                };
                IntrinsicSig {
                    kind: IntrinsicKind::Numeric(self),
                    is_generic_declassify: false,
                    params,
                    ret: SpacedTy::host(ret),
                }
            }
        }
    };
}

numeric_ops! {
    GpuBarrier,"gpu_barrier",[], Ty::Unit;
    GpuWarpShuffleXor,"gpu_warp_shuffle_xor_f32",[f(F32),i(U32)],f(F32);
    GpuMma,"gpu_mma_f16_f32",[v(V8F16),v(V8F16),f(F32)],f(F32);
    F16FromBits, "f16_from_bits", [i(U16)], f(F16);
    F16ToBits, "f16_to_bits", [f(F16)], i(U16);
    F16ToF32, "f16_to_f32", [f(F16)], f(F32);
    F32ToF16, "f32_to_f16", [f(F32)], f(F16);
    Bf16FromBits, "bf16_from_bits", [i(U16)], f(Bf16);
    Bf16ToBits, "bf16_to_bits", [f(Bf16)], i(U16);
    Bf16ToF32, "bf16_to_f32", [f(Bf16)], f(F32);
    F32ToBf16, "f32_to_bf16", [f(F32)], f(Bf16);
    F32FromBits, "f32_from_bits", [i(U32)], f(F32);
    F32ToBits, "f32_to_bits", [f(F32)], i(U32);
    F64FromBits, "f64_from_bits", [i(U64)], f(F64);
    F64ToBits, "f64_to_bits", [f(F64)], i(U64);
    F64ToF32, "f64_to_f32", [f(F64)], f(F32);
    F32ToF64, "f32_to_f64", [f(F32)], f(F64);
    I32ToF32, "i32_to_f32", [i(I32)], f(F32);
    U32ToF32, "u32_to_f32", [i(U32)], f(F32);
    F32ToI32Sat, "f32_to_i32_sat", [f(F32)], i(I32);
    F32Sqrt, "f32_sqrt", [f(F32)], f(F32);
    F32Rsqrt, "f32_rsqrt", [f(F32)], f(F32);
    F32Sin, "f32_sin", [f(F32)], f(F32);
    F32Cos, "f32_cos", [f(F32)], f(F32);
    F32Exp, "f32_exp", [f(F32)], f(F32);
    SimdSplatF32x4, "simd_splat_f32x4", [f(F32)], v(V4F32);
    SimdLoadF32x4, "simd_load_f32x4", [Ty::Slice(Box::new(f(F32))), i(Usize)], v(V4F32);
    SimdStoreF32x4, "simd_store_f32x4", [Ty::MutSlice(Box::new(f(F32))), i(Usize), v(V4F32)], Ty::Unit;
    SimdAddF32x4, "simd_add_f32x4", [v(V4F32), v(V4F32)], v(V4F32);
    SimdMulF32x4, "simd_mul_f32x4", [v(V4F32), v(V4F32)], v(V4F32);
    SimdMulAddF32x4, "simd_mul_add_f32x4", [v(V4F32), v(V4F32), v(V4F32)], v(V4F32);
    SimdHaddF32x4, "simd_hadd_f32x4", [v(V4F32)], f(F32);
    SimdSplatF32x8, "simd_splat_f32x8", [f(F32)], v(V8F32);
    SimdLoadF32x8, "simd_load_f32x8", [Ty::Slice(Box::new(f(F32))), i(Usize)], v(V8F32);
    SimdStoreF32x8, "simd_store_f32x8", [Ty::MutSlice(Box::new(f(F32))), i(Usize), v(V8F32)], Ty::Unit;
    SimdAddF32x8, "simd_add_f32x8", [v(V8F32), v(V8F32)], v(V8F32);
    SimdMulF32x8, "simd_mul_f32x8", [v(V8F32), v(V8F32)], v(V8F32);
    SimdMulAddF32x8, "simd_mul_add_f32x8", [v(V8F32), v(V8F32), v(V8F32)], v(V8F32);
    SimdHaddF32x8, "simd_hadd_f32x8", [v(V8F32)], f(F32);
    SimdSplatI32x4, "simd_splat_i32x4", [i(I32)], v(V4I32);
    SimdLoadBf16x8, "simd_load_bf16x8", [Ty::Slice(Box::new(f(Bf16))), i(Usize)], v(V8Bf16);
    SimdStoreBf16x8, "simd_store_bf16x8", [Ty::MutSlice(Box::new(f(Bf16))), i(Usize), v(V8Bf16)], Ty::Unit;
    SimdBf16x8ToF32x8, "simd_bf16x8_to_f32x8", [v(V8Bf16)], v(V8F32);
    SimdF32x8ToBf16x8, "simd_f32x8_to_bf16x8", [v(V8F32)], v(V8Bf16);
    SimdLoadI32x4, "simd_load_i32x4", [Ty::Slice(Box::new(i(I32))), i(Usize)], v(V4I32);
    SimdStoreI32x4, "simd_store_i32x4", [Ty::MutSlice(Box::new(i(I32))), i(Usize), v(V4I32)], Ty::Unit;
    SimdAddI32x4, "simd_add_i32x4", [v(V4I32), v(V4I32)], v(V4I32);
    SimdLoadF16x8, "simd_load_f16x8", [Ty::Slice(Box::new(f(F16))), i(Usize)], v(V8F16);
    SimdStoreF16x8, "simd_store_f16x8", [Ty::MutSlice(Box::new(f(F16))), i(Usize), v(V8F16)], Ty::Unit;
    SimdLoadI8x16, "simd_load_i8x16", [Ty::Slice(Box::new(i(I8))), i(Usize)], v(V16I8);
    SimdF16x8ToF32x8, "simd_f16x8_to_f32x8", [v(V8F16)], v(V8F32);
    SimdF32x8ToF16x8, "simd_f32x8_to_f16x8", [v(V8F32)], v(V8F16);
    SimdDotAccI8x16, "simd_dot_acc_i8x16", [v(V16I8), v(V16I8), v(V4I32)], v(V4I32);
    SimdDotAccQ4x16, "simd_dot_acc_q4x16", [Ty::Slice(Box::new(i(U8))), i(Usize), v(V16I8), v(V4I32)], v(V4I32);
    SimdHaddI32x4, "simd_hadd_i32x4", [v(V4I32)], i(I32);
    SimdDotI8x16, "simd_dot_i8x16", [v(V16I8), v(V16I8), i(I32)], i(I32);
    SimdDotQ4x16, "simd_dot_q4x16", [Ty::Slice(Box::new(i(U8))), i(Usize), v(V16I8), i(I32)], i(I32);
}

impl Numeric {
    // Classify every operation once so bounds and information-flow checks agree.
    fn memory(self) -> (Option<u8>, bool) {
        match self {
            Self::GpuBarrier
            | Self::GpuWarpShuffleXor
            | Self::GpuMma
            | Self::F16FromBits
            | Self::F16ToBits
            | Self::F16ToF32
            | Self::F32ToF16
            | Self::Bf16FromBits
            | Self::Bf16ToBits
            | Self::Bf16ToF32
            | Self::F32ToBf16
            | Self::F32FromBits
            | Self::F32ToBits
            | Self::F64FromBits
            | Self::F64ToBits
            | Self::F64ToF32
            | Self::F32ToF64
            | Self::I32ToF32
            | Self::U32ToF32
            | Self::F32ToI32Sat
            | Self::F32Sqrt
            | Self::F32Rsqrt
            | Self::F32Sin
            | Self::F32Cos
            | Self::F32Exp
            | Self::SimdSplatF32x4
            | Self::SimdAddF32x4
            | Self::SimdMulF32x4
            | Self::SimdMulAddF32x4
            | Self::SimdHaddF32x4
            | Self::SimdSplatF32x8
            | Self::SimdAddF32x8
            | Self::SimdMulF32x8
            | Self::SimdMulAddF32x8
            | Self::SimdHaddF32x8
            | Self::SimdSplatI32x4
            | Self::SimdBf16x8ToF32x8
            | Self::SimdF32x8ToBf16x8
            | Self::SimdAddI32x4
            | Self::SimdF16x8ToF32x8
            | Self::SimdF32x8ToF16x8
            | Self::SimdDotAccI8x16
            | Self::SimdHaddI32x4
            | Self::SimdDotI8x16 => (None, false),
            Self::SimdLoadF32x4 | Self::SimdLoadI32x4 => (Some(4), false),
            Self::SimdStoreF32x4 | Self::SimdStoreI32x4 => (Some(4), true),
            Self::SimdLoadF32x8
            | Self::SimdLoadBf16x8
            | Self::SimdLoadF16x8
            | Self::SimdDotAccQ4x16
            | Self::SimdDotQ4x16 => (Some(8), false),
            Self::SimdStoreF32x8 | Self::SimdStoreBf16x8 | Self::SimdStoreF16x8 => (Some(8), true),
            Self::SimdLoadI8x16 => (Some(16), false),
        }
    }
    pub fn window_width(self) -> Option<u8> {
        self.memory().0
    }
    pub fn store(self) -> bool {
        self.memory().1
    }
}

/// Resolve a built-in intrinsic name, if any.
pub fn lookup_intrinsic(name: &str) -> Option<IntrinsicKind> {
    if let Some(op) = Numeric::lookup(name) {
        return Some(IntrinsicKind::Numeric(op));
    }
    if (name.starts_with("net_") || name.starts_with("reactor_"))
        && let Some(op) = NetOp::ALL
            .into_iter()
            .find(|op| op.symbol().strip_prefix("__silex_") == Some(name))
    {
        return Some(IntrinsicKind::Net(op));
    }
    match name {
        "atomic_u32_new" => return Some(IntrinsicKind::AtomicNew(IntPrim::U32)),
        "atomic_u64_new" => return Some(IntrinsicKind::AtomicNew(IntPrim::U64)),
        "wasi_clock_time_get" => return Some(IntrinsicKind::WasiClockTimeGet),
        "wasi_path_open_ro" => return Some(IntrinsicKind::WasiPathOpenRo),
        "wasi_path_open_create" => return Some(IntrinsicKind::WasiPathOpenCreate),
        "clock_monotonic_ns" => return Some(IntrinsicKind::Host(HostOp::ClockMonotonicNs)),
        "clock_utc_secs" => return Some(IntrinsicKind::Host(HostOp::ClockUtcSecs)),
        "rng_fill" => return Some(IntrinsicKind::Host(HostOp::RngFill)),
        "rng_fill_enclave" => return Some(IntrinsicKind::Host(HostOp::RngFillEnclave)),
        "fs_mmap_ro_strict" => return Some(IntrinsicKind::Fs(FsOp::MmapRoStrict)),
        "fs_mmap_ro" => return Some(IntrinsicKind::Fs(FsOp::MmapRo)),
        "mmap_close" => return Some(IntrinsicKind::Fs(FsOp::MmapClose)),
        "mmap_as_slice" => return Some(IntrinsicKind::MmapAsSlice),
        "fs_open" => return Some(IntrinsicKind::Fs(FsOp::Open)),
        "secure_zero" => return Some(IntrinsicKind::SecureZero),
        "fs_read_enclave_strict" => return Some(IntrinsicKind::Fs(FsOp::ReadEnclaveStrict)),
        "fs_read_enclave" => return Some(IntrinsicKind::Fs(FsOp::ReadEnclave)),
        "fs_read" => return Some(IntrinsicKind::Fs(FsOp::Read)),
        "fs_write" => return Some(IntrinsicKind::Fs(FsOp::Write)),
        "fs_pread" => return Some(IntrinsicKind::Fs(FsOp::Pread)),
        "fs_pwrite" => return Some(IntrinsicKind::Fs(FsOp::Pwrite)),
        "fs_sync" => return Some(IntrinsicKind::Fs(FsOp::Sync)),
        "fs_close" => return Some(IntrinsicKind::Fs(FsOp::Close)),
        "wasi_fd_read_handle" => return Some(IntrinsicKind::WasiFdReadHandle),
        "wasi_fd_write_handle" => return Some(IntrinsicKind::WasiFdWriteHandle),
        "wasi_fd_close" => return Some(IntrinsicKind::WasiFdClose),
        "wasi_fd_read" => return Some(IntrinsicKind::WasiFdRead),
        "wasi_fd_write" => return Some(IntrinsicKind::WasiFdWrite),
        "wasi_random_get" => return Some(IntrinsicKind::WasiRandomGet),
        "mmio_region" => return Some(IntrinsicKind::MmioRegion),
        "mmio_read_u8" => return Some(IntrinsicKind::MmioRead(IntPrim::U8)),
        "mmio_read_u16" => return Some(IntrinsicKind::MmioRead(IntPrim::U16)),
        "mmio_write_u8" => return Some(IntrinsicKind::MmioWrite(IntPrim::U8)),
        "mmio_write_u16" => return Some(IntrinsicKind::MmioWrite(IntPrim::U16)),
        "tee_tdx_mmio_read_u8" => return Some(IntrinsicKind::TeeTdxMmioRead(IntPrim::U8)),
        "tee_snp_mmio_read_u8" => return Some(IntrinsicKind::TeeSnpMmioRead(IntPrim::U8)),
        "tee_tdx_mmio_read_u16" => return Some(IntrinsicKind::TeeTdxMmioRead(IntPrim::U16)),
        "tee_snp_mmio_read_u16" => return Some(IntrinsicKind::TeeSnpMmioRead(IntPrim::U16)),
        "tee_tdx_mmio_read_u32" => return Some(IntrinsicKind::TeeTdxMmioRead(IntPrim::U32)),
        "tee_snp_mmio_read_u32" => return Some(IntrinsicKind::TeeSnpMmioRead(IntPrim::U32)),
        "tee_tdx_mmio_read_u64" => return Some(IntrinsicKind::TeeTdxMmioRead(IntPrim::U64)),
        "tee_snp_mmio_read_u64" => return Some(IntrinsicKind::TeeSnpMmioRead(IntPrim::U64)),
        "tee_tdx_mmio_write_u8" => return Some(IntrinsicKind::TeeTdxMmioWrite(IntPrim::U8)),
        "tee_snp_mmio_write_u8" => return Some(IntrinsicKind::TeeSnpMmioWrite(IntPrim::U8)),
        "tee_tdx_mmio_write_u16" => return Some(IntrinsicKind::TeeTdxMmioWrite(IntPrim::U16)),
        "tee_snp_mmio_write_u16" => return Some(IntrinsicKind::TeeSnpMmioWrite(IntPrim::U16)),
        "tee_tdx_mmio_write_u32" => return Some(IntrinsicKind::TeeTdxMmioWrite(IntPrim::U32)),
        "tee_snp_mmio_write_u32" => return Some(IntrinsicKind::TeeSnpMmioWrite(IntPrim::U32)),
        "tee_tdx_mmio_write_u64" => return Some(IntrinsicKind::TeeTdxMmioWrite(IntPrim::U64)),
        "tee_snp_mmio_write_u64" => return Some(IntrinsicKind::TeeSnpMmioWrite(IntPrim::U64)),
        "tee_vmgexit" => return Some(IntrinsicKind::TeeVmgexit),
        "tee_pvalidate" => return Some(IntrinsicKind::TeePvalidate),
        "tee_snp_take_vmpck" => return Some(IntrinsicKind::TeeSnpTakeVmpck),
        "tee_tdx_get_quote" => return Some(IntrinsicKind::TeeTdxGetQuote),
        "tee_snp_extended_guest_request" => return Some(IntrinsicKind::TeeSnpExtendedGuestRequest),
        "tee_snp_guest_request" => return Some(IntrinsicKind::TeeSnpGuestRequest),
        "tee_tdx_get_report" => return Some(IntrinsicKind::TeeTdxGetReport),
        "tee_tdcall_rtmr_extend" => return Some(IntrinsicKind::TeeTdcallRtmrExtend),
        "tee_tdcall" => return Some(IntrinsicKind::TeeTdcall),
        "pio_in_u8" => return Some(IntrinsicKind::PioIn(IntPrim::U8)),
        "pio_in_u16" => return Some(IntrinsicKind::PioIn(IntPrim::U16)),
        "pio_in_u32" => return Some(IntrinsicKind::PioIn(IntPrim::U32)),
        "pio_out_u8" => return Some(IntrinsicKind::PioOut(IntPrim::U8)),
        "pio_out_u16" => return Some(IntrinsicKind::PioOut(IntPrim::U16)),
        "pio_out_u32" => return Some(IntrinsicKind::PioOut(IntPrim::U32)),
        "mmio_read_u32" => return Some(IntrinsicKind::MmioRead(IntPrim::U32)),
        "mmio_read_u64" => return Some(IntrinsicKind::MmioRead(IntPrim::U64)),
        "mmio_write_u32" => return Some(IntrinsicKind::MmioWrite(IntPrim::U32)),
        "mmio_write_u64" => return Some(IntrinsicKind::MmioWrite(IntPrim::U64)),
        "mmio_fence" => return Some(IntrinsicKind::MmioFence),
        "ct_eq_u64" => return Some(IntrinsicKind::CtEq),
        "ct_select_u64" => return Some(IntrinsicKind::CtSelect),
        "ct_eq_bytes" => return Some(IntrinsicKind::CtEqBytes),
        "arena_alloc" => return Some(IntrinsicKind::ArenaAlloc),
        "arena_reset" => return Some(IntrinsicKind::ArenaReset),
        "arena_used" => return Some(IntrinsicKind::ArenaUsed),
        "arena_remaining" => return Some(IntrinsicKind::ArenaRemaining),
        "proc_wait_timeout" => return Some(IntrinsicKind::Proc(ProcOp::WaitTimeout)),
        "pipe_read_timeout" => return Some(IntrinsicKind::Proc(ProcOp::PipeReadTimeout)),
        "stdio_take" => return Some(IntrinsicKind::Proc(ProcOp::StdioTake)),
        "stdin_read" => return Some(IntrinsicKind::Proc(ProcOp::StdinRead)),
        "stdout_write" => return Some(IntrinsicKind::Proc(ProcOp::StdoutWrite)),
        "stdin_close" => return Some(IntrinsicKind::Proc(ProcOp::StdinClose)),
        "stdout_close" => return Some(IntrinsicKind::Proc(ProcOp::StdoutClose)),
        "cap_stdio" => return Some(IntrinsicKind::CapExtract(CapPolicyId::STDIO)),
        "wrapping_mul_u64" => return Some(IntrinsicKind::WrappingMul(IntPrim::U64)),
        "cap_thread" => return Some(IntrinsicKind::CapExtract(CapPolicyId::THREAD)),
        "cap_net" => return Some(IntrinsicKind::CapExtract(CapPolicyId::NET)),
        "attenuate" => return Some(IntrinsicKind::Attenuate),
        "proc_pipe" => return Some(IntrinsicKind::Proc(ProcOp::Pipe)),
        "proc_spawn" => return Some(IntrinsicKind::Proc(ProcOp::Spawn)),
        "proc_spawn_io" => return Some(IntrinsicKind::Proc(ProcOp::SpawnIo)),
        "proc_wait" => return Some(IntrinsicKind::Proc(ProcOp::Wait)),
        "proc_kill" => return Some(IntrinsicKind::Proc(ProcOp::Kill)),
        "pipe_read" => return Some(IntrinsicKind::Proc(ProcOp::PipeRead)),
        "pipe_write" => return Some(IntrinsicKind::Proc(ProcOp::PipeWrite)),
        "pipe_read_close" => return Some(IntrinsicKind::Proc(ProcOp::PipeReadClose)),
        "pipe_write_close" => return Some(IntrinsicKind::Proc(ProcOp::PipeWriteClose)),
        "cap_proc" => return Some(IntrinsicKind::ExtractProc),
        "cap_fs" => return Some(IntrinsicKind::ExtractFs),
        "cap_args" => return Some(IntrinsicKind::CapExtract(CapPolicyId::ARGS)),
        "args_count" => return Some(IntrinsicKind::Host(HostOp::ArgsCount)),
        "args_copy" => return Some(IntrinsicKind::Host(HostOp::ArgsCopy)),
        "cap_clock" => return Some(IntrinsicKind::CapExtract(CapPolicyId::CLOCK)),
        "cap_rng" => return Some(IntrinsicKind::CapExtract(CapPolicyId::RNG)),
        "cap_crypto" => return Some(IntrinsicKind::CapExtract(CapPolicyId::CRYPTO)),
        "cap_gpu_confidential" => {
            return Some(IntrinsicKind::CapExtract(CapPolicyId::GPU_CONFIDENTIAL));
        }
        "copy_to_gpu" => return Some(IntrinsicKind::CopyToGpu),
        "copy_from_gpu" => return Some(IntrinsicKind::CopyFromGpu),
        "gpu_thread_id_x" => return Some(IntrinsicKind::GpuThreadIdX),
        "gpu_block_id_x" => return Some(IntrinsicKind::GpuBlockIdX),
        "gpu_block_dim_x" => return Some(IntrinsicKind::GpuBlockDimX),
        "gpu_grid_dim_x" => return Some(IntrinsicKind::GpuGridDimX),
        "cap_gpu" => return Some(IntrinsicKind::CapExtract(CapPolicyId::GPU)),
        "cap_alloc" => return Some(IntrinsicKind::CapExtract(CapPolicyId::ALLOC)),
        "cap_unsafe" => return Some(IntrinsicKind::CapExtract(CapPolicyId::UNSAFE)),
        "cap_declassify" => return Some(IntrinsicKind::CapExtract(CapPolicyId::DECLASSIFY)),
        "declassify" => return Some(IntrinsicKind::Declassify),
        "dma_read_u32" => return Some(IntrinsicKind::DmaRead(IntPrim::U32)),
        "dma_read_u64" => return Some(IntrinsicKind::DmaRead(IntPrim::U64)),
        "dma_write_u32" => return Some(IntrinsicKind::DmaWrite(IntPrim::U32)),
        "dma_write_u64" => return Some(IntrinsicKind::DmaWrite(IntPrim::U64)),
        "dma_fence" => return Some(IntrinsicKind::DmaFence),
        "copy_from_dma" => return Some(IntrinsicKind::CopyFromDma),
        "copy_to_dma" => return Some(IntrinsicKind::CopyToDma),
        "overflowing_sub_u64" => return Some(IntrinsicKind::OverflowingSubU64),
        "bitcast_u64_to_i64" => return Some(IntrinsicKind::BitcastU64ToI64),
        "bitcast_i64_to_u64" => return Some(IntrinsicKind::BitcastI64ToU64),
        "div_ceil_usize" => return Some(IntrinsicKind::DivCeilUsize),
        _ => {}
    }

    if let Some(s) = name.strip_prefix("checked_add_") {
        return parse_int_prim(s).map(IntrinsicKind::CheckedAdd);
    }
    if let Some(s) = name.strip_prefix("checked_sub_") {
        return parse_int_prim(s).map(IntrinsicKind::CheckedSub);
    }
    if let Some(s) = name.strip_prefix("checked_mul_") {
        return parse_int_prim(s).map(IntrinsicKind::CheckedMul);
    }
    if let Some(s) = name.strip_prefix("wrapping_add_") {
        return parse_int_prim(s).map(IntrinsicKind::WrappingAdd);
    }
    if let Some(s) = name.strip_prefix("wrapping_sub_") {
        return parse_int_prim(s).map(IntrinsicKind::WrappingSub);
    }
    if let Some(rest) = name.strip_prefix("wrapping_cast_")
        && let Some((src_s, dst_s)) = rest.split_once("_to_")
    {
        return Some(IntrinsicKind::WrappingCast {
            src: parse_int_prim(src_s)?,
            dst: parse_int_prim(dst_s)?,
        });
    }
    if let Some(s) = name.strip_prefix("from_be_bytes_") {
        return parse_byte_order_int(s).map(IntrinsicKind::FromBeBytes);
    }
    if let Some(s) = name.strip_prefix("to_be_bytes_") {
        return parse_byte_order_int(s).map(IntrinsicKind::ToBeBytes);
    }
    if let Some(s) = name.strip_prefix("from_le_bytes_") {
        return parse_byte_order_int(s).map(IntrinsicKind::FromLeBytes);
    }
    if let Some(s) = name.strip_prefix("to_le_bytes_") {
        return parse_byte_order_int(s).map(IntrinsicKind::ToLeBytes);
    }
    None
}

fn parse_int_prim(s: &str) -> Option<IntPrim> {
    match s {
        "u8" => Some(IntPrim::U8),
        "u16" => Some(IntPrim::U16),
        "u32" => Some(IntPrim::U32),
        "u64" => Some(IntPrim::U64),
        "isize" => Some(IntPrim::Isize),
        "usize" => Some(IntPrim::Usize),
        "i8" => Some(IntPrim::I8),
        "i16" => Some(IntPrim::I16),
        "i32" => Some(IntPrim::I32),
        "i64" => Some(IntPrim::I64),
        _ => None,
    }
}

fn parse_byte_order_int(s: &str) -> Option<IntPrim> {
    match s {
        "u16" => Some(IntPrim::U16),
        "u32" => Some(IntPrim::U32),
        "u64" => Some(IntPrim::U64),

        "i16" => Some(IntPrim::I16),
        "i32" => Some(IntPrim::I32),
        "i64" => Some(IntPrim::I64),
        _ => None,
    }
}

pub const fn byte_len_of_int(int: IntPrim, target: silex_ast::TargetLayout) -> u64 {
    match int {
        IntPrim::U8 | IntPrim::I8 => 1,
        IntPrim::U16 | IntPrim::I16 => 2,
        IntPrim::U32 | IntPrim::I32 => 4,
        IntPrim::Usize | IntPrim::Isize => target.pointer_bytes as u64,
        IntPrim::U64 | IntPrim::I64 => 8,
    }
}

/// Return the canonical signature of an intrinsic.
/// For `IntrinsicKind::Declassify`, `Ty::TypeParam(0)` stands for the inferred value type `T`.
pub fn intrinsic_sig(kind: IntrinsicKind, target: silex_ast::TargetLayout) -> IntrinsicSig {
    use IntrinsicKind as K;
    let p_copy = |ty: Ty| IntrinsicParam {
        mode: ParamMode::Copy,
        ty: SpacedTy::host(ty),
    };
    let int_ty = |i: IntPrim| Ty::Prim(PrimType::Int(i));
    let u8_ty = Ty::Prim(PrimType::Int(IntPrim::U8));

    let gpu_cap = IntrinsicParam {
        mode: ParamMode::Let,
        ty: SpacedTy::host(Ty::Cap(CapPolicyId::GPU)),
    };
    let shared = |ty| IntrinsicParam {
        mode: ParamMode::Let,
        ty: SpacedTy::host(ty),
    };
    let sig = |params, ty| IntrinsicSig {
        kind,
        is_generic_declassify: false,
        params,
        ret: SpacedTy::host(ty),
    };
    let word = || p_copy(int_ty(IntPrim::U64));
    match kind {
        K::Numeric(op) => op.signature(),
        K::Proc(op) => {
            use ProcOp::{
                Kill, Pipe, PipeRead, PipeReadClose, PipeReadTimeout, PipeWrite, PipeWriteClose,
                Spawn, SpawnIo, StdinClose, StdinRead, StdioTake, StdoutClose, StdoutWrite, Wait,
                WaitTimeout,
            };
            use silex_ast::ProcHandle as H;
            let handle = |k| Ty::ProcHandle(k, CapPolicyId::NET);
            let sink = |k| IntrinsicParam {
                mode: ParamMode::Sink,
                ty: SpacedTy::host(handle(k)),
            };
            let exclusive = |ty| IntrinsicParam {
                mode: ParamMode::Inout,
                ty: SpacedTy::host(ty),
            };
            let cap = shared(Ty::Cap(CapPolicyId::NET));
            let bytes = shared(Ty::Slice(Box::new(u8_ty.clone())));
            let (params, ok) = match op {
                StdioTake => (
                    vec![IntrinsicParam {
                        mode: ParamMode::Sink,
                        ty: SpacedTy::host(Ty::Cap(CapPolicyId::STDIO)),
                    }],
                    Ty::TypeParam(0),
                ),
                StdinRead => (
                    vec![
                        exclusive(handle(H::Stdin)),
                        exclusive(Ty::MutSlice(Box::new(u8_ty))),
                    ],
                    int_ty(IntPrim::Usize),
                ),
                StdoutWrite => (
                    vec![exclusive(handle(H::Stdout)), bytes],
                    int_ty(IntPrim::Usize),
                ),
                StdinClose => (vec![sink(H::Stdin)], Ty::Unit),
                StdoutClose => (vec![sink(H::Stdout)], Ty::Unit),
                WaitTimeout => (
                    vec![sink(H::ProcessHandle), p_copy(int_ty(IntPrim::U32))],
                    Ty::TypeParam(0),
                ),
                PipeReadTimeout => (
                    vec![
                        exclusive(handle(H::PipeRead)),
                        exclusive(Ty::MutSlice(Box::new(u8_ty))),
                        p_copy(int_ty(IntPrim::U32)),
                    ],
                    int_ty(IntPrim::Usize),
                ),
                Pipe => (vec![cap], Ty::TypeParam(0)),
                Spawn => (vec![cap, bytes], handle(H::ProcessHandle)),
                SpawnIo => (
                    vec![
                        cap,
                        bytes,
                        sink(H::PipeRead),
                        sink(H::PipeWrite),
                        sink(H::PipeWrite),
                    ],
                    handle(H::ProcessHandle),
                ),
                Wait | Kill => (vec![sink(H::ProcessHandle)], Ty::TypeParam(0)),
                PipeRead => (
                    vec![
                        exclusive(handle(H::PipeRead)),
                        exclusive(Ty::MutSlice(Box::new(u8_ty))),
                    ],
                    int_ty(IntPrim::U64),
                ),
                PipeWrite => (
                    vec![exclusive(handle(H::PipeWrite)), bytes],
                    int_ty(IntPrim::U64),
                ),
                PipeReadClose => (vec![sink(H::PipeRead)], Ty::Unit),
                PipeWriteClose => (vec![sink(H::PipeWrite)], Ty::Unit),
            };
            sig(
                params,
                Ty::Result {
                    ok: Box::new(ok),
                    err: Box::new(int_ty(IntPrim::I32)),
                },
            )
        }
        K::Net(op) => {
            use NetOp::{
                ReactorPoll, ReactorRegisterTcpListener, ReactorRegisterTcpStream,
                ReactorRegisterUdp, TcpBind, TcpConnect, TcpRead, TcpWrite, UdpBind, UdpConnect,
                UdpRecvFrom, UdpSend,
            };
            let handle = |k| Ty::NetHandle(k, CapPolicyId::NET);
            let exclusive = |ty| IntrinsicParam {
                mode: ParamMode::Inout,
                ty: SpacedTy::host(ty),
            };
            let mut params = vec![match op.receiver() {
                None => shared(Ty::Cap(CapPolicyId::NET)),
                Some(k) if op.closes() => IntrinsicParam {
                    mode: ParamMode::Sink,
                    ty: SpacedTy::host(handle(k)),
                },
                Some(k) => exclusive(handle(k)),
            }];
            if let Some(k) = op.socket() {
                params.push(shared(handle(k)));
                if matches!(
                    op,
                    ReactorRegisterTcpStream | ReactorRegisterTcpListener | ReactorRegisterUdp
                ) {
                    params.push(word());
                    params.push(p_copy(int_ty(IntPrim::U32)));
                }
            }
            match op {
                TcpConnect | UdpConnect | TcpBind | UdpBind => {
                    params.push(shared(Ty::Slice(Box::new(u8_ty))));
                    params.push(p_copy(int_ty(IntPrim::U16)));
                    if op == TcpConnect {
                        params.push(p_copy(int_ty(IntPrim::U32)));
                    }
                }
                TcpRead | UdpRecvFrom => {
                    params.push(exclusive(Ty::MutSlice(Box::new(u8_ty))));
                    if op == UdpRecvFrom {
                        params.push(exclusive(Ty::TypeParam(0)));
                    }
                }
                TcpWrite | UdpSend => params.push(shared(Ty::Slice(Box::new(u8_ty)))),
                ReactorPoll => {
                    params.push(p_copy(int_ty(IntPrim::I32)));
                    params.push(exclusive(Ty::MutSlice(Box::new(Ty::TypeParam(0)))));
                }
                _ => {}
            }
            let ok = match op.output() {
                Some(k) => handle(k),
                None if op.has_output() => int_ty(IntPrim::Usize),
                None => Ty::Unit,
            };
            sig(
                params,
                Ty::Result {
                    ok: Box::new(ok),
                    err: Box::new(int_ty(IntPrim::I32)),
                },
            )
        }
        K::SecureZero => sig(
            vec![IntrinsicParam {
                mode: ParamMode::Inout,
                ty: SpacedTy::host(Ty::MutSlice(Box::new(Ty::TypeParam(0)))),
            }],
            Ty::Unit,
        ),
        K::Host(op) => {
            let mut params = vec![shared(Ty::Cap(op.token()))];
            if op == HostOp::ArgsCount {
                return sig(params, int_ty(IntPrim::Usize));
            }
            if op == HostOp::ArgsCopy {
                params.push(p_copy(int_ty(IntPrim::Usize)));
            }
            let ok = if op.clock() {
                int_ty(IntPrim::U64)
            } else {
                params.push(IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::new(
                        Ty::MutSlice(Box::new(u8_ty)),
                        if op == HostOp::RngFillEnclave {
                            MemorySpace::Enclave
                        } else {
                            MemorySpace::Host
                        },
                    ),
                });
                if op == HostOp::ArgsCopy {
                    int_ty(IntPrim::Usize)
                } else {
                    Ty::Unit
                }
            };
            sig(
                params,
                Ty::Result {
                    ok: Box::new(ok),
                    err: Box::new(int_ty(IntPrim::I32)),
                },
            )
        }
        K::MmapAsSlice => sig(
            vec![shared(Ty::MmapRo(CapPolicyId::FS_READ))],
            Ty::Slice(Box::new(u8_ty)),
        ),
        K::Fs(op) => {
            use FsOp::{Close, Open, Pread, Pwrite, Read, Sync, Write};
            let exclusive = |ty| IntrinsicParam {
                mode: ParamMode::Inout,
                ty: SpacedTy::host(ty),
            };
            let handle = Ty::FileHandle(CapPolicyId::FS_READ);
            let mut params = vec![match op {
                Open => shared(Ty::Cap(CapPolicyId::FS_READ)),
                FsOp::MmapClose => IntrinsicParam {
                    mode: ParamMode::Sink,
                    ty: SpacedTy::host(Ty::MmapRo(CapPolicyId::FS_READ)),
                },
                Close | FsOp::MmapRo | FsOp::MmapRoStrict => IntrinsicParam {
                    mode: ParamMode::Sink,
                    ty: SpacedTy::host(handle.clone()),
                },
                _ => exclusive(handle.clone()),
            }];
            if matches!(op, Pread | Pwrite) {
                params.push(word());
            }
            match op {
                Open | Write | Pwrite => params.push(shared(Ty::Slice(Box::new(u8_ty)))),
                Read | Pread | FsOp::ReadEnclave | FsOp::ReadEnclaveStrict => {
                    let mut dst = exclusive(Ty::MutSlice(Box::new(u8_ty)));
                    if op.enclave_dst() {
                        dst.ty.space = MemorySpace::Enclave;
                    }
                    params.push(dst);
                }
                FsOp::MmapRo | FsOp::MmapRoStrict => params.push(p_copy(int_ty(IntPrim::Usize))),
                Sync | Close | FsOp::MmapClose => {}
            }
            if op == Open {
                params.push(p_copy(int_ty(IntPrim::U32)));
            }
            let ok = match op {
                Open => handle,
                FsOp::MmapRo | FsOp::MmapRoStrict => Ty::MmapRo(CapPolicyId::FS_READ),
                Sync | Close | FsOp::MmapClose => Ty::Unit,
                _ => int_ty(IntPrim::Usize),
            };
            sig(
                params,
                Ty::Result {
                    ok: Box::new(ok),
                    err: Box::new(int_ty(IntPrim::I32)),
                },
            )
        }
        K::WasiPathOpenRo | K::WasiPathOpenCreate => {
            let cap = if kind == K::WasiPathOpenRo {
                CapPolicyId::FS_READ
            } else {
                CapPolicyId::FS_WRITE
            };
            sig(
                vec![
                    shared(Ty::Cap(cap)),
                    p_copy(int_ty(IntPrim::U32)),
                    shared(Ty::Slice(Box::new(u8_ty))),
                ],
                Ty::Result {
                    ok: Box::new(Ty::WasiFd("/".into())),
                    err: Box::new(int_ty(IntPrim::U32)),
                },
            )
        }
        K::WasiFdClose => sig(
            vec![
                shared(Ty::Cap(CapPolicyId::FS_READ)),
                IntrinsicParam {
                    mode: ParamMode::Sink,
                    ty: SpacedTy::host(Ty::WasiFd("/".into())),
                },
            ],
            Ty::Result {
                ok: Box::new(Ty::Unit),
                err: Box::new(int_ty(IntPrim::U32)),
            },
        ),
        K::WasiFdRead | K::WasiFdWrite | K::WasiFdReadHandle | K::WasiFdWriteHandle => {
            let (cap, buf) = if matches!(kind, K::WasiFdRead | K::WasiFdReadHandle) {
                (
                    CapPolicyId::FS_READ,
                    IntrinsicParam {
                        mode: ParamMode::Inout,
                        ty: SpacedTy::host(Ty::MutSlice(Box::new(u8_ty))),
                    },
                )
            } else {
                (CapPolicyId::FS_WRITE, shared(Ty::Slice(Box::new(u8_ty))))
            };
            sig(
                vec![
                    shared(Ty::Cap(cap)),
                    if matches!(kind, K::WasiFdReadHandle | K::WasiFdWriteHandle) {
                        IntrinsicParam {
                            mode: ParamMode::Inout,
                            ty: SpacedTy::host(Ty::WasiFd("/".into())),
                        }
                    } else {
                        p_copy(int_ty(IntPrim::U32))
                    },
                    buf,
                ],
                Ty::Result {
                    ok: Box::new(int_ty(IntPrim::Usize)),
                    err: Box::new(int_ty(IntPrim::U32)),
                },
            )
        }
        K::WasiClockTimeGet | K::WasiRandomGet => {
            let (cap, arg, ok) = if kind == K::WasiClockTimeGet {
                (
                    CapPolicyId::CLOCK,
                    p_copy(int_ty(IntPrim::U32)),
                    IntPrim::U64,
                )
            } else {
                (
                    CapPolicyId::RNG,
                    IntrinsicParam {
                        mode: ParamMode::Inout,
                        ty: SpacedTy::host(Ty::MutSlice(Box::new(u8_ty))),
                    },
                    IntPrim::Usize,
                )
            };
            sig(
                vec![shared(Ty::Cap(cap)), arg],
                Ty::Result {
                    ok: Box::new(int_ty(ok)),
                    err: Box::new(int_ty(IntPrim::U32)),
                },
            )
        }
        K::AtomicNew(i) => sig(vec![p_copy(int_ty(i))], Ty::Atomic(i)),
        K::AtomicLoad(i, _) => sig(vec![shared(Ty::Atomic(i))], int_ty(i)),
        K::AtomicStore(i, _) | K::AtomicFetchAdd(i, _) => sig(
            vec![shared(Ty::Atomic(i)), p_copy(int_ty(i))],
            if matches!(kind, K::AtomicStore(..)) {
                Ty::Unit
            } else {
                int_ty(i)
            },
        ),
        K::AtomicCas(i, ..) => sig(
            vec![shared(Ty::Atomic(i)), p_copy(int_ty(i)), p_copy(int_ty(i))],
            int_ty(i),
        ),
        K::TeeVmgexit => sig(vec![word()], int_ty(IntPrim::U64)),
        K::TeePvalidate => sig(
            vec![
                word(),
                p_copy(Ty::Prim(PrimType::Bool)),
                p_copy(Ty::Prim(PrimType::Bool)),
            ],
            int_ty(IntPrim::U32),
        ),
        K::TeeSnpTakeVmpck => sig(
            vec![
                p_copy(int_ty(IntPrim::U8)),
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::new(
                        Ty::MutSlice(Box::new(int_ty(IntPrim::U8))),
                        MemorySpace::Enclave,
                    ),
                },
            ],
            Ty::Prim(PrimType::Bool),
        ),
        K::TeeSnpExtendedGuestRequest => sig(
            vec![
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::new(
                        Ty::MutSlice(Box::new(int_ty(IntPrim::U8))),
                        MemorySpace::DmaShared,
                    ),
                },
                p_copy(int_ty(IntPrim::Usize)),
                p_copy(int_ty(IntPrim::Usize)),
                p_copy(int_ty(IntPrim::Usize)),
                p_copy(int_ty(IntPrim::Usize)),
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::host(Ty::MutSlice(Box::new(int_ty(IntPrim::U64)))),
                },
            ],
            int_ty(IntPrim::U64),
        ),
        K::TeeSnpGuestRequest | K::TeeTdxGetQuote => sig(
            vec![
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::new(
                        Ty::MutSlice(Box::new(int_ty(IntPrim::U8))),
                        MemorySpace::DmaShared,
                    ),
                },
                p_copy(int_ty(IntPrim::Usize)),
                p_copy(int_ty(IntPrim::Usize)),
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::host(Ty::MutSlice(Box::new(int_ty(IntPrim::U64)))),
                },
            ],
            int_ty(IntPrim::U64),
        ),
        K::TeeTdxGetReport => sig(
            vec![
                shared(Ty::Slice(Box::new(int_ty(IntPrim::U8)))),
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::host(Ty::MutSlice(Box::new(int_ty(IntPrim::U8)))),
                },
            ],
            int_ty(IntPrim::U64),
        ),
        K::TeeTdcallRtmrExtend => sig(
            vec![word(), shared(Ty::Slice(Box::new(int_ty(IntPrim::U8))))],
            int_ty(IntPrim::U64),
        ),
        K::TeeTdcall
        | K::TeeTdxMmioRead(_)
        | K::TeeSnpMmioRead(_)
        | K::TeeTdxMmioWrite(_)
        | K::TeeSnpMmioWrite(_) => {
            let mut params = if kind == K::TeeTdcall {
                vec![word(); 5]
            } else {
                vec![shared(Ty::MmioRegion), p_copy(int_ty(IntPrim::Usize))]
            };
            if let K::TeeTdxMmioWrite(i) | K::TeeSnpMmioWrite(i) = kind {
                params.push(p_copy(int_ty(i)));
            }
            params.push(IntrinsicParam {
                mode: ParamMode::Inout,
                ty: SpacedTy::host(Ty::MutSlice(Box::new(int_ty(IntPrim::U64)))),
            });
            sig(params, int_ty(IntPrim::U64))
        }
        K::PioIn(i) => sig(vec![p_copy(int_ty(IntPrim::U16))], int_ty(i)),
        K::PioOut(i) => sig(
            vec![p_copy(int_ty(IntPrim::U16)), p_copy(int_ty(i))],
            Ty::Unit,
        ),
        K::MmioRegion => sig(vec![word(); 4], Ty::MmioRegion),
        K::MmioRead(i) => sig(vec![shared(Ty::MmioRegion), word()], int_ty(i)),
        K::MmioWrite(i) => sig(
            vec![shared(Ty::MmioRegion), word(), p_copy(int_ty(i))],
            Ty::Unit,
        ),
        K::SpscNew | K::SpscSplit | K::SpscPush | K::SpscPop => {
            unreachable!("SPSC signatures require a concrete element and capacity")
        }
        K::DmaReadPod
        | K::DmaWritePod
        | K::DmaAtomicLoad(..)
        | K::DmaAtomicStore(..)
        | K::DmaAtomicFetchAdd(..)
        | K::DmaAtomicCas(..)
        | K::DmaRead(_)
        | K::DmaWrite(_) => {
            let write = matches!(
                kind,
                K::DmaWritePod
                    | K::DmaWrite(_)
                    | K::DmaAtomicStore(..)
                    | K::DmaAtomicFetchAdd(..)
                    | K::DmaAtomicCas(..)
            );
            let element = match kind {
                K::DmaAtomicLoad(i, _)
                | K::DmaAtomicStore(i, _)
                | K::DmaAtomicFetchAdd(i, _)
                | K::DmaAtomicCas(i, _, _)
                | K::DmaRead(i)
                | K::DmaWrite(i) => int_ty(i),
                _ => Ty::TypeParam(0),
            };
            let bytes = Box::new(u8_ty);
            let mut params = vec![
                IntrinsicParam {
                    mode: if write {
                        ParamMode::Inout
                    } else {
                        ParamMode::Let
                    },
                    ty: SpacedTy::new(
                        if write {
                            Ty::MutSlice(bytes)
                        } else {
                            Ty::Slice(bytes)
                        },
                        MemorySpace::DmaShared,
                    ),
                },
                p_copy(int_ty(IntPrim::Usize)),
            ];
            if write {
                params.push(p_copy(element.clone()));
            }
            if matches!(kind, K::DmaAtomicCas(..)) {
                params.push(p_copy(element.clone()));
            }
            let returns_old = matches!(kind, K::DmaAtomicFetchAdd(..) | K::DmaAtomicCas(..));
            sig(
                params,
                if write && !returns_old {
                    Ty::Unit
                } else {
                    element
                },
            )
        }
        K::DmaFence | K::MmioFence => sig(vec![], Ty::Unit),
        IntrinsicKind::CtEq | IntrinsicKind::CtSelect | IntrinsicKind::CtEqBytes => {
            let word = int_ty(IntPrim::U64);
            let mut params = vec![];
            if kind == IntrinsicKind::CtSelect {
                params.push(p_copy(u8_ty.clone()));
            }
            let arg = if kind == IntrinsicKind::CtEqBytes {
                IntrinsicParam {
                    mode: ParamMode::Let,
                    ty: SpacedTy::host(Ty::Slice(Box::new(u8_ty.clone()))),
                }
            } else {
                p_copy(word.clone())
            };
            params.extend([arg.clone(), arg]);
            IntrinsicSig {
                kind,
                is_generic_declassify: false,
                params,
                ret: SpacedTy::host(if kind == IntrinsicKind::CtSelect {
                    word
                } else {
                    u8_ty
                }),
            }
        }
        IntrinsicKind::GpuThreadIdX
        | IntrinsicKind::GpuBlockIdX
        | IntrinsicKind::GpuBlockDimX
        | IntrinsicKind::GpuGridDimX => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![],
            ret: SpacedTy::new(int_ty(IntPrim::Usize), MemorySpace::Gpu),
        },
        IntrinsicKind::GpuLaunch(_) => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![
                p_copy(int_ty(IntPrim::Usize)),
                p_copy(int_ty(IntPrim::Usize)),
                gpu_cap,
            ],
            ret: SpacedTy::unit(),
        },
        IntrinsicKind::CopyToGpu | IntrinsicKind::CopyFromGpu => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![
                IntrinsicParam {
                    mode: ParamMode::Let,
                    ty: SpacedTy::host(Ty::Slice(Box::new(u8_ty.clone()))),
                },
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::host(Ty::MutSlice(Box::new(u8_ty))),
                },
                gpu_cap,
            ],
            ret: SpacedTy::unit(),
        },
        IntrinsicKind::ArenaNew
        | IntrinsicKind::ArenaAlloc
        | IntrinsicKind::ArenaReset
        | IntrinsicKind::ArenaUsed
        | IntrinsicKind::ArenaRemaining => {
            let mut params = vec![];
            if kind != IntrinsicKind::ArenaNew {
                params.push(IntrinsicParam {
                    mode: if matches!(kind, IntrinsicKind::ArenaAlloc | IntrinsicKind::ArenaReset) {
                        ParamMode::Inout
                    } else {
                        ParamMode::Let
                    },
                    ty: SpacedTy::host(Ty::TypeParam(0)),
                });
            }
            let ret = match kind {
                IntrinsicKind::ArenaNew => Ty::TypeParam(0),
                IntrinsicKind::ArenaReset => Ty::Unit,
                IntrinsicKind::ArenaAlloc => {
                    params.push(p_copy(int_ty(IntPrim::Usize)));
                    Ty::Result {
                        ok: Box::new(Ty::MutSlice(Box::new(u8_ty))),
                        err: Box::new(Ty::Enum {
                            id: crate::types::ALLOC_ERR,
                            args: vec![],
                        }),
                    }
                }
                _ => int_ty(IntPrim::Usize),
            };
            IntrinsicSig {
                kind,
                params,
                ret: SpacedTy::host(ret),
                is_generic_declassify: false,
            }
        }
        IntrinsicKind::Attenuate | IntrinsicKind::ExtractProc | IntrinsicKind::ExtractFs => {
            IntrinsicSig {
                kind,
                is_generic_declassify: false,
                params: vec![IntrinsicParam {
                    mode: ParamMode::Let,
                    ty: SpacedTy::error(),
                }],
                ret: SpacedTy::error(),
            }
        }
        IntrinsicKind::CapExtract(cap) => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![IntrinsicParam {
                mode: ParamMode::Let,
                ty: SpacedTy::host(Ty::RootCap),
            }],
            ret: SpacedTy::host(Ty::Cap(cap)),
        },
        IntrinsicKind::Declassify => IntrinsicSig {
            kind,
            is_generic_declassify: true,
            params: vec![
                IntrinsicParam {
                    mode: ParamMode::Let,
                    ty: SpacedTy::new(Ty::TypeParam(0), MemorySpace::Enclave),
                },
                IntrinsicParam {
                    mode: ParamMode::Let,
                    ty: SpacedTy::host(Ty::Cap(CapPolicyId::DECLASSIFY)),
                },
            ],
            ret: SpacedTy::host(Ty::TypeParam(0)),
        },
        IntrinsicKind::CopyFromDma => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![
                IntrinsicParam {
                    mode: ParamMode::Let,
                    ty: SpacedTy::new(Ty::Slice(Box::new(u8_ty.clone())), MemorySpace::DmaShared),
                },
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::host(Ty::MutSlice(Box::new(u8_ty))),
                },
            ],
            ret: SpacedTy::unit(),
        },
        IntrinsicKind::CopyToDma => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![
                IntrinsicParam {
                    mode: ParamMode::Let,
                    ty: SpacedTy::host(Ty::Slice(Box::new(u8_ty.clone()))),
                },
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::new(Ty::MutSlice(Box::new(u8_ty)), MemorySpace::DmaShared),
                },
            ],
            ret: SpacedTy::unit(),
        },
        IntrinsicKind::CheckedAdd(i)
        | IntrinsicKind::CheckedSub(i)
        | IntrinsicKind::CheckedMul(i) => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![p_copy(int_ty(i)), p_copy(int_ty(i))],
            ret: SpacedTy::host(Ty::Option(Box::new(int_ty(i)))),
        },
        IntrinsicKind::OverflowingSubU64 => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![
                p_copy(int_ty(IntPrim::U64)),
                p_copy(int_ty(IntPrim::U64)),
                IntrinsicParam {
                    mode: ParamMode::Inout,
                    ty: SpacedTy::host(Ty::Prim(PrimType::Bool)),
                },
            ],
            ret: SpacedTy::host(int_ty(IntPrim::U64)),
        },
        IntrinsicKind::WrappingMul(i)
        | IntrinsicKind::WrappingAdd(i)
        | IntrinsicKind::WrappingSub(i) => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![p_copy(int_ty(i)), p_copy(int_ty(i))],
            ret: SpacedTy::host(int_ty(i)),
        },
        IntrinsicKind::WrappingCast { src, dst } => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![p_copy(int_ty(src))],
            ret: SpacedTy::host(int_ty(dst)),
        },
        IntrinsicKind::BitcastU64ToI64 => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![p_copy(int_ty(IntPrim::U64))],
            ret: SpacedTy::host(int_ty(IntPrim::I64)),
        },
        IntrinsicKind::BitcastI64ToU64 => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![p_copy(int_ty(IntPrim::I64))],
            ret: SpacedTy::host(int_ty(IntPrim::U64)),
        },
        IntrinsicKind::DivCeilUsize => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![
                p_copy(int_ty(IntPrim::Usize)),
                p_copy(int_ty(IntPrim::Usize)),
            ],
            ret: SpacedTy::host(int_ty(IntPrim::Usize)),
        },
        IntrinsicKind::FromBeBytes(i) | IntrinsicKind::FromLeBytes(i) => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![p_copy(Ty::Array {
                elem: Box::new(u8_ty),
                len: byte_len_of_int(i, target),
            })],
            ret: SpacedTy::host(int_ty(i)),
        },
        IntrinsicKind::ToBeBytes(i) | IntrinsicKind::ToLeBytes(i) => IntrinsicSig {
            kind,
            is_generic_declassify: false,
            params: vec![p_copy(int_ty(i))],
            ret: SpacedTy::host(Ty::Array {
                elem: Box::new(u8_ty),
                len: byte_len_of_int(i, target),
            }),
        },
    }
}
