use silex_ir::{
    IrFunction, IrInst as Op, IrProgram, IrTerminator as Term, IrType, Linkage, Value, verify_ir,
};
use std::fmt::Write;

const VPDPBUSD: &str = "llvm.x86.avx512.vpdpbusd.128";
const VPDPBSSD: &str = "llvm.x86.avx2.vpdpbssd.128";

fn vnni_dot(text: &mut String, tmp: &str, x: Value, y: Value, acc: Option<Value>) -> String {
    for (suffix, value) in [("x", x), ("y", y)] {
        writeln!(
            text,
            "  {tmp}{suffix} = bitcast <16 x i8> {value} to <4 x i32>"
        )
        .unwrap();
    }
    let acc = acc.map_or_else(|| "zeroinitializer".to_owned(), |v| v.to_string());
    format!("call <4 x i32> @{VPDPBSSD}(<4 x i32> {acc}, <4 x i32> {tmp}x, <4 x i32> {tmp}y)")
}

fn avx512_vnni_dot(text: &mut String, tmp: &str, x: Value, y: Value, acc: Option<Value>) -> String {
    // Flip the sign bit to add 128 in each byte. Subtract the corresponding
    // dot product with 128 so both dot products and the result wrap modulo 2^32.
    let sign = ["i8 -128"; 16].join(", ");
    let bias = ["i32 -2139062144"; 4].join(", ");
    let acc = acc.map_or_else(|| "zeroinitializer".to_owned(), |v| v.to_string());
    writeln!(text, "  {tmp}u = xor <16 x i8> {x}, <{sign}>").unwrap();
    writeln!(text, "  {tmp}x = bitcast <16 x i8> {tmp}u to <4 x i32>").unwrap();
    writeln!(text, "  {tmp}y = bitcast <16 x i8> {y} to <4 x i32>").unwrap();
    writeln!(text, "  {tmp}prod = call <4 x i32> @{VPDPBUSD}(<4 x i32> {acc}, <4 x i32> {tmp}x, <4 x i32> {tmp}y)").unwrap();
    writeln!(text, "  {tmp}bias = call <4 x i32> @{VPDPBUSD}(<4 x i32> zeroinitializer, <4 x i32> <{bias}>, <4 x i32> {tmp}y)").unwrap();
    format!("sub <4 x i32> {tmp}prod, {tmp}bias")
}

fn result(function: &IrFunction, extend: bool) -> String {
    let cc = if function.linkage == Linkage::InternalFast {
        "fastcc"
    } else {
        "ccc"
    };
    let ty = function.ret.map_or_else(
        || "void".into(),
        |t| {
            if extend && t.bits() < 32 {
                let ext = if function.ret_signed {
                    "signext"
                } else {
                    "zeroext"
                };
                format!("{ext} {t}")
            } else {
                t.to_string()
            }
        },
    );
    format!("{cc} {ty}")
}
pub(super) fn param(function: &IrFunction, n: usize, extend: bool) -> String {
    if n == 0
        && let Some(size) = function.sret
    {
        return format!("ptr sret([{size} x i8])");
    }
    let t = function.params[n].ty;
    if function.pointers[n] {
        "ptr".into()
    } else if extend && t.bits() < 32 {
        let ext = if function.param_signed[n] {
            "signext"
        } else {
            "zeroext"
        };
        format!("{t} {ext}")
    } else {
        t.to_string()
    }
}
fn ptr(text: &mut String, key: &str, v: Value, off: i32) -> String {
    let word = v.ty;
    let p = format!("%p{key}");
    writeln!(text, "  {p} = inttoptr {word} {v} to ptr").unwrap();
    if off == 0 {
        return p;
    }
    writeln!(text, "  {p}o = getelementptr i8, ptr {p}, {word} {off}").unwrap();
    format!("{p}o")
}
const PRELUDE: &str = r"declare void @llvm.trap()
declare float @llvm.sqrt.f32(float)
declare i32 @llvm.fptosi.sat.i32.f32(float)
declare i1 @llvm.is.constant.{word}({word})
declare void @llvm.memset.p0.{word}(ptr, i8, {word}, i1 immarg)
declare void @llvm.memmove.p0.p0.{word}(ptr, ptr, {word}, i1 immarg)
";
const DMA_HELPER: &str = r"define internal fastcc void @sx.dma(ptr %src, ptr %dst, {word} %n) nounwind{redzone} {
entry:
  br label %test
test:
  %inst = phi {word} [ 0, %entry ], [ %next, %body ]
  %done = icmp eq {word} %inst, %n
  br i1 %done, label %exit, label %body
body:
  %a = getelementptr i8, ptr %src, {word} %inst
  %block = getelementptr i8, ptr %dst, {word} %inst
  %byte = load volatile i8, ptr %a, align 1
  store volatile i8 %byte, ptr %block, align 1
  %next = add {word} %inst, 1
  br label %test
exit:
  ret void
}
";
// Tied inputs supply the initial contents of each fixed output register.
pub(super) const VMGEXIT: &str = "movq %rax, %rdx; shrq $$32, %rdx; movl $$0xc0010130, %ecx; wrmsr; .byte 0xf3, 0x0f, 0x01, 0xd9; movl $$0xc0010130, %ecx; rdmsr; shlq $$32, %rdx; orq %rdx, %rax";
pub(super) const VM_REGS: &str = "={rax},0,~{rcx},~{rdx},~{dirflag},~{fpsr},~{flags},~{memory}";
pub(super) const PVALIDATE: &str = "movzbl $2, %ecx; movzbl $3, %edx; .byte 0xf2, 0x0f, 0x01, 0xff; setc %cl; shll $$31, %ecx; andl $$0x7fffffff, %eax; orl %ecx, %eax";
pub(super) const PV_REGS: &str = "={rax},0,r,r,~{rcx},~{rdx},~{dirflag},~{fpsr},~{flags},~{memory}";
pub(super) const TDCALL: &str = ".byte 0x66, 0x0f, 0x01, 0xcc";
pub(super) const TD_REGS: &str = "={rax},={rcx},={rdx},={r8},={r9},={r10},={r11},0,1,2,3,4,5,6,~{dirflag},~{fpsr},~{flags},~{memory}";

fn tdcall(text: &mut String, key: &str, [leaf, c, d, r8, r9, addr, len]: [Value; 7]) -> String {
    let key = format!("td{key}");
    let t = format!("%{key}");
    let regs = "{ i64, i64, i64, i64, i64, i64, i64 }";
    writeln!(text,r#"  {t}enough = icmp uge i64 {len}, 6
  br i1 {t}enough, label %{key}check, label %{key}short
{key}short:
  br label %{key}done
{key}check:
  switch i64 {leaf}, label %{key}reject [
    i64 1, label %{key}call
    i64 3, label %{key}call
    i64 4, label %{key}call
    i64 6, label %{key}call
  ]
{key}reject:
  br label %{key}write
{key}call:
  {t}regs = call {regs} asm sideeffect "{TDCALL}", "{TD_REGS}"(i64 {leaf}, i64 {c}, i64 {d}, i64 {r8}, i64 {r9}, i64 0, i64 0)
  {t}rax = extractvalue {regs} {t}regs, 0
  br label %{key}write
{key}write:
  {t}status = phi i64 [ -1, %{key}reject ], [ {t}rax, %{key}call ]
  {t}values = phi {regs} [ zeroinitializer, %{key}reject ], [ {t}regs, %{key}call ]
  {t}ok = icmp eq i64 {t}status, 0
  {t}base = inttoptr i64 {addr} to ptr"#).unwrap();
    for n in 0..6 {
        writeln!(text,"  {t}reg{n} = extractvalue {regs} {t}values, {}\n  {t}val{n} = select i1 {t}ok, i64 {t}reg{n}, i64 0\n  {t}ptr{n} = getelementptr i64, ptr {t}base, i64 {n}\n  store i64 {t}val{n}, ptr {t}ptr{n}, align 8",n+1).unwrap();
    }
    writeln!(
        text,
        "  br label %{key}done
{key}done:"
    )
    .unwrap();
    format!("phi i64 [ -1, %{key}short ], [ {t}status, %{key}write ]")
}
pub(super) fn port_template(
    bits: u16,
    write: bool,
) -> Result<(&'static str, &'static str), String> {
    match (bits, write) {
        (8, false) => Ok(("inb $1, $0", "={al},N{dx},~{memory}")),
        (16, false) => Ok(("inw $1, $0", "={ax},N{dx},~{memory}")),
        (32, false) => Ok(("inl $1, $0", "={eax},N{dx},~{memory}")),
        (8, true) => Ok(("outb $0, $1", "{al},N{dx},~{memory}")),
        (16, true) => Ok(("outw $0, $1", "{ax},N{dx},~{memory}")),
        (32, true) => Ok(("outl $0, $1", "{eax},N{dx},~{memory}")),
        _ => Err("invalid port width".into()),
    }
}
pub fn emit_llvm_ir(ir: &IrProgram, target: Option<&str>) -> Result<String, String> {
    emit(ir, target, None, crate::CpuProfile::Baseline, None, false)
}
pub(crate) fn emit(
    ir: &IrProgram,
    target: Option<&str>,
    sim: Option<&silex_typeck::TypedProgram>,
    profile: crate::CpuProfile,
    sources: Option<&silex_diag::SourceMap>,
    freestanding: bool,
) -> Result<String, String> {
    let triple =
        silex_ir::canonical_target(target).map_err(|e| format!("E0604_UNSUPPORTED_TARGET: {e}"))?;
    if triple != ir.target_layout.triple {
        return Err("E0604_UNSUPPORTED_TARGET: LLVM target does not match IR".into());
    }
    let word = ir.word();
    // Keep bool as a byte so malformed C values trap before conversion.
    let extend = !matches!(
        triple,
        "aarch64-unknown-linux-gnu" | "aarch64-unknown-none-elf"
    );
    verify_ir(ir).map_err(|e| e.join("\n"))?;
    let mut text = String::new();
    let mut stores = std::collections::BTreeMap::new();
    let mut marks = std::collections::BTreeMap::new();
    if let Some(layout) = super::data_layout(triple) {
        writeln!(text, "target datalayout = \"{layout}\"").unwrap();
    }
    if let Some(t) = target.map(super::llvm_triple) {
        writeln!(text, "target triple = \"{t}\"").unwrap();
    }
    if super::native_verify::uses_tdx_get_quote(ir) {
        text.push_str("@__silex_tdx_get_quote = external dso_local global i8\n");
    }
    if super::native_verify::uses_tdx_report(ir) {
        text.push_str("@__silex_tdx_report = external dso_local global i8\n");
    }
    if super::native_verify::uses_smp(ir) {
        if !freestanding || sim.is_some() {
            return Err("E0604_UNSUPPORTED_TARGET: SMP requires freestanding release".into());
        }
        // Retain address-taken workers even if an entire dispatch is optimized out.
        let mut keep: std::collections::BTreeSet<_> = ir
            .smp_workers()
            .map(|id| format!("ptr @{}", ir.functions[id].name))
            .collect();
        for f in &ir.functions {
            if f.blocks
                .iter()
                .flat_map(|b| &b.insts)
                .any(|i| matches!(i.kind, Op::TeeSmpRun { .. }))
            {
                keep.insert(format!("ptr @{}", f.name));
            }
        }
        writeln!(
            text,
            r#"@llvm.compiler.used = appending global [{} x ptr] [{}], section "llvm.metadata""#,
            keep.len(),
            keep.into_iter().collect::<Vec<_>>().join(", ")
        )
        .unwrap();
        text.push_str("@__silex_smp_state = external dso_local global [4096 x i8], align 4096\n");
    }
    let extended = ir
        .functions
        .iter()
        .any(super::native_verify::extended_request);
    let secrets = super::native_verify::uses_snp_secrets(ir);
    if secrets {
        text.push_str("@__silex_snp_secrets = external dso_local global [4096 x i8], align 4096\n");
    }
    if super::native_verify::uses_snp_guest_req(ir) {
        text.push_str(
            "@__silex_snp_guest_req = external dso_local global [4096 x i8], align 4096\n",
        );
    }
    if super::native_verify::uses_ghcb(ir) {
        text.push_str("@__silex_snp_ghcb = external dso_local global [4096 x i8], align 4096\n");
    }
    let imports = super::wasm_verify::lowered_imports(ir);
    if imports.contains("clock_time_get") {
        text.push_str(r#"
declare i32 @__silex_clock_time_get(i32, i64, i32) "wasm-import-module"="wasi_snapshot_preview1" "wasm-import-name"="clock_time_get"
define internal i32 @__silex_clock(i32 %id, i32 %payload) nounwind "target-cpu"="mvp" "target-features"="+bulk-memory" {
entry:
  %invalid = icmp ugt i32 %id, 3
  br i1 %invalid, label %bad, label %invoke
bad:
  ret i32 28
invoke:
  %slot = alloca i64, align 8
  %addr = ptrtoint ptr %slot to i32
  %errno = call i32 @__silex_clock_time_get(i32 %id, i64 0, i32 %addr)
  %ok = icmp eq i32 %errno, 0
  br i1 %ok, label %read, label %done
read:
  %ts = load i64, ptr %slot, align 8
  %dst = inttoptr i32 %payload to ptr
  store i64 %ts, ptr %dst, align 1
  br label %done
done:
  ret i32 %errno
}
"#);
    }
    if imports.contains("fd_close") {
        text.push_str(r#"
declare i32 @__silex_fd_close(i32) "wasm-import-module"="wasi_snapshot_preview1" "wasm-import-name"="fd_close"
"#);
    }
    let mut roots = std::collections::BTreeMap::new();
    if imports.contains("fd_prestat_get") {
        text.push_str(r#"
declare i32 @__silex_prestat_get(i32, ptr) "wasm-import-module"="wasi_snapshot_preview1" "wasm-import-name"="fd_prestat_get"
declare i32 @__silex_prestat_name(i32, ptr, i32) "wasm-import-module"="wasi_snapshot_preview1" "wasm-import-name"="fd_prestat_dir_name"
"#);
        for inst in ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
        {
            if let Op::WasiPathOpenRo(.., root) | Op::WasiPathOpenCreate(.., root) = &inst.kind
                && root != "/"
                && !roots.contains_key(root)
            {
                let id = roots.len();
                emit_preopen(&mut text, id, root);
                roots.insert(root, id);
            }
        }
    }
    if imports.contains("path_open") {
        text.push_str(include_str!("wasi_open.ll"));
    }
    for name in ["fd_read", "fd_write"] {
        if imports.contains(name) {
            writeln!(text,r#"
declare i32 @__silex_{name}(i32, i32, i32, i32) "wasm-import-module"="wasi_snapshot_preview1" "wasm-import-name"="{name}"
define internal i32 @__silex_checked_{name}(i32 %fd, i32 %buf, i32 %len, i32 %payload, i1 %handle) noinline nounwind "target-cpu"="mvp" "target-features"="+bulk-memory" {{
entry:
  %iov = alloca [2 x i32], align 8
  %slot = alloca i32, align 4
  %file = icmp uge i32 %fd, 3
  %allowed = icmp eq i1 %file, %handle
  br i1 %allowed, label %io, label %badfd
badfd:
  ret i32 8
io:
  %size = getelementptr i32, ptr %iov, i32 1
  store i32 %buf, ptr %iov, align 8
  store i32 %len, ptr %size, align 4
  store volatile i32 -1, ptr %slot, align 4
  %i = ptrtoint ptr %iov to i32
  %s = ptrtoint ptr %slot to i32
  %errno = call i32 @__silex_{name}(i32 %fd, i32 %i, i32 1, i32 %s)
  %ok = icmp eq i32 %errno, 0
  br i1 %ok, label %check, label %error
error:
  ret i32 %errno
check:
  %n = load volatile i32, ptr %slot, align 4
  %written = icmp ne i32 %n, -1
  %bounded = icmp ule i32 %n, %len
  %valid = and i1 %written, %bounded
  br i1 %valid, label %success, label %overflow
overflow:
  ret i32 61
success:
  %dst = inttoptr i32 %payload to ptr
  store i32 %n, ptr %dst, align 1
  ret i32 0
}}
"#).unwrap();
        }
    }
    if imports.contains("random_get") {
        text.push_str(r#"
declare i32 @__silex_random_get(i32, i32) "wasm-import-module"="wasi_snapshot_preview1" "wasm-import-name"="random_get"
"#);
    }
    text.push_str(&PRELUDE.replace("{word}", &word.to_string()));
    let red_zone_attr = if triple == "x86_64-unknown-none-elf" {
        " noredzone"
    } else {
        ""
    };
    if !ir.target_layout.is_wasm() {
        text.push_str(
            &DMA_HELPER
                .replace("{word}", &word.to_string())
                .replace("{redzone}", red_zone_attr),
        );
    }
    if sim.is_some() {
        text.push_str(super::sim::DECLS);
    }
    if ir.uses_ct() {
        let helper_attrs = if ir.target_layout.is_wasm() {
            r#""no-builtins" "target-cpu"="mvp" "target-features"="+bulk-memory""#
        } else {
            r#""no-builtins""#
        };
        text.push_str(
            &CT_HELPERS
                .replace("{redzone}", red_zone_attr)
                .replace(r#""no-builtins""#, helper_attrs),
        );
        text.push_str(
            &CT_BYTES
                .replace("{redzone}", red_zone_attr)
                .replace(r#""no-builtins""#, helper_attrs)
                .replace("{word}", &word.to_string())
                .replace("{shift}", &(word.bits() - 1).to_string()),
        );
    }
    for t in [8, 16, 32, 64].map(IrType::Int) {
        for op in ["uadd", "usub", "umul", "sadd", "ssub", "smul"] {
            if ir.target_layout.is_wasm() && t.bits() == 64 && matches!(op, "umul" | "smul") {
                continue;
            }
            writeln!(
                text,
                "declare {{ {t}, i1 }} @llvm.{op}.with.overflow.{t}({t}, {t})"
            )
            .unwrap();
        }
        if t.bits() > 8 {
            writeln!(text, "declare {t} @llvm.bswap.{t}({t})").unwrap();
        }
    }
    if !profile.supports(triple) {
        return Err("E0604_UNSUPPORTED_TARGET: incompatible CPU profile".into());
    }
    let arm_dot = triple == "aarch64-apple-darwin" || profile == crate::CpuProfile::Armv8Dotprod;
    let x86 = triple.starts_with("x86_64-");
    let avx512 = profile == crate::CpuProfile::X86_64Avx512Vnni;
    let vnni = avx512 || profile == crate::CpuProfile::X86_64VnniInt8;
    let intrinsic = if avx512 { VPDPBUSD } else { VPDPBSSD };
    let emit_dot = if avx512 { avx512_vnni_dot } else { vnni_dot };
    let avx = profile == crate::CpuProfile::X86_64V3;
    let madd = if avx {
        "llvm.x86.avx2.pmadd.wd"
    } else {
        "llvm.x86.sse2.pmadd.wd"
    };
    let sdot = "llvm.aarch64.neon.sdot.v4i32.v16i8";
    let mut declared = std::collections::BTreeSet::new();
    for inst in ir
        .functions
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.insts)
    {
        if vnni
            && matches!(inst.kind, Op::Binary(Op::SIMD_DOT_ACC_I8X16, ..))
            && declared.insert(intrinsic)
        {
            writeln!(
                text,
                "declare <4 x i32> @{intrinsic}(<4 x i32>, <4 x i32>, <4 x i32>)"
            )
            .unwrap();
        }
        if x86
            && !vnni
            && matches!(inst.kind, Op::Binary(Op::SIMD_DOT_ACC_I8X16, ..))
            && declared.insert(madd)
        {
            let n = if avx { 16 } else { 8 };
            writeln!(
                text,
                "declare <{} x i32> @{madd}(<{n} x i16>, <{n} x i16>)",
                n / 2
            )
            .unwrap();
        }
        if arm_dot
            && matches!(inst.kind, Op::Binary(Op::SIMD_DOT_ACC_I8X16, ..))
            && declared.insert(sdot)
        {
            writeln!(
                text,
                "declare <4 x i32> @{sdot}(<4 x i32>, <16 x i8>, <16 x i8>)"
            )
            .unwrap();
        }
        if matches!(inst.kind, Op::ParForChunks { .. }) && declared.insert("__silex_par_for_chunks")
        {
            writeln!(
                text,
                "declare i32 @__silex_par_for_chunks(ptr, i64, i64, i64, i64, i64, i64)"
            )
            .unwrap();
        }
        if matches!(inst.kind, Op::ThreadSpawn { .. }) && declared.insert("__silex_thread_spawn") {
            writeln!(
                text,
                "declare i64 @__silex_thread_spawn(ptr, i64, i64, i64, i64, i64)"
            )
            .unwrap();
        }
        if matches!(inst.kind, Op::ThreadJoin { .. }) && declared.insert("__silex_thread_join") {
            writeln!(
                text,
                "declare void @__silex_thread_join(i64, i64, i64, i64)"
            )
            .unwrap();
        }
        if let Some((symbol, args)) = inst.kind.native_call()
            && declared.insert(symbol)
        {
            writeln!(
                text,
                "declare i32 @{}({})",
                symbol,
                args.iter()
                    .map(|v| v.ty.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
            .unwrap();
        }
    }
    for (index, bytes) in ir.rodata.iter().enumerate() {
        let g = format!("@sx.str.{index}");
        write!(text, "{g} = private constant [{} x i8] c\"", bytes.len()).unwrap();
        for byte in bytes {
            write!(text, "\\{byte:02X}").unwrap();
        }
        writeln!(text, "\", align {}", ir.data_alignment(index)).unwrap();
    }
    for function in &ir.functions {
        let prefix = match function.linkage {
            Linkage::GpuKernel if sim.is_some() => "define internal",
            Linkage::GpuKernel => continue,
            Linkage::InternalC | Linkage::InternalFast => "define internal",
            Linkage::Entry | Linkage::ExportC => "define",
            Linkage::ExternC => "declare",
        };
        let kernel = function.linkage == Linkage::GpuKernel;
        let addresses = if kernel {
            super::sim::adapter(&mut text, function, extend);
            function.kernel_addresses()
        } else {
            std::collections::BTreeMap::new()
        };
        let mut args = function
            .params
            .iter()
            .enumerate()
            .map(|(n, v)| {
                let a = param(function, n, extend);
                if function.pointers[n] {
                    format!("{a} %arg{n}")
                } else {
                    format!("{a} {v}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        if function.linkage == Linkage::GpuKernel {
            if !args.is_empty() {
                args.insert_str(0, ", ");
            }
            args.insert_str(0, "i64 %grid, i64 %dim, i64 %block, i64 %thread");
        }
        writeln!(
            text,
            "{prefix} {} @{}({args}) nounwind",
            result(function, extend),
            function.name
        )
        .unwrap();
        if function.linkage == Linkage::ExternC {
            continue;
        }
        if ir.target_layout.is_wasm() {
            if function.linkage == Linkage::ExportC {
                write!(text, r#""wasm-export-name"="{}" "#, function.name).unwrap();
            }
            text.push_str("\"target-cpu\"=\"mvp\" \"target-features\"=\"+bulk-memory\" {\n");
        } else if ir.target_layout.is_bare_metal() {
            text.push_str(red_zone_attr);
            text.push_str(" {\n");
        } else {
            text.push_str("\"probe-stack\"=\"inline-asm\" {\n");
        }
        for (id, block) in function.blocks.iter().enumerate() {
            if sources.is_some() {
                marks.insert(text.len(), function.span);
            }
            writeln!(text, "b{id}:").unwrap();
            if id == 0 {
                // Keep the format gate even if optimization removes the call or its branch.
                if secrets
                    && (function.linkage == Linkage::Entry
                        || super::native_verify::takes_vmpck(function))
                {
                    text.push_str(
                        "  call void asm sideeffect \"\", \"r\"(ptr @__silex_snp_secrets)\n",
                    );
                }
                if extended
                    && (function.linkage == Linkage::Entry
                        || super::native_verify::extended_request(function))
                {
                    writeln!(
                        text,
                        r#"  call void asm sideeffect "", "r"(ptr @__silex_snp_guest_req)"#
                    )
                    .unwrap();
                }
                // Anchor in the entry block even if LLVM folds away the calling branch.
                if function
                    .blocks
                    .iter()
                    .flat_map(|b| &b.insts)
                    .any(|i| matches!(i.kind, Op::TeeTdxGetQuote(..)))
                {
                    writeln!(
                        text,
                        r#"  call void asm sideeffect "", "r"(ptr @__silex_tdx_get_quote)"#
                    )
                    .unwrap();
                }
                for (bid, b) in function.blocks.iter().enumerate() {
                    for (n, i) in b.insts.iter().enumerate() {
                        if matches!(i.kind, Op::TeeTdxGetReport(..)) {
                            for (slot, size) in [("r", 2032), ("d", 112)] {
                                writeln!(
                                    text,
                                    "  %rep{bid}_{n}{slot}slot = alloca [{size} x i8], align 16"
                                )
                                .unwrap();
                            }
                        }
                        if matches!(i.kind, Op::TeeTdcallRtmrExtend(..)) {
                            // Keep LLVM from shrink-wrapping the stack adjustment into
                            // the valid branch. This touches only the private slot.
                            writeln!(text,"  %rt{bid}_{n}slot = alloca [112 x i8], align 16\n  store volatile i8 0, ptr %rt{bid}_{n}slot, align 16").unwrap();
                        }
                    }
                }
                for (n, v) in function.params.iter().enumerate() {
                    if function.pointers[n] {
                        writeln!(text, "  {v} = ptrtoint ptr %arg{n} to {word}").unwrap();
                    }
                }
                for l in &function.locals {
                    let v = l.ptr;
                    if l.shared {
                        writeln!(
                            text,
                            "  {v} = call i64 @silex_sim_shared(i64 {})",
                            super::sim::shared_offset(function, v.id)
                        )
                        .unwrap();
                        continue;
                    }
                    // LLVM assignment tracking uses the allocated type's size.
                    let storage = if sources.is_some() {
                        format!("[{} x i8]", l.size)
                    } else {
                        format!("i8, {word} {}", l.size)
                    };
                    writeln!(
                        text,
                        "  {v}a = alloca {storage}, align {}\n  {v} = ptrtoint ptr {v}a to {word}",
                        l.align
                    )
                    .unwrap();
                    if sim.is_some() && !kernel {
                        writeln!(
                            text,
                            "  call void @silex_sim_push(ptr {v}a, i64 {}, i64 {})",
                            l.size,
                            u8::from(v.space == silex_ir::MemorySpace::Enclave)
                        )
                        .unwrap();
                    }
                }
                if sources.is_some() {
                    text.push_str("; debug locals\n");
                }
            }
            for (n, v) in block.params.iter().enumerate() {
                let mut incoming = vec![];
                for (pred, predecessor) in function.blocks.iter().enumerate() {
                    for (to, values) in predecessor.term.as_ref().unwrap().edges() {
                        if *to == id {
                            incoming.push(format!("[ {}, %tail{pred} ]", values[n]));
                        }
                    }
                }
                writeln!(text, "  {v} = phi {} {}", v.ty, incoming.join(", ")).unwrap();
            }
            for (ordinal, inst) in block.insts.iter().enumerate() {
                if sources.is_some() {
                    marks.insert(text.len(), inst.span);
                }
                let key = format!("{id}_{ordinal}");
                let tmp = format!("%t{key}");
                let out = inst
                    .outputs
                    .first()
                    .map_or(String::new(), |v| format!("{v} = "));
                let ty = || inst.outputs[0].ty;
                if kernel {
                    let access = match inst.kind {
                        Op::Load(a, o) => Some((a, o, ty(), 0)),
                        Op::Store(v, a, o) => Some((a, o, v.ty, 1)),
                        _ => None,
                    };
                    if let Some((a, o, t, w)) = access {
                        writeln!(
                            text,
                            "  call void @silex_sim_access(i64 {a}, i64 {o}, i64 {}, i64 {})",
                            t.bytes(),
                            w + 2 * i32::from(addresses[&a.id])
                        )
                        .unwrap();
                    }
                }
                let line = match &inst.kind {
                    Op::CtEq(a, b) => format!("call i8 @__silex_ct_eq_u64(i64 {a}, i64 {b})"),
                    Op::CtSelect(c, a, b) => {
                        format!("call i64 @__silex_ct_select_u64(i8 {c}, i64 {a}, i64 {b})")
                    }
                    Op::CtEqBytes(a, n, b, m) => {
                        format!(
                            "call i8 @__silex_ct_eq_bytes({word} {a}, {word} {n}, {word} {b}, {word} {m})"
                        )
                    }
                    Op::DmaAtomicLoad(a, order) => format!(
                        "load atomic volatile {}, ptr {} {}, align {}",
                        ty(),
                        ptr(&mut text, &key, *a, 0),
                        atomic_order(*order),
                        ty().bits() / 8
                    ),
                    Op::DmaAtomicStore(a, v, order) => format!(
                        "store atomic volatile {} {v}, ptr {} {}, align {}",
                        v.ty,
                        ptr(&mut text, &key, *a, 0),
                        atomic_order(*order),
                        v.ty.bits() / 8
                    ),
                    Op::AtomicLoad(a, order) => format!(
                        "load atomic {}, ptr {} {}, align {}",
                        ty(),
                        ptr(&mut text, &key, *a, 0),
                        atomic_order(*order),
                        ty().bits() / 8
                    ),
                    Op::AtomicStore(a, v, order) => format!(
                        "store atomic {} {v}, ptr {} {}, align {}",
                        v.ty,
                        ptr(&mut text, &key, *a, 0),
                        atomic_order(*order),
                        v.ty.bits() / 8
                    ),
                    Op::DmaAtomicFetchAdd(a, v, order) => format!(
                        "atomicrmw volatile add ptr {}, {} {v} {}, align {}",
                        ptr(&mut text, &key, *a, 0),
                        v.ty,
                        atomic_order(*order),
                        v.ty.bits() / 8
                    ),
                    Op::DmaAtomicCas(a, x, y, success, failure) => {
                        let p = ptr(&mut text, &key, *a, 0);
                        writeln!(
                            text,
                            "  {tmp}pair = cmpxchg volatile ptr {p}, {0} {x}, {0} {y} {1} {2}, align {3}",
                            x.ty,
                            atomic_order(*success),
                            atomic_order(*failure),
                            x.ty.bits() / 8
                        )
                        .unwrap();
                        format!("extractvalue {{ {}, i1 }} {tmp}pair, 0", x.ty)
                    }
                    Op::AtomicFetchAdd(a, v, order) => format!(
                        "atomicrmw add ptr {}, {} {v} {}",
                        ptr(&mut text, &key, *a, 0),
                        v.ty,
                        atomic_order(*order)
                    ),
                    Op::AtomicCas(a, x, y, success, failure) => {
                        let p = ptr(&mut text, &key, *a, 0);
                        writeln!(
                            text,
                            "  {tmp}pair = cmpxchg ptr {p}, {0} {x}, {0} {y} {1} {2}",
                            x.ty,
                            atomic_order(*success),
                            atomic_order(*failure)
                        )
                        .unwrap();
                        format!("extractvalue {{ {}, i1 }} {tmp}pair, 0", x.ty)
                    }
                    Op::TeeSmpRun { worker_idx, args } => {
                        smp_dispatch(&mut text, &key, &ir.functions[*worker_idx].name, *args);
                        continue;
                    }
                    Op::ParForChunks {
                        trampoline_idx,
                        args: [n, len, out, count, ctx],
                        elem_size,
                        ..
                    } => format!(
                        "call i32 @__silex_par_for_chunks(ptr @{}, i64 {n}, i64 {len}, i64 {out}, i64 {count}, i64 {ctx}, i64 {elem_size})",
                        ir.functions[*trampoline_idx].name
                    ),
                    Op::ThreadSpawn {
                        trampoline_idx,
                        arg_ptr,
                        arg_size,
                        arg_align,
                        ret_size,
                        ret_align,
                        ..
                    } => format!(
                        "call i64 @__silex_thread_spawn(ptr @{}, i64 {arg_ptr}, i64 {arg_size}, i64 {arg_align}, i64 {ret_size}, i64 {ret_align})",
                        ir.functions[*trampoline_idx].name
                    ),
                    Op::ThreadJoin {
                        handle,
                        ret_ptr,
                        ret_size,
                        ret_align,
                    } => format!(
                        "call void @__silex_thread_join(i64 {handle}, i64 {ret_ptr}, i64 {ret_size}, i64 {ret_align})"
                    ),
                    op @ (Op::Host(..) | Op::Fs(..) | Op::Proc(..) | Op::Net(..)) => {
                        let (symbol, args) = op.native_call().unwrap();
                        format!(
                            "call i32 @{}({})",
                            symbol,
                            args.iter()
                                .map(|v| format!("{} {v}", v.ty))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    }
                    Op::WasiClockTimeGet(id, out) => {
                        format!("call i32 @__silex_clock(i32 {id}, i32 {out})")
                    }
                    Op::WasiFdClose(fd, _) => format!("call i32 @__silex_fd_close(i32 {fd})"),
                    Op::WasiPathOpenRo(fd, ptr, len, out, root)
                    | Op::WasiPathOpenCreate(fd, ptr, len, out, root) => {
                        let suffix = if root == "/" {
                            String::new()
                        } else {
                            format!(".{}", roots[root])
                        };
                        let create = matches!(inst.kind, Op::WasiPathOpenCreate(..));
                        format!(
                            "call i32 @__silex_open{suffix}(i32 {fd}, i32 {ptr}, i32 {len}, i32 {out}, i1 {create})"
                        )
                    }
                    Op::WasiFdRead(fd, ptr, len, out)
                    | Op::WasiFdReadHandle(fd, ptr, len, out, _)
                    | Op::WasiFdWrite(fd, ptr, len, out)
                    | Op::WasiFdWriteHandle(fd, ptr, len, out, _) => {
                        let handle = matches!(
                            inst.kind,
                            Op::WasiFdReadHandle(..) | Op::WasiFdWriteHandle(..)
                        );
                        let name =
                            if matches!(inst.kind, Op::WasiFdRead(..) | Op::WasiFdReadHandle(..)) {
                                "fd_read"
                            } else {
                                "fd_write"
                            };
                        format!(
                            "call i32 @__silex_checked_{name}(i32 {fd}, i32 {ptr}, i32 {len}, i32 {out}, i1 {handle})"
                        )
                    }
                    Op::WasiRandomGet(ptr, len) => {
                        format!("call i32 @__silex_random_get(i32 {ptr}, i32 {len})")
                    }
                    Op::TeeTdxMmioRead { .. }
                    | Op::TeeSnpMmioRead { .. }
                    | Op::TeeTdxMmioWrite { .. }
                    | Op::TeeSnpMmioWrite { .. }
                    | Op::TeeVmgexit(..)
                    | Op::TeePvalidate(..)
                    | Op::TeeTdcall(..)
                    | Op::TeeSnpTakeVmpck(..)
                    | Op::TeeSnpExtendedGuestRequest(..)
                    | Op::TeeSnpGuestRequest(..)
                    | Op::TeeTdxGetQuote(..)
                    | Op::TeeTdxGetReport(..)
                    | Op::TeeTdcallRtmrExtend(..)
                        if !freestanding
                            || target.is_none()
                            || sim.is_some()
                            || triple != "x86_64-unknown-none-elf" =>
                    {
                        return Err("E0604_UNSUPPORTED_TARGET: TEE operations require freestanding x86_64-unknown-none-elf LLVM".into());
                    }
                    Op::TeeSnpMmioWrite {
                        width,
                        args: [addr, v, ptr, len],
                    } => snp_mmio(&mut text, &key, *width, [*addr, *ptr, *len], Some(*v)),
                    Op::TeeSnpMmioRead { width, args } => {
                        snp_mmio(&mut text, &key, *width, *args, None)
                    }
                    Op::TeeTdxMmioWrite {
                        width,
                        args: [addr, v, ptr, len],
                    } => tdx_mmio(&mut text, &key, *width, [*addr, *ptr, *len], Some(*v)),
                    Op::TeeTdxMmioRead { width, args } => {
                        tdx_mmio(&mut text, &key, *width, *args, None)
                    }
                    Op::TeeVmgexit(a) => {
                        format!(r#"call i64 asm sideeffect "{VMGEXIT}", "{VM_REGS}"(i64 {a})"#)
                    }
                    Op::TeePvalidate(a, b, c) => {
                        // The tied RAX operand must retain all 64 address bits.
                        writeln!(text,r#"  {tmp} = call i64 asm sideeffect "{PVALIDATE}", "{PV_REGS}"(i64 {a}, i8 {b}, i8 {c})"#).unwrap();
                        format!("trunc i64 {tmp} to i32")
                    }
                    Op::TeeSnpTakeVmpck(args) => snp_take_vmpck(&mut text, &key, *args),
                    Op::TeeSnpExtendedGuestRequest(
                        [dma, size, req, resp, cert, count, out, len],
                    ) => snp_guest_request(
                        &mut text,
                        &key,
                        [*dma, *size, *req, *resp, *out, *len],
                        Some((*cert, *count)),
                    ),
                    Op::TeeSnpGuestRequest(args) => snp_guest_request(&mut text, &key, *args, None),
                    Op::TeeTdxGetQuote(args) => tdx_get_quote(&mut text, &key, *args),
                    Op::TeeTdxGetReport(args) => tdx_get_report(&mut text, &key, *args),
                    Op::TeeTdcallRtmrExtend(args) => rtmr_extend(&mut text, &key, *args),
                    Op::TeeTdcall(args) => tdcall(&mut text, &key, *args),
                    Op::PioIn(..) | Op::PioOut(..)
                        if !freestanding || !triple.starts_with("x86_64-") =>
                    {
                        return Err(
                            "E0604_UNSUPPORTED_TARGET: port I/O requires freestanding x86_64"
                                .into(),
                        );
                    }
                    Op::PioIn(p) => {
                        let (asm, constraints) = port_template(ty().bits().into(), false)?;
                        format!(
                            r#"call {} asm sideeffect "{asm}", "{constraints}"(i16 {p})"#,
                            ty()
                        )
                    }
                    Op::PioOut(p, v) => {
                        let (asm, constraints) = port_template(v.ty.bits().into(), true)?;
                        format!(
                            r#"call void asm sideeffect "{asm}", "{constraints}"({} {v}, i16 {p})"#,
                            v.ty
                        )
                    }
                    Op::MmioRead(a) => format!(
                        "load volatile {}, ptr {}, align {}",
                        ty(),
                        ptr(&mut text, &key, *a, 0),
                        ty().bits() / 8
                    ),
                    Op::MmioWrite(a, v) => format!(
                        "store volatile {} {v}, ptr {}, align {}",
                        v.ty,
                        ptr(&mut text, &key, *a, 0),
                        v.ty.bits() / 8
                    ),
                    Op::MmioFence if ir.target_layout.is_wasm() => {
                        return Err("E0604_UNSUPPORTED_TARGET: device fence on WASM".into());
                    }
                    Op::MmioFence => format!(
                        "call void asm sideeffect \"{}\", \"~{{memory}}\"()",
                        if triple.starts_with("riscv32") {
                            "fence iorw, iorw"
                        } else if triple.starts_with("thumb") || triple.starts_with("aarch64") {
                            "dsb sy"
                        } else {
                            "mfence"
                        }
                    ),
                    Op::MmioWidths(x) | Op::Const(x) => format!("add {} 0, {x}", ty()),
                    Op::Bytes(index) => {
                        let g = format!("@sx.str.{index}");
                        if sim.is_some() {
                            writeln!(
                                text,
                                "  call void @silex_sim_constant(ptr {g}, i64 {})",
                                ir.rodata[*index].len()
                            )
                            .unwrap();
                        }
                        format!("ptrtoint ptr {g} to {word}")
                    }
                    // Verification pairs the dot with exactly one adjacent add.
                    Op::Binary(Op::SIMD_DOT_ACC_I8X16, ..) if arm_dot => continue,
                    Op::Binary(Op::SIMD_DOT_ACC_I8X16, x, y) if vnni => {
                        if matches!(block.insts.get(ordinal + 1).map(|i| &i.kind),
                            Some(Op::Binary("add", dot, _)) if *dot == inst.outputs[0])
                        {
                            continue;
                        }
                        emit_dot(&mut text, &tmp, *x, *y, None)
                    }
                    Op::Binary("add", dot, acc)
                        if (arm_dot || vnni)
                            && ordinal > 0
                            && let Op::Binary(Op::SIMD_DOT_ACC_I8X16, x, y) =
                                block.insts[ordinal - 1].kind
                            && block.insts[ordinal - 1].outputs[0] == *dot =>
                    {
                        if vnni {
                            emit_dot(&mut text, &tmp, x, y, Some(*acc))
                        } else {
                            format!(
                                "call <4 x i32> @{sdot}(<4 x i32> {acc}, <16 x i8> {x}, <16 x i8> {y})"
                            )
                        }
                    }
                    Op::Binary(Op::SIMD_DOT_ACC_I8X16, x, y) if x86 => {
                        // Each pmaddwd lane covers two consecutive signed bytes.
                        // Pair adjacent lanes again, including across the SSE halves.
                        let pairs = if avx {
                            for (name, v) in [("a", x), ("b", y)] {
                                writeln!(text, "  {tmp}{name} = sext <16 x i8> {v} to <16 x i16>")
                                    .unwrap();
                            }
                            writeln!(text,"  {tmp}p = call <8 x i32> @{madd}(<16 x i16> {tmp}a, <16 x i16> {tmp}b)").unwrap();
                            format!("<8 x i32> {tmp}p, <8 x i32> poison")
                        } else {
                            for (half, start) in [("lo", 0), ("hi", 8)] {
                                let mask = (start..start + 8)
                                    .map(|i| format!("i32 {i}"))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                for (name, v) in [("a", x), ("b", y)] {
                                    writeln!(text,"  {tmp}{name}{half}8 = shufflevector <16 x i8> {v}, <16 x i8> poison, <8 x i32> <{mask}>").unwrap();
                                    writeln!(text,"  {tmp}{name}{half} = sext <8 x i8> {tmp}{name}{half}8 to <8 x i16>").unwrap();
                                }
                                writeln!(text,"  {tmp}{half} = call <4 x i32> @{madd}(<8 x i16> {tmp}a{half}, <8 x i16> {tmp}b{half})").unwrap();
                            }
                            format!("<4 x i32> {tmp}lo, <4 x i32> {tmp}hi")
                        };
                        writeln!(text,"  {tmp}even = shufflevector {pairs}, <4 x i32> <i32 0, i32 2, i32 4, i32 6>").unwrap();
                        writeln!(text,"  {tmp}odd = shufflevector {pairs}, <4 x i32> <i32 1, i32 3, i32 5, i32 7>").unwrap();
                        format!("add <4 x i32> {tmp}even, {tmp}odd")
                    }
                    Op::Binary(Op::SIMD_DOT_ACC_I8X16, x, y) => {
                        for (name, v) in [("a", x), ("b", y)] {
                            writeln!(text, "  {tmp}{name} = sext <16 x i8> {v} to <16 x i32>")
                                .unwrap();
                        }
                        writeln!(text, "  {tmp}p = mul <16 x i32> {tmp}a, {tmp}b").unwrap();
                        for r in 0..4 {
                            writeln!(text,"  {tmp}r{r} = shufflevector <16 x i32> {tmp}p, <16 x i32> poison, <4 x i32> <i32 {r}, i32 {}, i32 {}, i32 {}>",r+4,r+8,r+12).unwrap();
                        }
                        writeln!(text,"  {tmp}lo = add <4 x i32> {tmp}r0, {tmp}r1\n  {tmp}hi = add <4 x i32> {tmp}r2, {tmp}r3").unwrap();
                        format!("add <4 x i32> {tmp}lo, {tmp}hi")
                    }
                    Op::Binary(_, x, y) if inst.kind.window_width().is_some() => {
                        format!("sub {} {x}, {y}", x.ty)
                    }
                    Op::Binary(op, x, y) => format!("{op} {} {x}, {y}", x.ty),
                    Op::Compare(op, x, y) => {
                        writeln!(
                            text,
                            "  {tmp} = {} {op} {} {x}, {y}",
                            if x.ty.float() { "fcmp" } else { "icmp" },
                            x.ty
                        )
                        .unwrap();
                        format!("zext i1 {tmp} to i8")
                    }
                    Op::Checked(op @ ("umul" | "smul"), x, y)
                        if ir.target_layout.is_wasm() && x.ty.bits() == 64 =>
                    {
                        wasm_mul(&mut text, &tmp, *op == "smul", *x, *y, &inst.outputs);
                        continue;
                    }
                    Op::Checked(op, x, y) => {
                        let t = x.ty;
                        let pair = format!("{{ {t}, i1 }}");
                        writeln!(text,"  {tmp} = call {pair} @llvm.{op}.with.overflow.{t}({t} {x}, {t} {y})\n  {} = extractvalue {pair} {tmp}, 0\n  {tmp}function = extractvalue {pair} {tmp}, 1\n  {} = zext i1 {tmp}function to i8",inst.outputs[0],inst.outputs[1]).unwrap();
                        continue;
                    }
                    Op::Cast(Op::SIMD_BF16X8_TO_F32X8, x) => {
                        let shift = ["i32 16"; 8].join(", ");
                        writeln!(text, "  {tmp}z = zext <8 x i16> {x} to <8 x i32>").unwrap();
                        writeln!(text, "  {tmp}s = shl <8 x i32> {tmp}z, <{shift}>").unwrap();
                        format!("bitcast <8 x i32> {tmp}s to <8 x float>")
                    }
                    Op::Cast(Op::SIMD_UNPACK_Q4X16, x) => {
                        let mask = ["i8 15"; 8].join(", ");
                        let shift = ["i8 4"; 8].join(", ");
                        let bias = ["i8 8"; 16].join(", ");
                        writeln!(text, "  {tmp}lo = and <8 x i8> {x}, <{mask}>").unwrap();
                        writeln!(text, "  {tmp}hi = lshr <8 x i8> {x}, <{shift}>").unwrap();
                        writeln!(text, "  {tmp}zip = shufflevector <8 x i8> {tmp}lo, <8 x i8> {tmp}hi, <16 x i32> <i32 0, i32 8, i32 1, i32 9, i32 2, i32 10, i32 3, i32 11, i32 4, i32 12, i32 5, i32 13, i32 6, i32 14, i32 7, i32 15>").unwrap();
                        format!("sub <16 x i8> {tmp}zip, <{bias}>")
                    }
                    Op::Cast("splat", x) => {
                        let t = ty();
                        let n = t.bytes() / x.ty.bytes();
                        writeln!(
                            text,
                            "  {tmp} = insertelement {t} poison, {} {x}, i32 0",
                            x.ty
                        )
                        .unwrap();
                        format!("shufflevector {t} {tmp}, {t} poison, <{n} x i32> zeroinitializer")
                    }
                    Op::Cast("sat", x) => format!("call i32 @llvm.fptosi.sat.i32.f32(float {x})"),
                    Op::Cast("sqrt", x) => format!("call float @llvm.sqrt.f32(float {x})"),
                    Op::Cast("fneg", x) => format!("fneg {} {x}", x.ty),
                    Op::Cast("bitcast", x) if ty().to_string() == x.ty.to_string() => {
                        format!("or {} {x}, 0", x.ty)
                    }
                    Op::Cast(op, x) => format!("{op} {} {x} to {}", x.ty, ty()),
                    Op::Swap(x) => format!("call {0} @llvm.bswap.{0}({0} {x})", x.ty),
                    Op::Select(c, x, y) => {
                        writeln!(text, "  {tmp} = icmp ne {} {c}, 0", c.ty).unwrap();
                        format!("select i1 {tmp}, {0} {x}, {0} {y}", x.ty)
                    }
                    Op::Load(a, o) => {
                        format!(
                            "load {}, ptr {}, align {}",
                            ty(),
                            ptr(&mut text, &key, *a, *o),
                            ty().memory_align()
                        )
                    }
                    Op::Store(v, a, o) => format!(
                        "store {} {v}, ptr {}, align {}",
                        v.ty,
                        ptr(&mut text, &key, *a, *o),
                        v.ty.memory_align()
                    ),
                    Op::Move(d, a, n) => {
                        let dst = ptr(&mut text, &key, *d, 0);
                        let src = ptr(&mut text, &format!("{key}s"), *a, 0);
                        format!(
                            "call void @llvm.memmove.p0.p0.{word}(ptr {dst}, ptr {src}, {word} {n}, i1 false)"
                        )
                    }
                    Op::SecureZero { ptr: a, len_bytes } => {
                        let p = ptr(&mut text, &key, *a, 0);
                        // LLVM can turn a variable-size volatile memset (or >16B on 32-bit
                        // bare-metal targets like Cortex-M) into a libc/aeabi call. Keep
                        // short constant fills inline and expand all other lengths into
                        // one-byte volatile fills inline.
                        let inline_limit = if word.to_string() == "i32" { 16 } else { 64 };
                        writeln!(
                            text,
                            r#"  {tmp}empty = icmp eq {word} {len_bytes}, 0
  br i1 {tmp}empty, label %done{key}, label %wipe{key}
wipe{key}:
  {tmp}constant = call i1 @llvm.is.constant.{word}({word} {len_bytes})
  {tmp}small = icmp ule {word} {len_bytes}, {inline_limit}
  {tmp}inline = and i1 {tmp}constant, {tmp}small
  br i1 {tmp}inline, label %fill{key}, label %byte{key}
fill{key}:
  call void @llvm.memset.p0.{word}(ptr {p}, i8 0, {word} {len_bytes}, i1 true)
  br label %barrier{key}
byte{key}:
  {tmp}i = phi {word} [0, %wipe{key}], [{tmp}next, %byte{key}]
  {tmp}addr = getelementptr i8, ptr {p}, {word} {tmp}i
  call void @llvm.memset.p0.{word}(ptr {tmp}addr, i8 0, {word} 1, i1 true)
  {tmp}next = add {word} {tmp}i, 1
  {tmp}end = icmp eq {word} {tmp}next, {len_bytes}
  br i1 {tmp}end, label %barrier{key}, label %byte{key}
barrier{key}:
  call void asm sideeffect "", "r,~{{memory}}"(ptr {p})
  br label %done{key}
done{key}:"#
                        )
                        .unwrap();
                        continue;
                    }
                    Op::InitArena(a, len) | Op::VolatileZeroize { ptr: a, len } => {
                        let p = ptr(&mut text, &key, *a, 0);
                        let wipe = matches!(inst.kind, Op::VolatileZeroize { .. });
                        writeln!(text,"  call void @llvm.memset.p0.{word}(ptr align 1 {p}, i8 0, {word} {len}, i1 {wipe})").unwrap();
                        if wipe {
                            writeln!(
                                text,
                                "  call void asm sideeffect \"\", \"r,~{{memory}}\"(ptr {p})"
                            )
                            .unwrap();
                        }
                        continue;
                    }
                    Op::GpuLaunch { .. } if sim.is_some() => {
                        super::sim::launch(sim.unwrap(), ir, &inst.kind, &key, extend)?
                    }
                    Op::GpuCopyTo {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        confidential,
                        ..
                    } if sim.is_some() => format!(
                        "call void @silex_sim_copy_to_gpu(i64 {src_ptr}, i64 {dst_ptr}, i64 {src_len}, i64 {}, i64 {})",
                        u8::from(*confidential),
                        u8::from(src_ptr.space == silex_ir::MemorySpace::Enclave)
                    ),
                    Op::GpuCopyFrom {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        confidential,
                        ..
                    } if sim.is_some() => format!(
                        "call void @silex_sim_copy_from_gpu(i64 {src_ptr}, i64 {dst_ptr}, i64 {src_len}, i64 {}, i64 {})",
                        u8::from(*confidential),
                        u8::from(dst_ptr.space == silex_ir::MemorySpace::Enclave)
                    ),
                    Op::GpuMmaStep(a, b, c) => {
                        // Two widened halves multiply exactly in f32.
                        writeln!(text, "  {tmp} = fmul float {a}, {b}").unwrap();
                        format!("fadd float {tmp}, {c}")
                    }
                    Op::GpuBarrier => format!(
                        "call void @silex_sim_barrier(i64 {})",
                        ((id as u64) << 32) + ordinal as u64
                    ),
                    Op::GpuWarpShuffleXor(x, y) => format!(
                        "call float @silex_sim_shuffle(float {x}, i32 {y}, i64 {})",
                        ((id as u64) << 32) + ordinal as u64
                    ),
                    Op::GpuThreadIdX if sim.is_some() => "add i64 %thread, 0".into(),
                    Op::GpuBlockIdX if sim.is_some() => "add i64 %block, 0".into(),
                    Op::GpuGridDimX if sim.is_some() => "add i64 %grid, 0".into(),
                    Op::GpuBlockDimX if sim.is_some() => "add i64 %dim, 0".into(),
                    Op::GpuLaunch { .. }
                    | Op::GpuCopyFrom { .. }
                    | Op::GpuCopyTo { .. }
                    | Op::GpuThreadIdX
                    | Op::GpuBlockIdX
                    | Op::GpuBlockDimX
                    | Op::GpuGridDimX => {
                        return Err(
                            "GPU dispatch requires --emit=mlir, --emit=ptx or --emit=spv".into(),
                        );
                    }
                    Op::DmaCopyFrom {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        ..
                    }
                    | Op::DmaCopyTo {
                        src_ptr,
                        src_len,
                        dst_ptr,
                        ..
                    } => {
                        let a = ptr(&mut text, &key, *src_ptr, 0);
                        let d = ptr(&mut text, &format!("{key}d"), *dst_ptr, 0);
                        format!("call fastcc void @sx.dma(ptr {a}, ptr {d}, {word} {src_len})")
                    }
                    Op::DeclassifyBarrier { value, ty: t } => {
                        if out.is_empty() {
                            format!("call void asm sideeffect \"\", \"r,~{{memory}}\"({t} {value})")
                        } else {
                            format!(
                                "call {t} asm sideeffect \"\", \"=r,0,~{{memory}}\"({t} {value})"
                            )
                        }
                    }
                    Op::BoundsCheck { .. } | Op::EndArena(_) => continue,
                    Op::TrapIf { cond: c, .. } => format!(
                        "{tmp} = icmp ne {} {c}, 0\n  br i1 {tmp}, label %trap, label %ok{key}\nok{key}:",
                        c.ty
                    ),
                    Op::Call(c, args) => {
                        let callee = &ir.functions[*c];
                        let mut vs = vec![];
                        for (n, a) in args.iter().enumerate() {
                            let v = if callee.pointers[n] {
                                ptr(&mut text, &format!("{key}_{n}"), *a, 0)
                            } else {
                                a.to_string()
                            };
                            vs.push(format!("{} {v}", param(callee, n, extend)));
                        }
                        format!(
                            "call {} @{}({})",
                            result(callee, extend),
                            callee.name,
                            vs.join(", ")
                        )
                    }
                };
                if sources.is_some()
                    && let Op::Store(value, address, 0) = inst.kind
                {
                    stores.insert(text.len(), (address.id, value));
                }
                writeln!(text, "  {out}{line}").unwrap();
            }
            if sources.is_some() {
                marks.insert(text.len(), block.term_span.unwrap_or(function.span));
            }
            writeln!(text, "  br label %tail{id}\ntail{id}:").unwrap();
            if sim.is_some()
                && !kernel
                && !function.locals.is_empty()
                && matches!(block.term, Some(Term::Return(_)))
            {
                writeln!(
                    text,
                    "  call void @silex_sim_pop(i64 {})",
                    function.locals.len()
                )
                .unwrap();
            }
            let line = match block.term.as_ref().unwrap() {
                Term::Jump((a, _)) => format!("br label %b{a}"),
                Term::Branch(c, (a, _), (d, _)) => format!(
                    "%c{id} = icmp ne {} {c}, 0\n  br i1 %c{id}, label %b{a}, label %b{d}",
                    c.ty
                ),
                Term::Return(Some(v)) => format!("ret {} {v}", v.ty),
                Term::Return(None) => "ret void".into(),
                Term::Trap => "br label %trap".into(),
            };
            writeln!(text, "  {line}").unwrap();
        }
        if sources.is_some() {
            marks.insert(text.len(), function.span);
        }
        let trap = if sim.is_some() {
            "silex_sim_fail"
        } else {
            "llvm.trap"
        };
        writeln!(text, "trap:\n  call void @{trap}()\n  unreachable\n}}").unwrap();
    }
    let riscv = triple == "riscv32imac-unknown-none-elf";
    text = super::debug::annotate(text, ir, sources, marks, &stores, riscv)?;
    if riscv {
        text = text.replace(" nounwind", r#" nounwind "target-features"="+m,+a,+c""#);
    }
    Ok(text)
}

const CT_HELPERS: &str = r#"
define internal i8 @__silex_ct_eq_u64(i64 %a, i64 %b) noinline nounwind{redzone} "no-builtins" {
  %diff = xor i64 %a, %b
  %neg = sub i64 0, %diff
  %bits = or i64 %diff, %neg
  %nz = lshr i64 %bits, 63
  %opaque = call i64 asm sideeffect "", "=r,0"(i64 %nz)
  %eq = xor i64 %opaque, 1
  %result = trunc i64 %eq to i8
  ret i8 %result
}
define internal i64 @__silex_ct_select_u64(i8 %c, i64 %a, i64 %b) noinline nounwind{redzone} "no-builtins" {
  %wide = zext i8 %c to i64
  %neg = sub i64 0, %wide
  %bits = or i64 %wide, %neg
  %nz = lshr i64 %bits, 63
  %raw = sub i64 0, %nz
  %mask = call i64 asm sideeffect "", "=r,0"(i64 %raw)
  %inv = xor i64 %mask, -1
  %other = call i64 asm sideeffect "", "=r,0"(i64 %inv)
  %left = and i64 %a, %mask
  %right = and i64 %b, %other
  %result = or i64 %left, %right
  ret i64 %result
}
"#;
const CT_BYTES: &str = r#"define internal i8 @__silex_ct_eq_bytes({word} %a, {word} %n, {word} %b, {word} %m) noinline nounwind{redzone} "no-builtins" {
entry:
  %same = icmp eq {word} %n, %m
  br i1 %same, label %test, label %mismatch
mismatch:
  ret i8 0
test:
  %i = phi {word} [0, %entry], [%next, %body]
  %acc = phi {word} [0, %entry], [%merged, %body]
  %done = icmp eq {word} %i, %n
  br i1 %done, label %exit, label %body
body:
  %x = add {word} %a, %i
  %y = add {word} %b, %i
  %p = inttoptr {word} %x to ptr
  %q = inttoptr {word} %y to ptr
  %l = load i8, ptr %p
  %r = load i8, ptr %q
  %diff = xor i8 %l, %r
  %wide = zext i8 %diff to {word}
  %combined = or {word} %acc, %wide
  %merged = call {word} asm sideeffect "", "=r,0"({word} %combined)
  %next = add {word} %i, 1
  br label %test
exit:
  %neg = sub {word} 0, %acc
  %bits = or {word} %acc, %neg
  %nz = lshr {word} %bits, {shift}
  %opaque = call {word} asm sideeffect "", "=r,0"({word} %nz)
  %eq = xor {word} %opaque, 1
  %result = trunc {word} %eq to i8
  ret i8 %result
}
"#;

pub(super) fn atomic_order(order: silex_ir::AtomicOrdering) -> &'static str {
    use silex_ir::AtomicOrdering::{AcqRel, Acquire, Relaxed, Release, SeqCst};
    match order {
        Relaxed => "monotonic",
        Acquire => "acquire",
        Release => "release",
        AcqRel => "acq_rel",
        SeqCst => "seq_cst",
    }
}

#[test]
fn llvm_atomic_ordering_spellings() {
    use silex_ir::AtomicOrdering::{AcqRel, Acquire, Relaxed, Release, SeqCst};
    assert_eq!(
        [Relaxed, Acquire, Release, AcqRel, SeqCst].map(atomic_order),
        ["monotonic", "acquire", "release", "acq_rel", "seq_cst"]
    );
}

// wasm32 has no compiler-rt __multi3. Compute the high 64 bits via 32-bit
// partial products so LLVM -O3 never re-synthesizes @llvm.*mul.with.overflow.i64.
fn wasm_mul(text: &mut String, t: &str, signed: bool, x: Value, y: Value, outputs: &[Value]) {
    let (product, flag) = (outputs[0], outputs[1]);
    writeln!(text, "  {product} = mul i64 {x}, {y}").unwrap();
    let (ux, uy) = if signed {
        writeln!(text, "  {t}na = icmp slt i64 {x}, 0").unwrap();
        writeln!(text, "  {t}nb = icmp slt i64 {y}, 0").unwrap();
        writeln!(text, "  {t}nx = sub i64 0, {x}").unwrap();
        writeln!(text, "  {t}ny = sub i64 0, {y}").unwrap();
        writeln!(text, "  {t}ux = select i1 {t}na, i64 {t}nx, i64 {x}").unwrap();
        writeln!(text, "  {t}uy = select i1 {t}nb, i64 {t}ny, i64 {y}").unwrap();
        (format!("{t}ux"), format!("{t}uy"))
    } else {
        (x.to_string(), y.to_string())
    };
    writeln!(text, "  {t}alo = and i64 {ux}, 4294967295").unwrap();
    writeln!(text, "  {t}ahi = lshr i64 {ux}, 32").unwrap();
    writeln!(text, "  {t}blo = and i64 {uy}, 4294967295").unwrap();
    writeln!(text, "  {t}bhi = lshr i64 {uy}, 32").unwrap();
    writeln!(text, "  {t}p0 = mul i64 {t}alo, {t}blo").unwrap();
    writeln!(text, "  {t}p1 = mul i64 {t}ahi, {t}blo").unwrap();
    writeln!(text, "  {t}p2 = mul i64 {t}alo, {t}bhi").unwrap();
    writeln!(text, "  {t}p3 = mul i64 {t}ahi, {t}bhi").unwrap();
    writeln!(text, "  {t}p0hi = lshr i64 {t}p0, 32").unwrap();
    writeln!(text, "  {t}p1lo = and i64 {t}p1, 4294967295").unwrap();
    writeln!(text, "  {t}p2lo = and i64 {t}p2, 4294967295").unwrap();
    writeln!(text, "  {t}m0 = add i64 {t}p0hi, {t}p1lo").unwrap();
    writeln!(text, "  {t}mid = add i64 {t}m0, {t}p2lo").unwrap();
    writeln!(text, "  {t}mhi = lshr i64 {t}mid, 32").unwrap();
    writeln!(text, "  {t}p1hi = lshr i64 {t}p1, 32").unwrap();
    writeln!(text, "  {t}p2hi = lshr i64 {t}p2, 32").unwrap();
    writeln!(text, "  {t}h0 = or i64 {t}p3, {t}p1hi").unwrap();
    writeln!(text, "  {t}h1 = or i64 {t}h0, {t}p2hi").unwrap();
    writeln!(text, "  {t}hi = or i64 {t}h1, {t}mhi").unwrap();
    writeln!(text, "  {t}hi_ov = icmp ne i64 {t}hi, 0").unwrap();
    let overflow = if signed {
        writeln!(text, "  {t}uprod = mul i64 {ux}, {uy}").unwrap();
        writeln!(text, "  {t}nres = xor i1 {t}na, {t}nb").unwrap();
        writeln!(
            text,
            "  {t}lim = select i1 {t}nres, i64 -9223372036854775808, i64 9223372036854775807"
        )
        .unwrap();
        writeln!(text, "  {t}mag_ov = icmp ugt i64 {t}uprod, {t}lim").unwrap();
        writeln!(text, "  {t}ov = or i1 {t}hi_ov, {t}mag_ov").unwrap();
        "ov"
    } else {
        "hi_ov"
    };
    writeln!(text, "  {flag} = zext i1 {t}{overflow} to i8").unwrap();
}

// Keep expected bytes in instructions, outside host-writable linear memory.
fn emit_preopen(text: &mut String, id: usize, root: &str) {
    let n = root.len();
    let bytes = n + 8;
    writeln!(text,r#"
define internal i32 @__silex_open.{id}(i32 %dir, i32 %buf, i32 %len, i32 %payload, i1 %create) noinline nounwind "target-cpu"="mvp" "target-features"="+bulk-memory" {{
entry:
  %pre = alloca [{bytes} x i8], align 4
  %name = getelementptr i8, ptr %pre, i32 8
  %stdio = icmp ult i32 %dir, 3
  br i1 %stdio, label %badfd, label %fill
badfd:
  ret i32 8
fill:
  %i = phi i32 [0, %entry], [%next, %fill]
  %p = getelementptr i8, ptr %pre, i32 %i
  store volatile i8 -1, ptr %p, align 1
  %next = add i32 %i, 1
  %done = icmp eq i32 %next, {bytes}
  br i1 %done, label %get, label %fill
get:
  %err = call i32 @__silex_prestat_get(i32 %dir, ptr %pre)
  %ok = icmp eq i32 %err, 0
  %tag = load volatile i8, ptr %pre, align 1
  %directory = icmp eq i8 %tag, 0
  %lp = getelementptr i8, ptr %pre, i32 4
  %size = load volatile i32, ptr %lp, align 4
  %exact = icmp eq i32 %size, {n}
  %valid = and i1 %ok, %directory
  %ready = and i1 %valid, %exact
  br i1 %ready, label %read, label %deny
read:
  %status = call i32 @__silex_prestat_name(i32 %dir, ptr %name, i32 {n})
  %match0 = icmp eq i32 %status, 0"#).unwrap();
    for (i, byte) in root.bytes().enumerate() {
        let next = i + 1;
        writeln!(
            text,
            "  %addr{i} = getelementptr i8, ptr %name, i32 {i}
  %byte{i} = load volatile i8, ptr %addr{i}, align 1
  %eq{i} = icmp eq i8 %byte{i}, {byte}
  %match{next} = and i1 %match{i}, %eq{i}"
        )
        .unwrap();
    }
    writeln!(
        text,
        "  br i1 %match{n}, label %open, label %deny
deny:
  ret i32 76
open:
  %result = call i32 @__silex_open(i32 %dir, i32 %buf, i32 %len, i32 %payload, i1 %create)
  ret i32 %result
}}"
    )
    .unwrap();
}

// Unsafe requires a private, identity-mapped stack: RCX is a guest physical
// address. Rounding a 16-aligned slot up to 64 consumes at most 48 bytes.
fn rtmr_extend(text: &mut String, key: &str, [idx, addr, len]: [Value; 3]) -> String {
    let key = format!("rt{key}");
    let t = format!("%{key}");
    let regs = "{ i64, i64, i64, i64, i64, i64, i64 }";
    writeln!(
        text,
        "  {t}badidx = icmp ugt i64 {idx}, 3
  {t}badlen = icmp ne i64 {len}, 48
  {t}bad = or i1 {t}badidx, {t}badlen
  br i1 {t}bad, label {t}reject, label {t}call
{key}reject:
  br label {t}done
{key}call:
  {t}base = ptrtoint ptr {t}slot to i64
  {t}round = add i64 {t}base, 63
  {t}aligned = and i64 {t}round, -64
  {t}buf = inttoptr i64 {t}aligned to ptr
  {t}src = inttoptr i64 {addr} to ptr"
    )
    .unwrap();
    for n in 0..8 {
        writeln!(text, "  {t}dst{n} = getelementptr i64, ptr {t}buf, i64 {n}").unwrap();
        if n < 6 {
            writeln!(
                text,
                "  {t}p{n} = getelementptr i64, ptr {t}src, i64 {n}
  {t}v{n} = load i64, ptr {t}p{n}, align 1
  store i64 {t}v{n}, ptr {t}dst{n}, align 8"
            )
            .unwrap();
        } else {
            writeln!(text, "  store i64 0, ptr {t}dst{n}, align 8").unwrap();
        }
    }
    writeln!(text,r#"  {t}regs = call {regs} asm sideeffect "{TDCALL}", "{TD_REGS}"(i64 2, i64 {t}aligned, i64 {idx}, i64 0, i64 0, i64 0, i64 0)"#).unwrap();
    for n in 0..8 {
        writeln!(text, "  store volatile i64 0, ptr {t}dst{n}, align 8").unwrap();
    }
    writeln!(
        text,
        "  {t}rax = extractvalue {regs} {t}regs, 0
  br label {t}done
{key}done:"
    )
    .unwrap();
    format!("phi i64 [ -1, {t}reject ], [ {t}rax, {t}call ]")
}

#[test]
fn unfused_vnni_dot_has_zero_accumulator() {
    let input = |id| Value {
        id,
        ty: IrType::V16I8,
        space: silex_ir::MemorySpace::Host,
    };
    let mut ir = String::new();
    let call = vnni_dot(&mut ir, "%t", input(1), input(2), None);
    assert_eq!(
        call,
        "call <4 x i32> @llvm.x86.avx2.vpdpbssd.128(<4 x i32> zeroinitializer, <4 x i32> %tx, <4 x i32> %ty)"
    );
    assert!(ir.contains("%tx = bitcast <16 x i8> %v1 to <4 x i32>"));
    assert!(ir.contains("%ty = bitcast <16 x i8> %v2 to <4 x i32>"));
}

// Every exposed register is an output, even when its returned value is discarded.
pub(super) const TDX_READ: &str = "={rax},={rcx},={r10},={r11},={r12},={r13},={r14},0,1,2,3,4,5,6,~{dirflag},~{fpsr},~{flags},~{memory}";
pub(super) const TDX_WRITE: &str = "={rax},={rcx},={r10},={r11},={r12},={r13},={r14},={r15},0,1,2,3,4,5,6,7,~{dirflag},~{fpsr},~{flags},~{memory}";
pub(super) const SHARED_BIT: u64 = 1 << 47;

fn tdx_mmio(
    text: &mut String,
    key: &str,
    width: u8,
    [addr, ptr, len]: [Value; 3],
    val: Option<Value>,
) -> String {
    let k = format!("mm{key}");
    let t = format!("%{k}");
    writeln!(
        text,
        "  {t}base = inttoptr i64 {ptr} to ptr
  {t}second = getelementptr i64, ptr {t}base, i64 1
  {t}enough = icmp uge i64 {len}, 2
  {t}below = icmp ult i64 {addr}, {SHARED_BIT}
  {t}room = sub i64 {SHARED_BIT}, {addr}
  {t}fits = icmp uge i64 {t}room, {width}
  {t}valid = and i1 {t}below, {t}fits
  {t}ok = and i1 {t}valid, {t}enough
  br i1 {t}ok, label %{k}call, label %{k}reject
{k}reject:
  {t}empty = icmp eq i64 {len}, 0
  br i1 {t}empty, label %{k}fail, label %{k}clear
{k}clear:
  store i64 0, ptr {t}base, align 8
  br i1 {t}enough, label %{k}clear2, label %{k}fail
{k}clear2:
  store i64 0, ptr {t}second, align 8
  br label %{k}fail
{k}fail:
  br label %{k}done
{k}call:
  {t}shared = or i64 {addr}, {SHARED_BIT}"
    )
    .unwrap();
    let (regs, constraints, mask, dir, extra) = if let Some(v) = val {
        let payload = if width == 8 {
            v.to_string()
        } else {
            writeln!(text, "  {t}payload = zext {} {v} to i64", v.ty).unwrap();
            format!("{t}payload")
        };
        (
            "{ i64, i64, i64, i64, i64, i64, i64, i64 }",
            TDX_WRITE,
            0xfc00,
            1,
            format!(", i64 {payload}"),
        )
    } else {
        (
            "{ i64, i64, i64, i64, i64, i64, i64 }",
            TDX_READ,
            0x7c00,
            0,
            String::new(),
        )
    };
    writeln!(text,r#"  {t}regs = call {regs} asm sideeffect "{TDCALL}", "{constraints}"(i64 0, i64 {mask}, i64 0, i64 48, i64 {width}, i64 {dir}, i64 {t}shared{extra})
  {t}rax = extractvalue {regs} {t}regs, 0
  {t}r10 = extractvalue {regs} {t}regs, 2
  {t}success = icmp eq i64 {t}rax, 0
  {t}status = select i1 {t}success, i64 {t}r10, i64 0"#).unwrap();
    let data = if val.is_some() {
        "0".to_string()
    } else {
        writeln!(
            text,
            "  {t}r11 = extractvalue {regs} {t}regs, 3
  {t}ready = icmp eq i64 {t}r10, 0
  {t}publish = and i1 {t}success, {t}ready"
        )
        .unwrap();
        let value = if width == 8 {
            format!("{t}r11")
        } else {
            writeln!(
                text,
                "  {t}masked = and i64 {t}r11, {}",
                (1u64 << (8 * width)) - 1
            )
            .unwrap();
            format!("{t}masked")
        };
        writeln!(text, "  {t}data = select i1 {t}publish, i64 {value}, i64 0").unwrap();
        format!("{t}data")
    };
    writeln!(
        text,
        "  store i64 {t}status, ptr {t}base, align 8
  store i64 {data}, ptr {t}second, align 8
  br label %{k}done
{k}done:"
    )
    .unwrap();
    format!("phi i64 [ -1, %{k}fail ], [ {t}rax, %{k}call ]")
}

pub(super) const SNP_EXIT: &str = "movq $0, %rax; movq %rax, %rdx; shrq $$32, %rdx; movl $$0xc0010130, %ecx; wrmsr; .byte 0xf3, 0x0f, 0x01, 0xd9";
pub(super) const SNP_REGS: &str = "r,~{rax},~{rcx},~{rdx},~{dirflag},~{fpsr},~{flags},~{memory}";

fn snp_take_vmpck(text: &mut String, key: &str, [id, ptr, len]: [Value; 3]) -> String {
    let k = format!("key{key}");
    let t = format!("%{k}");
    writeln!(
        text,
        "  {t}size = icmp eq i64 {len}, 32
  {t}end = add i64 {ptr}, 32
  {t}nowrap = icmp uge i64 {t}end, {ptr}
  {t}base = ptrtoint ptr @__silex_snp_secrets to i64
  {t}limit = add i64 {t}base, 4096
  {t}before = icmp ule i64 {t}end, {t}base
  {t}after = icmp uge i64 {ptr}, {t}limit
  {t}apart = or i1 {t}before, {t}after
  {t}range = and i1 {t}nowrap, {t}apart
  {t}safe = and i1 {t}size, {t}range
  br i1 {t}safe, label %{k}header, label %{k}fail
{k}header:
  {t}dst = inttoptr i64 {ptr} to ptr
  {t}validid = icmp ule i8 {id}, 3
  {t}version = load volatile i32, ptr @__silex_snp_secrets, align 4
  {t}flags = getelementptr i8, ptr @__silex_snp_secrets, i64 4
  {t}imi = load volatile i32, ptr {t}flags, align 4
  {t}min = icmp uge i32 {t}version, 2
  {t}max = icmp ule i32 {t}version, 5
  {t}supported = and i1 {t}min, {t}max
  {t}bit = and i32 {t}imi, 1
  {t}disabled = icmp eq i32 {t}bit, 0
  {t}allowed = and i1 {t}disabled, {t}validid
  {t}valid = and i1 {t}allowed, {t}supported"
    )
    .unwrap();
    for off in [0, 8, 16, 24] {
        writeln!(
            text,
            "  {t}d{off} = getelementptr i8, ptr {t}dst, i64 {off}"
        )
        .unwrap();
    }
    writeln!(
        text,
        "  br i1 {t}valid, label %{k}read, label %{k}wipe
{k}read:
  {t}id = zext i8 {id} to i64
  {t}offset = mul i64 {t}id, 32
  {t}index = add i64 {t}offset, 32
  {t}slot = getelementptr i8, ptr @__silex_snp_secrets, i64 {t}index"
    )
    .unwrap();
    for off in [0, 8, 16, 24] {
        writeln!(
            text,
            "  {t}s{off} = getelementptr i8, ptr {t}slot, i64 {off}
  {t}w{off} = load volatile i64, ptr {t}s{off}, align 8"
        )
        .unwrap();
    }
    writeln!(
        text,
        "  {t}lo = or i64 {t}w0, {t}w8
  {t}hi = or i64 {t}w16, {t}w24
  {t}bits = or i64 {t}lo, {t}hi
  {t}nonzero = icmp ne i64 {t}bits, 0
  br i1 {t}nonzero, label %{k}copy, label %{k}wipe
{k}wipe:"
    )
    .unwrap();
    for off in [0, 8, 16, 24] {
        writeln!(text, "  store volatile i64 0, ptr {t}d{off}, align 1").unwrap();
    }
    writeln!(
        text,
        "  br label %{k}fail
{k}fail:
  br label %{k}done
{k}copy:"
    )
    .unwrap();
    for off in [0, 8, 16, 24] {
        writeln!(
            text,
            "  store volatile i64 {t}w{off}, ptr {t}d{off}, align 1"
        )
        .unwrap();
    }
    for off in [0, 8, 16, 24] {
        writeln!(text, "  store volatile i64 0, ptr {t}s{off}, align 8").unwrap();
    }
    writeln!(
        text,
        r#"  call void asm sideeffect "", "~{{memory}}"()
  br label %{k}done
{k}done:"#
    )
    .unwrap();
    format!("phi i8 [ 0, %{k}fail ], [ 1, %{k}copy ]")
}

fn snp_guest_request(
    text: &mut String,
    key: &str,
    [dma, size, req, resp, ptr, len]: [Value; 6],
    certs: Option<(Value, Value)>,
) -> String {
    let k = format!("req{key}");
    let t = format!("%req{key}");
    let (minimum, exit_code, unsafe_out, valid) = if certs.is_some() {
        (3, 0x8000_0012u64, "invalid", "allok")
    } else {
        (2, 0x8000_0011, "badout", "ok")
    };
    let mut descriptor = String::new();
    let mut combined = String::new();
    let mut validation = String::new();
    let mut fields = String::new();
    let mut clear = String::new();
    let mut publish = String::new();
    let response;
    if let Some((cert, count)) = certs {
        descriptor = format!(
            r"  {t}under = icmp ult i64 {t}base, 4096
  {t}badoff = icmp ugt i64 {t}off, {t}span
  {t}offbits = and i64 {t}off, 4095
  {t}unaligned = icmp ne i64 {t}offbits, 0
  {t}lastwrap = icmp ult i64 {t}last, {t}base
  {t}endwrap = icmp ult i64 {t}end, {t}last
  {t}badspan = or i1 {t}lastwrap, {t}endwrap
  {t}badbase = or i1 {t}under, {t}badspan
  {t}badpage = or i1 {t}badoff, {t}unaligned
  {t}baddesc = or i1 {t}badbase, {t}badpage
"
        );
        combined = format!("  {t}invalid = or i1 {t}baddesc, {t}badout\n");
        validation = format!(
            r"  {t}third = getelementptr i64, ptr {t}out, i64 2
  {t}positive = icmp uge i64 {count}, 1
  {t}bounded = icmp ule i64 {count}, 512
  {t}countok = and i1 {t}positive, {t}bounded
  {t}certbytes = shl i64 {count}, 12
  {t}capacity = icmp uge i64 {size}, {t}certbytes
  {t}room = sub i64 {size}, {t}certbytes
  {t}fits = icmp ule i64 {cert}, {t}room
  {t}certfits = and i1 {t}capacity, {t}fits
  {t}certaddr = add i64 {dma}, {cert}
  {t}certbits = and i64 {t}certaddr, 4095
  {t}aligned = icmp eq i64 {t}certbits, 0
  {t}ceiling = sub i64 2251799813685248, {t}certbytes
  {t}low = icmp ule i64 {t}certaddr, {t}ceiling
  {t}addressok = and i1 {t}aligned, {t}low
  {t}certend = add i64 {t}certaddr, {t}certbytes
  {t}before = icmp ule i64 {t}certend, {t}lo
  {t}after = icmp uge i64 {t}certaddr, {t}end
  {t}apart = or i1 {t}before, {t}after
  {t}leftreq = icmp ule i64 {t}certend, {t}reqaddr
  {t}rightreq = icmp uge i64 {t}certaddr, {t}reqnext
  {t}noreq = or i1 {t}leftreq, {t}rightreq
  {t}leftresp = icmp ule i64 {t}certend, {t}respaddr
  {t}rightresp = icmp uge i64 {t}certaddr, {t}respnext
  {t}noresp = or i1 {t}leftresp, {t}rightresp
  {t}separate = and i1 {t}noreq, {t}noresp
  {t}isolated = and i1 {t}separate, {t}apart
  {t}rangeok = and i1 {t}countok, {t}certfits
  {t}certok = and i1 {t}rangeok, {t}addressok
  {t}valid = and i1 {t}certok, {t}isolated
  {t}allok = and i1 {t}ok, {t}valid
"
        );
        fields = format!(
            r"  store volatile i64 {t}certaddr, ptr {t}p504
  store volatile i64 {count}, ptr {t}p792
  store volatile i8 128, ptr {t}p1015
  store volatile i8 8, ptr {t}p1020
"
        );
        clear = format!(
            r"  store volatile i64 0, ptr {t}third, align 8
"
        );
        publish = format!(
            r"  store volatile i64 {t}needed, ptr {t}third, align 8
"
        );
        response = format!(
            r#"  {t}rbx = load volatile i64, ptr {t}p792
  call void asm sideeffect "", "r,r,r,~{{memory}}"(i64 {t}info1, i64 {t}info2, i64 {t}rbx)
  {t}retry = icmp eq i64 {t}info2, 4294967296
  {t}needed = select i1 {t}retry, i64 {t}rbx, i64 0"#
        );
    } else {
        response = format!(
            r#"  call void asm sideeffect "", "r,r,~{{memory}}"(i64 {t}info1, i64 {t}info2)"#
        );
    }
    // Keep the link requirement even for a constant short output.
    writeln!(
        text,
        r#"  call void asm sideeffect "", "r"(ptr @__silex_snp_guest_req)
  {t}short = icmp ult i64 {len}, {minimum}
  {t}large = icmp ugt i64 {len}, 2305843009213693951
  {t}badlen = or i1 {t}short, {t}large
  br i1 {t}badlen, label %{k}fail, label %{k}descriptor
{k}descriptor:
  {t}off = load volatile i64, ptr addrspace(256) null, align 8
  {t}span = load volatile i64, ptr addrspace(256) inttoptr (i64 8 to ptr addrspace(256)), align 8
  call void asm sideeffect "", "r,r,~{{memory}}"(i64 {t}off, i64 {t}span)
  {t}base = ptrtoint ptr @__silex_snp_guest_req to i64
  {t}g = add i64 {t}base, {t}off
  {t}lo = sub i64 {t}base, 4096
  {t}last = add i64 {t}base, {t}span
  {t}end = add i64 {t}last, 4096
{descriptor}  {t}bytes = shl i64 {len}, 3
  {t}past = add i64 {ptr}, {t}bytes
  {t}wrap = icmp ult i64 {t}past, {ptr}
  {t}left = icmp ult i64 {ptr}, {t}end
  {t}right = icmp ugt i64 {t}past, {t}lo
  {t}cross = and i1 {t}left, {t}right
  {t}badout = or i1 {t}wrap, {t}cross
{combined}  br i1 {t}{unsafe_out}, label %{k}fail, label %{k}window
{k}window:
  {t}dend = add i64 {dma}, {size}
  {t}dwrap = icmp ult i64 {t}dend, {dma}
  {t}below = icmp ult i64 {ptr}, {t}dend
  {t}above = icmp ugt i64 {t}past, {dma}
  {t}crossdma = and i1 {t}below, {t}above
  {t}nonempty = icmp ne i64 {size}, 0
  {t}overlap = and i1 {t}crossdma, {t}nonempty
  {t}unsafe = or i1 {t}dwrap, {t}overlap
  br i1 {t}unsafe, label %{k}fail, label %{k}check
{k}check:
  {t}out = inttoptr i64 {ptr} to ptr
  {t}second = getelementptr i64, ptr {t}out, i64 1
  {t}enough = icmp uge i64 {size}, 4096
  {t}limit = sub i64 {size}, 4096
  {t}reqfits = icmp ule i64 {req}, {t}limit
  {t}reqaddr = add i64 {dma}, {req}
  {t}reqbits = and i64 {t}reqaddr, 4095
  {t}reqaligned = icmp eq i64 {t}reqbits, 0
  {t}reqlow = icmp ule i64 {t}reqaddr, 2251799813681152
  {t}reqnext = add i64 {t}reqaddr, 4096
  {t}reqbefore = icmp ule i64 {t}reqnext, {t}lo
  {t}reqafter = icmp uge i64 {t}reqaddr, {t}end
  {t}reqapart = or i1 {t}reqbefore, {t}reqafter
  {t}reqrange = and i1 {t}reqfits, {t}reqlow
  {t}reqpageok = and i1 {t}reqaligned, {t}reqapart
  {t}reqvalid = and i1 {t}reqrange, {t}reqpageok
  {t}respfits = icmp ule i64 {resp}, {t}limit
  {t}respaddr = add i64 {dma}, {resp}
  {t}respbits = and i64 {t}respaddr, 4095
  {t}respaligned = icmp eq i64 {t}respbits, 0
  {t}resplow = icmp ule i64 {t}respaddr, 2251799813681152
  {t}respnext = add i64 {t}respaddr, 4096
  {t}respbefore = icmp ule i64 {t}respnext, {t}lo
  {t}respafter = icmp uge i64 {t}respaddr, {t}end
  {t}respapart = or i1 {t}respbefore, {t}respafter
  {t}resprange = and i1 {t}respfits, {t}resplow
  {t}resppageok = and i1 {t}respaligned, {t}respapart
  {t}respvalid = and i1 {t}resprange, {t}resppageok
  {t}distinct = icmp ne i64 {t}reqaddr, {t}respaddr
  {t}pair = and i1 {t}distinct, {t}enough
  {t}pages = and i1 {t}reqvalid, {t}respvalid
  {t}ok = and i1 {t}pair, {t}pages
{validation}  br i1 {t}{valid}, label %{k}call, label %{k}clear
{k}clear:
  store volatile i64 0, ptr {t}out, align 8
  store volatile i64 0, ptr {t}second, align 8
{clear}  br label %{k}fail
{k}fail:
  br label %{k}done
{k}call:
  {t}page = inttoptr i64 {t}g to ptr"#
    )
    .unwrap();
    for off in [2048, 1008, 1016, 912, 920, 928, 936, 4090, 4092, 1022]
        .into_iter()
        .chain(certs.into_iter().flat_map(|_| [504, 792, 1015, 1020]))
    {
        writeln!(
            text,
            "  {t}p{off} = getelementptr i8, ptr {t}page, i64 {off}"
        )
        .unwrap();
    }
    let mut scrub = format!(
        "  store volatile i64 0, ptr {t}p2048
  store volatile i64 0, ptr {t}p1008
  store volatile i64 0, ptr {t}p1016
  store volatile i64 0, ptr {t}p912
  store volatile i64 0, ptr {t}p920
  store volatile i64 0, ptr {t}p928
  store volatile i64 0, ptr {t}p936"
    );
    if certs.is_some() {
        for off in [504, 792] {
            write!(scrub, "\n  store volatile i64 0, ptr {t}p{off}").unwrap();
        }
    }
    writeln!(
        text,
        r#"{scrub}
  store volatile i16 2, ptr {t}p4090
  store volatile i32 0, ptr {t}p4092
{fields}  store volatile i64 {exit_code}, ptr {t}p912
  store volatile i64 {t}reqaddr, ptr {t}p920
  store volatile i64 {t}respaddr, ptr {t}p928
  store volatile i8 28, ptr {t}p1022
  call void asm sideeffect "{SNP_EXIT}", "{SNP_REGS}"(i64 {t}g)
  {t}info1 = load volatile i64, ptr {t}p920
  {t}info2 = load volatile i64, ptr {t}p928
{response}
{scrub}
  store volatile i64 {t}info1, ptr {t}out, align 8
  store volatile i64 {t}info2, ptr {t}second, align 8
{publish}  br label %{k}done
{k}done:"#
    )
    .unwrap();
    format!("phi i64 [ -1, %{k}fail ], [ 0, %{k}call ]")
}

fn snp_mmio(
    text: &mut String,
    key: &str,
    width: u8,
    [addr, ptr, len]: [Value; 3],
    val: Option<Value>,
) -> String {
    let k = format!("snp{key}");
    let t = format!("%{k}");
    let limit = (1u64 << 51) - u64::from(width);
    let code = if val.is_some() {
        0x8000_0002u64
    } else {
        0x8000_0001
    };
    // Only the second rejection path owns a writable, disjoint output.
    // Pin both GS reads to registers before arithmetic. Check at least two
    // words even for short slices, retaining the full M132 slice guard.
    writeln!(
        text,
        "  {t}off = load i64, ptr addrspace(256) null, align 8
  {t}span = load i64, ptr addrspace(256) inttoptr (i64 8 to ptr addrspace(256)), align 8
  call void asm sideeffect \"\", \"r,r,~{{memory}}\"(i64 {t}off, i64 {t}span)
  {t}base = ptrtoint ptr @__silex_snp_ghcb to i64
  {t}g = add i64 {t}base, {t}off
  {t}page = getelementptr i8, ptr @__silex_snp_ghcb, i64 {t}off
  {t}lo = sub i64 {t}base, 4096
  {t}last = add i64 {t}base, {t}span
  {t}end = add i64 {t}last, 4096
  {t}large = icmp ugt i64 {len}, 2305843009213693951
  {t}short = icmp ult i64 {len}, 2
  {t}words = select i1 {t}short, i64 2, i64 {len}
  {t}bytes = shl i64 {t}words, 3
  {t}past = add i64 {ptr}, {t}bytes
  {t}wrap = icmp ult i64 {t}past, {ptr}
  {t}overflow = or i1 {t}large, {t}wrap
  {t}left = icmp ult i64 {ptr}, {t}end
  {t}right = icmp ugt i64 {t}past, {t}lo
  {t}cross = and i1 {t}left, {t}right
  {t}any = icmp ne i64 {len}, 0
  {t}alias = and i1 {t}cross, {t}any
  {t}unsafe = or i1 {t}overflow, {t}alias
  br i1 {t}unsafe, label %{k}fail, label %{k}check
{k}check:
  {t}out = inttoptr i64 {ptr} to ptr
  {t}second = getelementptr i64, ptr {t}out, i64 1
  {t}enough = icmp uge i64 {len}, 2
  {t}fits = icmp ule i64 {addr}, {limit}
  {t}next = add i64 {addr}, {width}
  {t}before = icmp ule i64 {t}next, {t}lo
  {t}after = icmp uge i64 {addr}, {t}end
  {t}apart = or i1 {t}before, {t}after
  {t}valid = and i1 {t}fits, {t}apart
  {t}ok = and i1 {t}valid, {t}enough
  br i1 {t}ok, label %{k}call, label %{k}reject
{k}reject:
  br i1 {t}any, label %{k}clear, label %{k}fail
{k}clear:
  store volatile i64 0, ptr {t}out, align 8
  br i1 {t}enough, label %{k}clear2, label %{k}fail
{k}clear2:
  store volatile i64 0, ptr {t}second, align 8
  br label %{k}fail
{k}fail:
  br label %{k}done
{k}call:"
    )
    .unwrap();
    for off in [1008, 1016, 2048, 4090, 4092, 912, 920, 928, 936, 1022] {
        writeln!(
            text,
            "  {t}p{off} = getelementptr i8, ptr {t}page, i64 {off}"
        )
        .unwrap();
    }
    let scrub = format!(
        "  store volatile i64 0, ptr {t}p2048
  store volatile i64 0, ptr {t}p1008
  store volatile i64 0, ptr {t}p1016"
    );
    writeln!(
        text,
        "{scrub}
  store volatile i16 2, ptr {t}p4090
  store volatile i32 0, ptr {t}p4092"
    )
    .unwrap();
    if let Some(v) = val {
        let payload = if width == 8 {
            v.to_string()
        } else {
            writeln!(text, "  {t}payload = zext {} {v} to i64", v.ty).unwrap();
            format!("{t}payload")
        };
        writeln!(text, "  store volatile i64 {payload}, ptr {t}p2048").unwrap();
    }
    writeln!(
        text,
        r#"  {t}scratch = add i64 {t}g, 2048
  store volatile i64 {code}, ptr {t}p912
  store volatile i64 {addr}, ptr {t}p920
  store volatile i64 {width}, ptr {t}p928
  store volatile i64 {t}scratch, ptr {t}p936
  store volatile i8 60, ptr {t}p1022
  call void asm sideeffect "{SNP_EXIT}", "{SNP_REGS}"(i64 {t}g)
  {t}info1 = load volatile i64, ptr {t}p920
  {t}info2 = load volatile i64, ptr {t}p928
  ; Pin both captures before the branch, even when write success discards info2.
  call void asm sideeffect "", "r,r,~{{memory}}"(i64 {t}info1, i64 {t}info2)
  {t}success = icmp eq i64 {t}info1, 0
  br i1 {t}success, label %{k}accepted, label %{k}publish
{k}accepted:"#
    )
    .unwrap();
    let data = if val.is_some() {
        "0".to_string()
    } else {
        let mask = u64::MAX >> (64 - 8 * width);
        writeln!(
            text,
            "  {t}raw = load volatile i64, ptr {t}p2048
  {t}masked = and i64 {t}raw, {mask}"
        )
        .unwrap();
        format!("{t}masked")
    };
    writeln!(
        text,
        "  br label %{k}publish
{k}publish:
  {t}data = phi i64 [ {data}, %{k}accepted ], [ {t}info2, %{k}call ]
{scrub}
  store volatile i64 {t}info1, ptr {t}out, align 8
  store volatile i64 {t}data, ptr {t}second, align 8
  br label %{k}done
{k}done:"
    )
    .unwrap();
    format!("phi i64 [ -1, %{k}fail ], [ 0, %{k}publish ]")
}
fn smp_dispatch(
    text: &mut String,
    key: &str,
    worker: &str,
    [input, len, out, size]: [silex_ir::Value; 4],
) {
    let t = format!("%smp{key}");
    writeln!(text,r#"  {t}id = load volatile i64, ptr addrspace(256) inttoptr (i64 16 to ptr addrspace(256)), align 8
  {t}bsp = icmp eq i64 {t}id, 0
  br i1 {t}bsp, label {t}claim, label {t}trap
smp{key}trap:
  call void asm sideeffect "ud2", "~{{memory}}"()
  unreachable
smp{key}claim:
  {t}prev = atomicrmw or ptr @__silex_smp_state, i64 2 acquire, align 8
  {t}active = and i64 {t}prev, 2
  {t}idle = icmp eq i64 {t}active, 0
  br i1 {t}idle, label {t}count, label {t}trap
smp{key}count:
  {t}n = load volatile i64, ptr addrspace(256) inttoptr (i64 24 to ptr addrspace(256)), align 8
  {t}last = sub i64 {t}n, 1
  {t}valid = icmp ult i64 {t}last, 64
  br i1 {t}valid, label {t}split, label {t}trap
smp{key}split:
  {t}base = udiv i64 {size}, {t}n
  {t}rem = urem i64 {size}, {t}n
  {t}extra = icmp ne i64 {t}rem, 0
  {t}inc = zext i1 {t}extra to i64
  {t}chunk = add i64 {t}base, {t}inc
  {t}empty = icmp eq i64 {t}chunk, 0
  {t}dst = select i1 {t}empty, i64 1, i64 {out}
  {t}zero = icmp eq i64 {len}, 0
  {t}src = select i1 {t}zero, i64 1, i64 {input}
  {t}multi = icmp ugt i64 {t}n, 1
  br i1 {t}multi, label {t}read, label {t}run
smp{key}read:
  {t}epoch = getelementptr i8, ptr @__silex_smp_state, i64 8
  {t}cur = load atomic i64, ptr {t}epoch monotonic, align 8
  {t}room = icmp ult i64 {t}cur, -2
  br i1 {t}room, label {t}publish, label {t}trap
smp{key}publish:
  {t}next = add i64 {t}cur, 1
  store ptr @{worker}, ptr getelementptr (i8, ptr @__silex_smp_state, i64 24), align 8
  store i64 {t}src, ptr getelementptr (i8, ptr @__silex_smp_state, i64 32), align 8
  store i64 {len}, ptr getelementptr (i8, ptr @__silex_smp_state, i64 40), align 8
  store i64 {out}, ptr getelementptr (i8, ptr @__silex_smp_state, i64 48), align 8
  store i64 {size}, ptr getelementptr (i8, ptr @__silex_smp_state, i64 56), align 8
  store atomic i64 {t}next, ptr {t}epoch release, align 8
  br label {t}run
smp{key}run:
  {t}expected = phi i64 [0, {t}split], [{t}next, {t}publish]
  {t}count32 = trunc i64 {t}n to i32
  {t}in = inttoptr i64 {t}src to ptr
  {t}out = inttoptr i64 {t}dst to ptr
  call ccc void @{worker}(i32 0, i32 {t}count32, ptr {t}in, i64 {len}, ptr {t}out, i64 {t}chunk)
  br i1 {t}multi, label {t}join, label {t}release
smp{key}join:
  {t}i = phi i64 [1, {t}run], [{t}j, {t}advance]
  {t}slot = add i64 {t}i, 64
  {t}done = getelementptr i64, ptr @__silex_smp_state, i64 {t}slot
  br label {t}poll
smp{key}poll:
  {t}seen = load atomic i64, ptr {t}done acquire, align 8
  {t}ready = icmp eq i64 {t}seen, {t}expected
  br i1 {t}ready, label {t}advance, label {t}wait
smp{key}wait:
  call void asm sideeffect "pause", "~{{dirflag}},~{{fpsr}},~{{flags}}"()
  br label {t}poll
smp{key}advance:
  {t}j = add i64 {t}i, 1
  {t}all = icmp eq i64 {t}j, {t}n
  br i1 {t}all, label {t}release, label {t}join
smp{key}release:
  {t}old = atomicrmw and ptr @__silex_smp_state, i64 -3 release, align 8"#).unwrap();
}

fn tdx_get_quote(
    text: &mut String,
    key: &str,
    [dma, size, offset, count, ptr, len]: [Value; 6],
) -> String {
    let k = format!("quote{key}");
    let t = format!("%{k}");
    let regs = "{ i64, i64, i64, i64, i64, i64, i64 }";
    writeln!(text,r#"  {t}short = icmp eq i64 {len}, 0
  {t}large = icmp ugt i64 {len}, 2305843009213693951
  {t}badlen = or i1 {t}short, {t}large
  {t}bytes = shl i64 {len}, 3
  {t}past = add i64 {ptr}, {t}bytes
  {t}wrap = icmp ult i64 {t}past, {ptr}
  {t}dend = add i64 {dma}, {size}
  {t}dwrap = icmp ult i64 {t}dend, {dma}
  {t}below = icmp ult i64 {ptr}, {t}dend
  {t}above = icmp ugt i64 {t}past, {dma}
  {t}cross = and i1 {t}below, {t}above
  {t}nonempty = icmp ne i64 {size}, 0
  {t}overlap = and i1 {t}cross, {t}nonempty
  {t}wrapped = or i1 {t}wrap, {t}dwrap
  {t}invalid = or i1 {t}wrapped, {t}badlen
  {t}reject = or i1 {t}invalid, {t}overlap
  br i1 {t}reject, label {t}fail, label {t}check
{k}fail:
  br label {t}done
{k}check:
  {t}out = inttoptr i64 {ptr} to ptr
  {t}minimum = icmp uge i64 {count}, 4096
  {t}maximum = icmp ule i64 {count}, 2097152
  {t}bits = and i64 {count}, 4095
  {t}multiple = icmp eq i64 {t}bits, 0
  {t}range = and i1 {t}minimum, {t}maximum
  {t}pages = and i1 {t}range, {t}multiple
  {t}enough = icmp uge i64 {size}, {count}
  {t}limit = sub i64 {size}, {count}
  {t}fits = icmp ule i64 {offset}, {t}limit
  {t}inside = and i1 {t}enough, {t}fits
  {t}addr = add i64 {dma}, {offset}
  {t}lowbits = and i64 {t}addr, 4095
  {t}aligned = icmp eq i64 {t}lowbits, 0
  {t}low = icmp ult i64 {t}addr, {SHARED_BIT}
  {t}room = sub i64 {SHARED_BIT}, {t}addr
  {t}bounded = icmp ule i64 {count}, {t}room
  {t}gpa = and i1 {t}low, {t}bounded
  {t}address = and i1 {t}aligned, {t}gpa
  {t}buffer = and i1 {t}pages, {t}inside
  {t}valid = and i1 {t}buffer, {t}address
  br i1 {t}valid, label {t}call, label {t}bad
{k}bad:
  store volatile i64 -1, ptr {t}out, align 8
  br label {t}done
{k}call:
  {t}shared = or i64 {t}addr, {SHARED_BIT}
  {t}regs = call {regs} asm sideeffect "{TDCALL}", "{TDX_READ}"(i64 0, i64 15360, i64 0, i64 65538, i64 {t}shared, i64 {count}, i64 0)
  {t}rax = extractvalue {regs} {t}regs, 0
  {t}r10 = extractvalue {regs} {t}regs, 2
  {t}ok = icmp eq i64 {t}rax, 0
  {t}vmm = select i1 {t}ok, i64 {t}r10, i64 -1
  store volatile i64 {t}vmm, ptr {t}out, align 8
  br label {t}done
{k}done:"#).unwrap();
    format!("phi i64 [ -1, {t}fail ], [ -1, {t}bad ], [ {t}rax, {t}call ]")
}

fn tdx_get_report(text: &mut String, key: &str, [data, dl, out, ol]: [Value; 4]) -> String {
    let k = format!("rep{key}");
    let t = format!("%{k}");
    let regs = "{ i64, i64, i64, i64, i64, i64, i64 }";
    // Keep the format relocation even when LLVM folds both length checks.
    writeln!(
        text,
        r#"  call void asm sideeffect "", "r"(ptr @__silex_tdx_report)
  {t}outok = icmp eq i64 {ol}, 1024
  br i1 {t}outok, label {t}check, label {t}reject
{k}reject:
  br label {t}done
{k}check:
  {t}out = inttoptr i64 {out} to ptr
  {t}dataok = icmp eq i64 {dl}, 64
  br i1 {t}dataok, label {t}call, label {t}bad
{k}bad:"#
    )
    .unwrap();
    let clear = |text: &mut String, prefix: &str| {
        for n in 0..128 {
            writeln!(
                text,
                "  {t}{prefix}p{n} = getelementptr i64, ptr {t}out, i64 {n}
  store volatile i64 0, ptr {t}{prefix}p{n}, align 1"
            )
            .unwrap();
        }
    };
    clear(text, "bad");
    writeln!(
        text,
        "  br label {t}done
{k}call:
  {t}src = inttoptr i64 {data} to ptr"
    )
    .unwrap();
    for (slot, align, count) in [("r", 1024, 128), ("d", 64, 8)] {
        writeln!(
            text,
            "  {t}{slot}base = ptrtoint ptr {t}{slot}slot to i64
  {t}{slot}round = add i64 {t}{slot}base, {}
  {t}{slot}addr = and i64 {t}{slot}round, -{align}
  {t}{slot}buf = inttoptr i64 {t}{slot}addr to ptr",
            align - 1
        )
        .unwrap();
        for n in 0..count {
            writeln!(
                text,
                "  {t}{slot}{n} = getelementptr i64, ptr {t}{slot}buf, i64 {n}"
            )
            .unwrap();
            if slot == "r" {
                writeln!(text, "  store i64 0, ptr {t}r{n}, align 8").unwrap();
            } else {
                writeln!(
                    text,
                    "  {t}src{n} = getelementptr i64, ptr {t}src, i64 {n}
  {t}in{n} = load i64, ptr {t}src{n}, align 1
  store i64 {t}in{n}, ptr {t}d{n}, align 8"
                )
                .unwrap();
            }
        }
    }
    writeln!(text,r#"  {t}regs = call {regs} asm sideeffect "{TDCALL}", "{TD_REGS}"(i64 4, i64 {t}raddr, i64 {t}daddr, i64 0, i64 0, i64 0, i64 0)
  {t}rax = extractvalue {regs} {t}regs, 0
  {t}ok = icmp eq i64 {t}rax, 0
  br i1 {t}ok, label {t}copy, label {t}error
{k}error:"#).unwrap();
    clear(text, "err");
    writeln!(
        text,
        "  br label {t}scrub
{k}copy:"
    )
    .unwrap();
    for n in 0..128 {
        writeln!(
            text,
            "  {t}v{n} = load i64, ptr {t}r{n}, align 8
  {t}dst{n} = getelementptr i64, ptr {t}out, i64 {n}
  store i64 {t}v{n}, ptr {t}dst{n}, align 1"
        )
        .unwrap();
    }
    writeln!(
        text,
        "  br label {t}scrub
{k}scrub:"
    )
    .unwrap();
    for (slot, count) in [("d", 8), ("r", 128)] {
        for n in 0..count {
            writeln!(text, "  store volatile i64 0, ptr {t}{slot}{n}, align 8").unwrap();
        }
    }
    writeln!(
        text,
        "  br label {t}done
{k}done:"
    )
    .unwrap();
    format!("phi i64 [ -1, {t}reject ], [ -1, {t}bad ], [ {t}rax, {t}scrub ]")
}

#[cfg(test)]
mod tdx_mmio_sim_tests {
    use super::*;

    #[test]
    fn llvm_ir_rejects_tdx_mmio_when_only_sim_is_set() {
        reject_mmio("tdx");
    }

    #[test]
    fn llvm_ir_rejects_snp_mmio_on_sim_and_hosted_targets() {
        reject_mmio("snp");
    }

    fn reject_mmio(tee: &str) {
        let target = "x86_64-unknown-none-elf";
        for bits in [8u32, 16, 32, 64] {
            for write in [false, true] {
                let (op, param, arg) = if write {
                    ("write", format!("copy v:u{bits},"), "v,")
                } else {
                    ("read", String::new(), "")
                };
                let src = format!(
                    "module m fn probe(let r:MmioRegion,copy off:usize,{param}inout dst:MutSlice[u64]@host,let u:cap Unsafe)->u64{{tee_{tee}_mmio_{op}_u{bits}(r,off,{arg}inout dst)}}"
                );
                let mut d = silex_diag::DiagBag::new();
                let m = silex_parser::parse_module(silex_diag::FileId(0), &src, &mut d).unwrap();
                let mut policy = silex_typeck::BuildPolicy::default();
                policy.capabilities.insert(silex_ast::CapKind::Unsafe);
                let layout = silex_ast::TargetLayout::from_triple(Some(target)).unwrap();
                let prog = silex_typeck::check_package_with_core(
                    &[("m.sx".into(), m)],
                    &[],
                    policy,
                    false,
                    layout,
                    &mut d,
                )
                .unwrap()
                .remove(0);
                let ir = silex_ir::lower_program(&prog, &mut d).unwrap();
                let mut hosted = ir.clone();
                hosted.source_triple = "x86_64-unknown-linux-gnu";
                hosted.target_layout =
                    silex_ast::TargetLayout::from_triple(Some(hosted.source_triple)).unwrap();
                assert!(
                    emit(
                        &hosted,
                        Some(hosted.source_triple),
                        None,
                        crate::CpuProfile::Baseline,
                        None,
                        true
                    )
                    .unwrap_err()
                    .starts_with("E0604")
                );
                // Keep freestanding=true, target=Some(x86_64-unknown-none-elf), and triple=x86_64-unknown-none-elf
                // so ONLY `sim.is_some()` triggers the E0604 guard.
                let err = emit(
                    &ir,
                    Some(target),
                    Some(&prog),
                    crate::CpuProfile::Baseline,
                    None,
                    true,
                )
                .unwrap_err();
                assert_eq!(
                    err,
                    "E0604_UNSUPPORTED_TARGET: TEE operations require freestanding x86_64-unknown-none-elf LLVM"
                );
            }
        }
    }
}
