//! Estimate IR storage before optimization. Final machine stack sizing, including
//! runtime helpers and interrupts, remains the integrator's responsibility.
use crate::{IrFunction, IrInst, IrProgram, IrTerminator, Linkage, Value};
use silex_diag::{DiagBag, Diagnostic, ErrorCode};
use std::collections::{BTreeMap, BTreeSet};

// Reserve one 256-byte helper frame (32 eight-byte slots). Helpers called
// from the same function run sequentially. Check the linked runtime separately.
const HELPER_BYTES: u64 = 256;

fn call(i: &IrInst) -> Option<(usize, usize)> {
    if let IrInst::TeeSmpRun { worker_idx, .. } = i {
        return Some((*worker_idx, 6));
    }
    if let IrInst::ParForChunks { trampoline_idx, .. } = i {
        Some((*trampoline_idx, 7))
    } else if let IrInst::Call(to, args) = i {
        Some((*to, args.len()))
    } else {
        None
    }
}
// Live-in excludes block parameters. Edges use the corresponding source
// values, including arguments for unused parameters. Incoming function
// parameters already have dedicated eight-byte slots in the fixed frame.
fn peak_ssa(f: &IrFunction, word: u64) -> Option<u64> {
    let params: BTreeSet<_> = f.params.iter().map(|v| v.id).collect();
    let mut predecessors = vec![vec![]; f.blocks.len()];
    for (id, block) in f.blocks.iter().enumerate() {
        for (to, _) in block.term.as_ref()?.edges() {
            predecessors.get_mut(*to)?.push(id);
        }
    }
    let mut entry = vec![BTreeMap::<usize, Value>::new(); f.blocks.len()];
    let mut pending: Vec<_> = (0..f.blocks.len()).collect();
    let mut queued = vec![true; f.blocks.len()];
    let mut peak = 0;
    while let Some(id) = pending.pop() {
        queued[id] = false;
        let block = &f.blocks[id];
        let term = block.term.as_ref()?;
        let mut live = BTreeMap::new();
        let mut bytes = 0u64;
        let size = |v: Value| u64::from(v.ty.bytes()).checked_next_multiple_of(word);
        let add = |live: &mut BTreeMap<usize, Value>, bytes: &mut u64, v: Value| {
            if !params.contains(&v.id) && live.insert(v.id, v).is_none() {
                *bytes = bytes.checked_add(size(v)?)?;
            }
            Some(())
        };
        for (to, args) in term.edges() {
            for &v in entry[*to].values().chain(args) {
                add(&mut live, &mut bytes, v)?;
            }
        }
        match term {
            IrTerminator::Branch(v, ..) | IrTerminator::Return(Some(v)) => {
                add(&mut live, &mut bytes, *v)?;
            }
            IrTerminator::Return(None) | IrTerminator::Jump(_) | IrTerminator::Trap => {}
        }
        // Reserve results alongside the last use of each operand, even for
        // dead results and multi-output instructions. Kill definitions only
        // after measuring the peak. Treat block entry as a parallel definition.
        for (outputs, inputs) in block
            .insts
            .iter()
            .rev()
            .map(|i| (&i.outputs, i.kind.inputs()))
            .chain(std::iter::once((&block.params, vec![])))
        {
            for v in inputs.into_iter().chain(outputs.iter().copied()) {
                add(&mut live, &mut bytes, v)?;
            }
            peak = peak.max(bytes);
            for &v in outputs {
                live.remove(&v.id)?;
                bytes = bytes.checked_sub(size(v)?)?;
            }
        }
        if entry[id] != live {
            entry[id] = live;
            for &pred in &predecessors[id] {
                if !queued[pred] {
                    queued[pred] = true;
                    pending.push(pred);
                }
            }
        }
    }
    Some(peak)
}

fn frame(f: &IrFunction, word: u64) -> Option<u64> {
    let (base, reserve) = frame_parts(f, word)?;
    base.checked_add(reserve)
}

fn frame_parts(f: &IrFunction, word: u64) -> Option<(u64, u64)> {
    // Reserve saved registers, incoming spills and the largest outgoing call.
    let outgoing = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|i| call(&i.kind).map(|(_, n)| n))
        .max()
        .unwrap_or(0);
    let args = u64::try_from(f.params.len().checked_add(outgoing)?).ok()?;
    let mut base = word
        .checked_mul(8)?
        .max(64)
        .checked_add(args.checked_mul(8)?)?;
    base = base.checked_add(peak_ssa(f, word)?)?;
    let mut helper = false;
    let mut stream_slots = false;
    let mut preopen = 0;
    for block in &f.blocks {
        // Sequential checks share the largest frame. The name follows the
        // eight-byte, four-aligned prestat in a single aligned allocation.
        for inst in &block.insts {
            // Include worst-case padding from 16-byte alignment at each site.
            if matches!(inst.kind, IrInst::TeeTdxGetReport(..)) {
                base = base.checked_add(2032 + 112)?;
            }
            if matches!(inst.kind, IrInst::TeeTdcallRtmrExtend(..)) {
                base = base.checked_add(112)?;
            }
            if let IrInst::WasiPathOpenRo(.., root) | IrInst::WasiPathOpenCreate(.., root) =
                &inst.kind
                && root != "/"
            {
                preopen = preopen.max(
                    u64::try_from(root.len())
                        .ok()?
                        .checked_add(8)?
                        .checked_next_multiple_of(16)?,
                );
            }
        }
        // Stream and open helpers run sequentially. Reserve the larger of
        // an iovec plus count and the descriptor output slot,
        // rounded up to the WASM stack alignment, in addition to spills.
        stream_slots |= block.insts.iter().any(|i| {
            matches!(
                i.kind,
                IrInst::WasiFdRead(..)
                    | IrInst::WasiFdWrite(..)
                    | IrInst::WasiPathOpenRo(..)
                    | IrInst::WasiPathOpenCreate(..)
                    | IrInst::WasiFdReadHandle(..)
                    | IrInst::WasiFdWriteHandle(..)
                    | IrInst::WasiFdClose(..)
            )
        });
        // New instructions must account for any helper frames they require.
        helper |= block.insts.iter().any(|i| match i.kind {
            // The helper frame covers the aligned clock slot and host call spills.
            IrInst::Host(..) | IrInst::Fs(..) | IrInst::ParForChunks{..} | IrInst::ThreadSpawn{..} | IrInst::ThreadJoin{..} | IrInst::Proc(..) | IrInst::Net(..) | IrInst::WasiClockTimeGet(..)
            | IrInst::WasiRandomGet(..)
            | IrInst::WasiFdRead(..)
            | IrInst::WasiFdWrite(..)
            | IrInst::WasiPathOpenRo(..)
            | IrInst::WasiPathOpenCreate(..)
            | IrInst::WasiFdReadHandle(..)
            | IrInst::WasiFdWriteHandle(..)
            | IrInst::WasiFdClose(..)
            | IrInst::Move(..)
            | IrInst::InitArena(..)
            | IrInst::SecureZero { .. } | IrInst::VolatileZeroize { .. }
            | IrInst::CtEq(..)
            | IrInst::CtEqBytes(..)
            | IrInst::CtSelect(..)
            // Cranelift uses opaque calls for volatile transfers and fences.
            | IrInst::MmioRead(..)
            | IrInst::MmioWrite(..)
            | IrInst::PioIn(..) | IrInst::PioOut(..) | IrInst::MmioFence
            // Reserve spill space for the fixed x86 register constraints.
            | IrInst::TeeTdxMmioRead { .. } | IrInst::TeeSnpMmioRead { .. }
            | IrInst::TeeTdxMmioWrite { .. } | IrInst::TeeSnpMmioWrite { .. }
            | IrInst::TeeVmgexit(..)
            | IrInst::TeePvalidate(..)
            | IrInst::TeeSnpExtendedGuestRequest(..)
            | IrInst::TeeTdcall(..) | IrInst::TeeSnpTakeVmpck(..) | IrInst::TeeSnpGuestRequest(..) | IrInst::TeeTdxGetQuote(..) | IrInst::TeeTdxGetReport(..) | IrInst::TeeTdcallRtmrExtend(..)
            | IrInst::DmaCopyFrom { .. }
            | IrInst::DmaCopyTo { .. } => true,
            IrInst::Binary("udiv" | "sdiv" | "urem" | "srem", a, _) => {
                word == 4 && a.ty == crate::I64
            }
            IrInst::GpuBarrier
            | IrInst::GpuMmaStep(..)
            | IrInst::GpuWarpShuffleXor(..)
            | IrInst::GpuThreadIdX
            | IrInst::GpuBlockIdX
            | IrInst::GpuBlockDimX
            | IrInst::GpuGridDimX
            | IrInst::GpuCopyTo { .. }
            | IrInst::GpuCopyFrom { .. }
            | IrInst::GpuLaunch { .. }
            | IrInst::DmaAtomicLoad(..)
            | IrInst::DmaAtomicStore(..)
            | IrInst::DmaAtomicFetchAdd(..)
            | IrInst::DmaAtomicCas(..)
            | IrInst::AtomicLoad(..)
            | IrInst::AtomicStore(..)
            | IrInst::AtomicFetchAdd(..)
            | IrInst::AtomicCas(..)
            | IrInst::MmioWidths(..)
            | IrInst::Const(..)
            | IrInst::Bytes(..)
            | IrInst::Binary(..)
            | IrInst::Compare(..)
            | IrInst::Checked(..)
            | IrInst::Cast(..)
            | IrInst::Swap(..)
            | IrInst::Select(..)
            | IrInst::Load(..)
            | IrInst::Store(..)
            | IrInst::EndArena(..)
            | IrInst::TeeSmpRun { .. }
            | IrInst::Call(..)
            | IrInst::DeclassifyBarrier { .. }
            | IrInst::BoundsCheck { .. }
            | IrInst::TrapIf { .. } => false,
        });
    }
    if stream_slots {
        base = base.checked_add(16)?.checked_add(preopen)?;
    }
    // Channel slots include the counters, alignment padding and all elements.
    let bytes = f
        .locals
        .iter()
        .try_fold(base, |total, slot| {
            let align = slot.align.max(word);
            // Allow the full leading gap even for over-aligned slots.
            total
                .checked_add(align.checked_sub(1)?)?
                .checked_add(slot.size)
        })?
        .checked_next_multiple_of(16)?;
    // The caller keeps 64 pthread IDs, attributes, state and the claim
    // loop live while it invokes the trampoline on its own stack.
    let parallel = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .any(|i| matches!(i.kind, IrInst::ParForChunks { .. }));
    Some((
        bytes,
        if parallel {
            2048
        } else if helper {
            HELPER_BYTES
        } else {
            0
        },
    ))
}

// Generated helper calls have no IR call edge. Their stack is live in
// addition to the caller frame, even when the machine frame dominates.
fn measured_helper(f: &IrFunction, measured: &BTreeMap<String, u64>) -> u64 {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|i| {
            let name = match i.kind {
                IrInst::CtEq(..) => "__silex_ct_eq_u64",
                IrInst::CtSelect(..) => "__silex_ct_select_u64",
                IrInst::CtEqBytes(..) => "__silex_ct_eq_bytes",
                IrInst::DmaCopyFrom { .. } | IrInst::DmaCopyTo { .. } => "sx.dma",
                _ => return None,
            };
            measured.get(name).copied()
        })
        .max()
        .unwrap_or(0)
}

/// Reject unknown external calls and cycles, including in disconnected code.
/// Process leaves first so deep user call graphs never recurse on the host.
pub fn verify_stack_budget(ir: &IrProgram, limit: Option<u64>, d: &mut DiagBag) -> Option<()> {
    verify_measured_stack_budget(ir, limit, &BTreeMap::new(), d)
}

/// Check every call chain using machine symbol names. Inlined functions may
/// have no record. Keep their IR estimate, and never reduce a known frame.
pub fn verify_measured_stack_budget(
    ir: &IrProgram,
    limit: Option<u64>,
    measured: &BTreeMap<String, u64>,
    d: &mut DiagBag,
) -> Option<()> {
    // AAPCS32 guarantees eight bytes at calls. Other supported ELF ABIs
    // guarantee sixteen. A realigning prologue can consume the difference.
    let stack_align = if ir.target_layout.triple == "thumbv7em-none-eabihf" {
        8
    } else {
        16
    };
    let Some(budget) = limit.or_else(|| ir.target_layout.default_max_stack_bytes()) else {
        return Some(());
    };
    let fs = &ir.functions;
    let mut fail = |id: usize, msg: String| {
        d.push(Diagnostic::error(
            ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
            fs[id].span,
            format!("{}: {msg} (budget {budget} bytes)", fs[id].source_name),
        ));
        None
    };
    if let Some(index) = fs.iter().position(|f| {
        f.blocks.iter().flat_map(|b| &b.insts).any(|i| {
            matches!(
                i.kind,
                IrInst::Host(..)
                    | IrInst::Fs(..)
                    | IrInst::ParForChunks { .. }
                    | IrInst::ThreadSpawn { .. }
                    | IrInst::ThreadJoin { .. }
                    | IrInst::Proc(..)
                    | IrInst::Net(..)
            )
        })
    }) {
        return fail(index, "cannot bound external native I/O frames".into());
    }
    let mut ap_workers = BTreeSet::new();
    let mut parents = vec![vec![]; fs.len()];
    let mut pending = vec![0usize; fs.len()];
    let mut ready = vec![];
    for (id, f) in fs.iter().enumerate() {
        if ir.target_layout.is_wasm() && f.linkage == Linkage::ExternC {
            return fail(id, "unknown external stack usage".into());
        }
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            if let IrInst::TeeSmpRun { worker_idx, .. } = i.kind {
                ap_workers.insert(worker_idx);
            }
            if let Some((to, _)) = call(&i.kind) {
                let Some(callee) = fs.get(to) else {
                    return fail(id, "unresolved call target".into());
                };
                if callee.linkage == Linkage::ExternC {
                    return fail(
                        id,
                        format!("unknown external stack usage for {}", callee.source_name),
                    );
                }
                parents[to].push(id);
                pending[id] += 1;
            }
        }
        if pending[id] == 0 {
            ready.push(id);
        }
    }
    let mut bytes = vec![0u64; fs.len()];
    let mut next = vec![None; fs.len()];
    while let Some(id) = ready.pop() {
        let f = &fs[id];
        if f.linkage == Linkage::ExternC {
            continue;
        }
        let Some(total) = frame_parts(f, u64::from(ir.target_layout.pointer_bytes))
            .and_then(|(estimate, reserve)| {
                let size = measured.get(&f.name).copied().unwrap_or(0);
                let align = f.locals.iter().map(|slot| slot.align).max().unwrap_or(0);
                let padded = size.checked_add(align.saturating_sub(stack_align))?;
                let helper = if measured.is_empty() || reserve == 0 {
                    reserve
                } else {
                    reserve.max(measured_helper(f, measured))
                };
                estimate.max(padded).checked_add(helper)
            })
            .and_then(|n| n.checked_add(bytes[id]))
        else {
            return fail(id, "stack size overflow".into());
        };
        if ap_workers.contains(&id) && total > 12_288 {
            return fail(
                id,
                format!("AP call chain requires {total} bytes, exceeding 12288 bytes"),
            );
        }
        if total > budget {
            let chain = std::iter::successors(Some(id), |&n| next[n])
                .map(|n| fs[n].source_name.as_str())
                .collect::<Vec<_>>()
                .join(" -> ");
            return fail(id, format!("{chain} requires {total} bytes"));
        }
        for &caller in &parents[id] {
            if total > bytes[caller] {
                bytes[caller] = total;
                next[caller] = Some(id);
            }
            pending[caller] -= 1;
            if pending[caller] == 0 {
                ready.push(caller);
            }
        }
    }
    if let Some(mut id) = pending.iter().position(|&n| n != 0) {
        // Every remaining caller has a remaining callee. The first repeated
        // function belongs to the cycle, even when the starting caller does not.
        let mut seen = vec![false; fs.len()];
        while !seen[id] {
            seen[id] = true;
            id = fs[id]
                .blocks
                .iter()
                .flat_map(|b| &b.insts)
                .filter_map(|i| call(&i.kind).map(|(to, _)| to))
                .find(|&to| pending[to] != 0)
                .expect("pending call has an unresolved callee");
        }
        return fail(id, "recursive call graph has unbounded stack usage".into());
    }
    Some(())
}

/// Indexed in IR function order. Unknown frames and chains stay absent.
pub struct FunctionStack {
    pub frame_bytes: Option<u64>,
    pub max_call_chain_bytes: Option<u64>,
}

// Parallel workers execute on the caller too. Propagate that requirement
// backwards through ordinary calls, including cycles with no finite bound.
pub(crate) fn verify_parallel_stacks(ir: &IrProgram) -> Result<(), String> {
    let mut parents = vec![vec![]; ir.functions.len()];
    let mut pending = vec![];
    let mut roots = vec![];
    for (id, f) in ir.functions.iter().enumerate() {
        if matches!(f.linkage, Linkage::Entry | Linkage::ExportC) || f.source_name == "main" {
            roots.push((id, false, false));
        }
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            match i.kind {
                IrInst::Call(to, _) => parents[to].push(id),
                IrInst::ThreadSpawn { trampoline_idx, .. } => {
                    roots.push((trampoline_idx, true, false));
                }
                IrInst::ParForChunks { trampoline_idx, .. } => {
                    pending.push(id);
                    roots.push((trampoline_idx, true, true));
                }
                _ => {}
            }
        }
    }
    if pending.is_empty() {
        return Ok(());
    }
    let mut parallel = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if parallel.insert(id) {
            pending.extend(&parents[id]);
        }
    }
    let report = compute_stack_report(ir);
    for (id, thread, worker) in roots {
        let limit = if thread { 1_572_864 } else { 6_291_456 };
        if (worker || parallel.contains(&id))
            && report[id].max_call_chain_bytes.is_none_or(|n| n > limit)
        {
            return Err(format!(
                "E0606_STACK_BUDGET_EXCEEDED: {} needs a known non-recursive parallel call chain within {limit} bytes",
                ir.functions[id].source_name
            ));
        }
    }
    Ok(())
}

/// Report host stacks separately: a spawned worker owns its own stack.
pub fn report_host_stack(ir: &IrProgram, d: &mut DiagBag) {
    let report = compute_stack_report(ir);
    let mut entries = BTreeSet::new();
    for (id, f) in ir.functions.iter().enumerate() {
        if f.linkage == Linkage::Entry {
            entries.insert((false, id, id));
        }
        for inst in f.blocks.iter().flat_map(|b| &b.insts) {
            if let IrInst::ParForChunks {
                worker_idx,
                trampoline_idx,
                ..
            }
            | IrInst::ThreadSpawn {
                worker_idx,
                trampoline_idx,
                ..
            } = inst.kind
            {
                entries.insert((true, worker_idx, trampoline_idx));
            }
        }
    }
    for (thread, id, start) in entries {
        let f = &ir.functions[id];
        let estimate = &report[start];
        let limit = if thread { 1_572_864 } else { 6_291_456 };
        if let Some(n) = estimate.max_call_chain_bytes
            && n > limit
        {
            let mut warning = Diagnostic::error(
                ErrorCode::W0601_LARGE_HOST_STACK,
                f.span,
                format!(
                    "estimated stack for {} is {n} bytes (warning threshold {limit})",
                    f.source_name
                ),
            );
            warning.severity = silex_diag::Severity::Warning;
            d.push(warning);
        }
        d.host_stack.push(silex_diag::HostStack {
            entry: f.source_name.clone(),
            thread,
            frame_bytes: report[id].frame_bytes,
            max_call_chain_bytes: estimate.max_call_chain_bytes,
        });
    }
}

/// Only propagate known totals. Cycles and callers of opaque functions never become ready.
pub fn compute_stack_report(ir: &IrProgram) -> Vec<FunctionStack> {
    let n = ir.functions.len();
    let mut parents = vec![vec![]; n];
    let mut pending = vec![0usize; n];
    let mut ready = vec![];
    let mut largest = vec![0u64; n];
    let mut report = Vec::with_capacity(n);
    for (id, f) in ir.functions.iter().enumerate() {
        let bytes = frame(f, u64::from(ir.target_layout.pointer_bytes));
        report.push(FunctionStack {
            frame_bytes: bytes,
            max_call_chain_bytes: None,
        });
        if f.linkage == Linkage::ExternC || bytes.is_none() {
            continue;
        }
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Some((to, _)) = call(&i.kind) {
                pending[id] += 1;
                if let Some(callers) = parents.get_mut(to) {
                    callers.push(id);
                }
            }
        }
        if pending[id] == 0 {
            ready.push(id);
        }
    }
    while let Some(id) = ready.pop() {
        if let Some(total) = report[id]
            .frame_bytes
            .and_then(|n| n.checked_add(largest[id]))
        {
            report[id].max_call_chain_bytes = Some(total);
            for &caller in &parents[id] {
                largest[caller] = largest[caller].max(total);
                pending[caller] -= 1;
                if pending[caller] == 0 {
                    ready.push(caller);
                }
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{I32, Instruction, IrBlock, IrTerminator, MemorySpace, Value};

    fn v(id: usize) -> Value {
        Value {
            id,
            ty: I32,
            space: MemorySpace::Host,
        }
    }
    fn make(inst: IrInst) -> IrFunction {
        IrFunction {
            debug: crate::FunctionDebug::default(),
            gpu_params: vec![],
            source_name: "f".into(),
            name: "f".into(),
            linkage: Linkage::InternalFast,
            params: vec![v(0), v(1), v(2), v(3)],
            param_signed: vec![false; 4],
            ret_signed: false,
            pointers: vec![false; 4],
            ret: Some(I32),
            ret_space: MemorySpace::Host,
            sret: None,
            locals: vec![],
            blocks: vec![IrBlock {
                term_span: None,
                params: vec![],
                insts: vec![Instruction {
                    span: silex_diag::Span::dummy(),
                    kind: inst,
                    outputs: vec![v(4)],
                }],
                term: Some(IrTerminator::Return(Some(v(4)))),
            }],
            stack_probe: false,
            span: silex_diag::Span::dummy(),
        }
    }

    fn program(triple: &'static str, functions: Vec<IrFunction>) -> IrProgram {
        IrProgram {
            target_layout: silex_ast::TargetLayout::from_triple(Some(triple)).unwrap(),
            source_triple: triple,
            functions,
            rodata: vec![],
            module_path: vec![],
            source_file: None,
        }
    }

    #[test]
    fn measured_chain_keeps_larger_ir_frame() {
        let mut caller = make(IrInst::Call(1, vec![]));
        caller.name = "caller".into();
        let ir = program(
            "riscv32imac-unknown-none-elf",
            vec![caller, make(IrInst::Const(1))],
        );
        let sizes = BTreeMap::from([("caller".into(), 1024), ("f".into(), 1)]);
        let total = 1024 + frame(&ir.functions[1], 4).unwrap();
        let check =
            |limit| verify_measured_stack_budget(&ir, Some(limit), &sizes, &mut DiagBag::new());
        assert!(check(total).is_some());
        assert!(check(total - 1).is_none());
    }

    #[test]
    fn measured_caller_keeps_separate_helper_space() {
        let ir = program(
            "thumbv7em-none-eabihf",
            vec![make(IrInst::CtEq(v(0), v(1)))],
        );
        let check = |helper, limit| {
            let sizes = BTreeMap::from([("f".into(), 3840), ("__silex_ct_eq_u64".into(), helper)]);
            verify_measured_stack_budget(&ir, Some(limit), &sizes, &mut DiagBag::new())
        };
        assert!(check(32, 4096).is_some());
        assert!(check(32, 4095).is_none());
        assert!(check(272, 4096).is_none());
    }

    #[test]
    fn measured_realignment_padding() {
        for (triple, padding) in [
            ("thumbv7em-none-eabihf", 56),
            ("riscv32imac-unknown-none-elf", 48),
        ] {
            let mut f = make(IrInst::Const(1));
            f.locals.push(crate::Slot {
                shared: false,
                ptr: v(5),
                size: 64,
                align: 64,
                arena: false,
            });
            let ir = program(triple, vec![f]);
            let check = |size, limit| {
                verify_measured_stack_budget(
                    &ir,
                    Some(limit),
                    &BTreeMap::from([("f".into(), size)]),
                    &mut DiagBag::new(),
                )
            };
            assert!(check(1024, 1024 + padding).is_some());
            assert!(check(1024, 1023 + padding).is_none());
            assert!(check(u64::MAX, u64::MAX).is_none());
        }
    }

    #[test]
    fn loop_keeps_values_live_across_back_edges() {
        let mut f = make(IrInst::Const(1));
        let inst = |id, kind| Instruction {
            span: silex_diag::Span::dummy(),
            kind,
            outputs: vec![v(id)],
        };
        f.blocks[0].term = Some(IrTerminator::Jump((1, vec![v(0)])));
        f.blocks.push(IrBlock {
            params: vec![v(5)],
            insts: vec![inst(6, IrInst::Binary("add", v(4), v(5)))],
            term: Some(IrTerminator::Branch(v(6), (2, vec![]), (3, vec![v(6)]))),
            ..Default::default()
        });
        f.blocks.push(IrBlock {
            insts: vec![
                inst(7, IrInst::Const(1)),
                inst(8, IrInst::Binary("add", v(6), v(7))),
            ],
            term: Some(IrTerminator::Jump((1, vec![v(8)]))),
            ..Default::default()
        });
        f.blocks.push(IrBlock {
            params: vec![v(9)],
            term: Some(IrTerminator::Return(Some(v(9)))),
            ..Default::default()
        });
        // v4 must survive the second add for the next iteration (v4, v6, v7, v8).
        assert_eq!(peak_ssa(&f, 4), Some(16));
        assert_eq!(peak_ssa(&f, 8), Some(32));
    }

    #[test]
    fn wasi_preopen_reserves_aligned_name_and_prestat() {
        let open = |root| {
            frame(
                &make(IrInst::WasiPathOpenRo(v(0), v(1), v(2), v(3), root)),
                4,
            )
            .unwrap()
        };
        assert_eq!(
            open(format!("/{}", "a".repeat(255))) - open("/".into()),
            272
        );
    }

    #[test]
    fn wasi_stream_reserves_stack_slots_and_helper_frame() {
        let clock = frame(&make(IrInst::WasiClockTimeGet(v(0), v(1))), 4).unwrap();
        let read = frame(&make(IrInst::WasiFdRead(v(0), v(1), v(2), v(3))), 4).unwrap();
        let write = frame(&make(IrInst::WasiFdWrite(v(0), v(1), v(2), v(3))), 4).unwrap();
        assert_eq!(read, clock + 16);
        assert_eq!(write, clock + 16);
    }
}
