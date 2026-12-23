//! Estimate IR storage before optimization. Final machine stack sizing, including
//! runtime helpers and interrupts, remains the integrator's responsibility.
use crate::{IrFunction, IrInst, IrProgram, Linkage};
use silex_diag::{DiagBag, Diagnostic, ErrorCode};

// Reserve one 256-byte helper frame (32 eight-byte slots). Helpers called
// from the same function run sequentially. Check the linked runtime separately.
const HELPER_BYTES: u64 = 256;

fn call(i: &IrInst) -> Option<(usize, usize)> {
    if let IrInst::Call(to, args) = i {
        Some((*to, args.len()))
    } else {
        None
    }
}
fn frame(f: &IrFunction, word: u64) -> Option<u64> {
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
    let mut helper = false;
    let mut stream_slots = false;
    let mut preopen = 0;
    for block in &f.blocks {
        for v in block
            .params
            .iter()
            .chain(block.insts.iter().flat_map(|i| &i.outputs))
        {
            base = base.checked_add(u64::from(v.ty.bytes()).checked_next_multiple_of(word)?)?;
        }
        // Sequential checks share the largest frame. The name follows the
        // eight-byte, four-aligned prestat in a single aligned allocation.
        for inst in &block.insts {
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
            IrInst::WasiClockTimeGet(..)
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
            | IrInst::VolatileZeroize { .. }
            | IrInst::CtEq(..)
            | IrInst::CtEqBytes(..)
            | IrInst::CtSelect(..)
            // Cranelift uses opaque calls for volatile transfers and fences.
            | IrInst::MmioRead(..)
            | IrInst::MmioWrite(..)
            | IrInst::MmioFence
            | IrInst::DmaCopyFrom { .. }
            | IrInst::DmaCopyTo { .. } => true,
            IrInst::Binary("udiv" | "sdiv" | "urem" | "srem", a, _) => {
                word == 4 && a.ty == crate::I64
            }
            IrInst::GpuThreadIdX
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
            | IrInst::Call(..)
            | IrInst::DeclassifyBarrier { .. }
            | IrInst::BoundsCheck { .. }
            | IrInst::TrapIf { .. } => false,
        });
    }
    if stream_slots {
        base = base.checked_add(16)?.checked_add(preopen)?;
    }
    if helper {
        base = base.checked_add(HELPER_BYTES)?;
    }
    // Channel slots include the counters, alignment padding and all elements.
    f.locals
        .iter()
        .try_fold(base, |total, slot| {
            let align = slot.align.max(word);
            // Allow the full leading gap even for over-aligned slots.
            total
                .checked_add(align.checked_sub(1)?)?
                .checked_add(slot.size)
        })?
        .checked_next_multiple_of(16)
}

/// Reject unknown external calls and cycles, including in disconnected code.
/// Process leaves first so deep user call graphs never recurse on the host.
pub fn verify_stack_budget(ir: &IrProgram, limit: Option<u64>, d: &mut DiagBag) -> Option<()> {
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
    let mut parents = vec![vec![]; fs.len()];
    let mut pending = vec![0usize; fs.len()];
    let mut ready = vec![];
    for (id, f) in fs.iter().enumerate() {
        if ir.target_layout.is_wasm() && f.linkage == Linkage::ExternC {
            return fail(id, "unknown external stack usage".into());
        }
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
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
        let Some(total) = frame(f, u64::from(ir.target_layout.pointer_bytes))
            .and_then(|n| n.checked_add(bytes[id]))
        else {
            return fail(id, "stack size overflow".into());
        };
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
