//! Conservative proofs on the final kernel CFG. Private storage is identified
//! by its allocation root, never by the space of a loaded scalar.
#![allow(clippy::many_single_char_names)] // Match the SSA operand names in the verifier.
use crate::{IrFunction, IrInst as I, IrProgram, IrTerminator as T, Linkage, Value};
use silex_diag::ErrorCode::{
    self, E0219_GPU_DATA_RACE as RACE, E0237_GPU_BARRIER_DIVERGENCE as DIVERGE,
    E0238_GPU_SHARED_BUDGET as BUDGET,
};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expr {
    C(u64),
    Tid,
    Bid,
    Dim,
    Base,
    Gid,
    Stride(bool, u64),
    Unknown,
}
use Expr::{Base, Bid, C, Dim, Gid, Stride, Tid, Unknown};
type Facts = Map<usize, Expr>;
fn facts(f: &IrFunction) -> Facts {
    let mut defs = Map::new();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        if let I::Store(v, p, 0) = i.kind {
            defs.entry(p.id)
                .and_modify(|s| *s = None)
                .or_insert(Some(v));
        }
    }
    let mut values = Facts::new();
    loop {
        let before = values.len();
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            let Some(out) = i.outputs.first() else {
                continue;
            };
            let get = |v: Value| values.get(&v.id).copied().unwrap_or(Unknown);
            let expr = match i.kind {
                I::Const(n) => C(n.cast_unsigned()),
                I::GpuThreadIdX => Tid,
                I::GpuBlockIdX => Bid,
                I::GpuBlockDimX => Dim,
                I::Load(p, 0)
                    if f.locals.iter().any(|l| {
                        !l.shared && l.ptr == p && l.size == u64::from(out.ty.bytes())
                    }) =>
                {
                    defs.get(&p.id).copied().flatten().map_or(Unknown, get)
                }
                I::Checked(op, x, y) | I::Binary(op, x, y) if out.ty == crate::I64 => {
                    match (op, get(x), get(y)) {
                        ("umul", Bid, Dim) | ("umul", Dim, Bid) => Base,
                        ("uadd", Base, Tid) | ("uadd", Tid, Base) => Gid,
                        ("mul" | "umul", v, C(k)) | ("umul", C(k), v) => match v {
                            Tid | Gid => Stride(v == Gid, k),
                            Stride(g, s) => s.checked_mul(k).map_or(Unknown, |n| Stride(g, n)),
                            C(n) => n.checked_mul(k).map_or(Unknown, C),
                            _ => Unknown,
                        },
                        _ => Unknown,
                    }
                }
                _ => Unknown,
            };
            if expr != Unknown {
                values.insert(out.id, expr);
            }
        }
        if values.len() == before {
            return values;
        }
    }
}

type Nodes = Set<usize>;
fn reach(f: &IrFunction, start: usize, stop: &Nodes) -> Nodes {
    let mut result = Nodes::new();
    let mut todo = vec![start];
    while let Some(n) = todo.pop() {
        if !stop.contains(&n) && result.insert(n) {
            todo.extend(
                f.blocks[n]
                    .term
                    .as_ref()
                    .unwrap()
                    .edges()
                    .iter()
                    .map(|e| e.0),
            );
        }
    }
    result
}
// Least fixpoint: no assumption that a cycle eventually exits.
fn must_pass(f: &IrFunction) -> Vec<Nodes> {
    let mut sets: Vec<_> = (0..f.blocks.len()).map(|n| Nodes::from([n])).collect();
    loop {
        let mut changed = false;
        for (n, b) in f.blocks.iter().enumerate().rev() {
            let edges = b.term.as_ref().unwrap().edges();
            if let Some(first) = edges.first() {
                let mut add = sets[first.0].clone();
                for e in &edges[1..] {
                    add.retain(|x| sets[e.0].contains(x));
                }
                let old = sets[n].len();
                sets[n].extend(add);
                changed |= old != sets[n].len();
            }
        }
        if !changed {
            return sets;
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Guard {
    tid: Option<u64>,
    bid: Option<u64>,
}
impl Guard {
    fn both(self, g: Self) -> Self {
        Self {
            tid: self.tid.or(g.tid),
            bid: self.bid.or(g.bid),
        }
    }
    fn common(self, g: Self) -> Self {
        Self {
            tid: self.tid.filter(|_| self.tid == g.tid),
            bid: self.bid.filter(|_| self.bid == g.bid),
        }
    }
}
fn guards(f: &IrFunction, vals: &Facts) -> Vec<Option<Guard>> {
    let mut tests = Map::new();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        if let I::Compare("eq", x, y) = i.kind {
            let g = match (vals.get(&x.id), vals.get(&y.id)) {
                (Some(Tid), Some(C(c))) | (Some(C(c)), Some(Tid)) => Guard {
                    tid: Some(*c),
                    bid: None,
                },
                (Some(Bid), Some(C(c))) | (Some(C(c)), Some(Bid)) => Guard {
                    tid: None,
                    bid: Some(*c),
                },
                _ => continue,
            };
            tests.insert(i.outputs[0].id, g);
        }
    }
    // Short-circuit AND has a false edge carrying the first condition
    // and a single-predecessor RHS supplying the other incoming value.
    for b in &f.blocks {
        if let Some(T::Branch(c, (rhs, _), (join, args))) = &b.term
            && args.as_slice() == [*c]
            && let Some(T::Jump((dest, other))) = &f.blocks[*rhs].term
            && dest == join
            && other.len() == 1
            && [*rhs, *join].into_iter().zip([1, 2]).all(|(n, count)| {
                f.blocks
                    .iter()
                    .flat_map(|b| b.term.as_ref().unwrap().edges())
                    .filter(|e| e.0 == n)
                    .count()
                    == count
            })
            && let (Some(a), Some(d)) = (tests.get(&c.id), tests.get(&other[0].id))
        {
            tests.insert(f.blocks[*join].params[0].id, a.both(*d));
        }
    }
    let mut at = vec![None; f.blocks.len()];
    at[0] = Some(Guard::default());
    let mut todo = vec![0];
    while let Some(n) = todo.pop() {
        let term = f.blocks[n].term.as_ref().unwrap();
        for (k, (to, _)) in term.edges().into_iter().enumerate() {
            let mut g = at[n].unwrap();
            if k == 0
                && let T::Branch(c, ..) = term
                && let Some(test) = tests.get(&c.id)
            {
                g = g.both(*test);
            }
            let next = Some(at[*to].map_or(g, |old| old.common(g)));
            if next != at[*to] {
                at[*to] = next;
                todo.push(*to);
            }
        }
    }
    at
}

struct Access {
    root: usize,
    shared: bool,
    write: bool,
    guard: Guard,
    epoch: Set<(usize, usize)>,
    offset: Expr,
    width: u64,
}
fn safe(a: &Access, b: &Access) -> bool {
    if a.root != b.root || !(a.write || b.write) || a.shared && a.epoch.is_disjoint(&b.epoch) {
        return true;
    }
    let g = a.guard.common(b.guard);
    if g.tid.is_some() && (a.shared || g.bid.is_some()) {
        return true;
    }
    match (a.offset, b.offset) {
        (C(x), C(y)) => {
            x.checked_add(a.width).is_some_and(|end| end <= y)
                || y.checked_add(b.width).is_some_and(|end| end <= x)
        }
        (Stride(global, s), Stride(h, t)) => {
            // Both device ABIs use 32-bit block IDs and at most 1024
            // lanes. Bound the final byte, including the implicit scale
            // from element indices to byte offsets.
            let count = if global { (1u64 << 32) * 1024 } else { 1024 };
            global == h
                && global != a.shared
                && s == t
                && s >= a.width.max(b.width)
                && s.checked_mul(count).is_some()
        }
        _ => false,
    }
}

fn kernel(f: &IrFunction, block: u64) -> Result<(), ErrorCode> {
    let vals = facts(f);
    let get = |v: Value| vals.get(&v.id).copied().unwrap_or(Unknown);
    let addresses = f.kernel_addresses();
    let mut roots: Map<_, _> = f.locals.iter().map(|l| (l.ptr.id, l.ptr.id)).collect();
    roots.extend(
        f.params
            .iter()
            .filter(|v| addresses.contains_key(&v.id))
            .map(|v| (v.id, v.id)),
    );
    let mut offsets = Facts::new();
    loop {
        let n = roots.len();
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            if let I::Binary("add", x, y) = i.kind
                && let Some(&r) = roots.get(&x.id)
            {
                let id = i.outputs[0].id;
                roots.insert(id, r);
                offsets.insert(id, if r == x.id { get(y) } else { Unknown });
            }
        }
        if roots.len() == n {
            break;
        }
    }
    let shared: Nodes = f
        .locals
        .iter()
        .filter_map(|l| l.shared.then_some(l.ptr.id))
        .collect();
    let private =
        |p: Value| addresses.get(&p.id) == Some(&false) && !shared.contains(&roots[&p.id]);
    let live = reach(f, 0, &Nodes::new());
    let mut varying = Nodes::new();
    let mut slots = Nodes::new();
    let mut divergent = Nodes::new();
    let must = must_pass(f);
    let mut proved = Nodes::new();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        match i.kind {
            I::Checked(..) if matches!(get(i.outputs[0]), Base | Gid) => {
                proved.insert(i.outputs[1].id);
            }
            I::Compare("uge", x, y)
                if matches!((get(x),get(y)),(Tid,C(n)) if block<=n)
                    || matches!((get(x),get(y)),(C(a),C(b)) if a<b) =>
            {
                proved.insert(i.outputs[0].id);
            }
            _ => {}
        }
    }
    loop {
        let before = (varying.len(), slots.len(), divergent.len());
        for &n in &live {
            let b = &f.blocks[n];
            let control = divergent.contains(&n);
            for i in &b.insts {
                let tainted = control
                    || match i.kind {
                        I::GpuThreadIdX | I::GpuWarpShuffleXor(..) => true,
                        I::Load(p, _) => {
                            !private(p) || slots.contains(&roots[&p.id]) || varying.contains(&p.id)
                        }
                        _ => i.kind.inputs().iter().any(|v| varying.contains(&v.id)),
                    };
                if tainted {
                    varying.extend(i.outputs.iter().map(|v| v.id));
                    if let I::Store(_, p, _) = i.kind
                        && private(p)
                    {
                        slots.insert(roots[&p.id]);
                    }
                }
            }
            let term = b.term.as_ref().unwrap();
            if let T::Branch(c, (a, _), (d, _)) = term
                && varying.contains(&c.id)
            {
                let common = must[*a].intersection(&must[*d]).copied().collect();
                for start in [*a, *d] {
                    divergent.extend(reach(f, start, &common));
                }
                // A varying loop exit can prevent some lanes reaching any later sync.
                if reach(f, *a, &common).contains(&n) || reach(f, *d, &common).contains(&n) {
                    divergent.extend(reach(f, n, &Nodes::new()));
                }
            }
            for (to, args) in term.edges() {
                for (arg, param) in args.iter().zip(&f.blocks[*to].params) {
                    if control
                        || varying.contains(&arg.id)
                        || matches!(term,T::Branch(c,..) if varying.contains(&c.id))
                    {
                        varying.insert(param.id);
                    }
                }
            }
        }
        if before == (varying.len(), slots.len(), divergent.len()) {
            break;
        }
    }
    let mut trap_diverges = false;
    let sync = |i: &I| matches!(i, I::GpuBarrier | I::GpuWarpShuffleXor(..));
    for &n in &live {
        let b = &f.blocks[n];
        let control = divergent.contains(&n);
        if control && !shared.is_empty() && matches!(b.term, Some(T::Return(_) | T::Trap)) {
            return Err(DIVERGE);
        }
        for (k, i) in b.insts.iter().enumerate() {
            if control && sync(&i.kind) {
                return Err(DIVERGE);
            }
            if let I::GpuWarpShuffleXor(_, mask) = i.kind
                && (varying.contains(&mask.id) || !matches!(get(mask), C(0..32)))
            {
                return Err(DIVERGE);
            }
            if let I::TrapIf { cond, .. } = i.kind
                && !proved.contains(&cond.id)
                && (control || varying.contains(&cond.id))
                && (!shared.is_empty()
                    || b.insts[k + 1..].iter().any(|j| sync(&j.kind))
                    || b.term.as_ref().unwrap().edges().iter().any(|e| {
                        reach(f, e.0, &Nodes::new())
                            .iter()
                            .any(|&j| f.blocks[j].insts.iter().any(|v| sync(&v.kind)))
                    }))
            {
                trap_diverges = true;
            }
        }
    }
    let guards = guards(f, &vals);
    let mut epochs = vec![Set::new(); f.blocks.len()];
    epochs[0].insert((usize::MAX, 0));
    let mut todo = vec![0];
    while let Some(n) = todo.pop() {
        let b = &f.blocks[n];
        let mut e = epochs[n].clone();
        if let Some(k) = b
            .insts
            .iter()
            .rposition(|i| matches!(i.kind, I::GpuBarrier))
        {
            e = Set::from([(n, k)]);
        }
        for (to, _) in b.term.as_ref().unwrap().edges() {
            let before = epochs[*to].len();
            epochs[*to].extend(&e);
            if before != epochs[*to].len() {
                todo.push(*to);
            }
        }
    }
    let mut accesses = vec![];
    for &n in &live {
        let mut epoch = epochs[n].clone();
        for (k, i) in f.blocks[n].insts.iter().enumerate() {
            let (p, o, width, write) = match i.kind {
                I::GpuBarrier => {
                    epoch = Set::from([(n, k)]);
                    continue;
                }
                I::Load(p, o) => (p, o, i.outputs[0].ty.bytes(), false),
                I::Store(v, p, o) => (p, o, v.ty.bytes(), true),
                _ => continue,
            };
            if private(p) {
                continue;
            }
            let root = roots[&p.id];
            let offset = if o != 0 {
                Unknown
            } else {
                offsets.get(&p.id).copied().unwrap_or(C(0))
            };
            let a = Access {
                root,
                shared: shared.contains(&root),
                guard: guards[n].unwrap(),
                epoch: epoch.clone(),
                offset,
                width: u64::from(width),
                write,
            };
            if !safe(&a, &a) || accesses.iter().any(|b| !safe(&a, b)) {
                return Err(RACE);
            }
            accesses.push(a);
        }
    }
    if trap_diverges { Err(DIVERGE) } else { Ok(()) }
}

pub(super) fn check(ir: &IrProgram, limit: u64) -> Result<(), ErrorCode> {
    for (id, f) in ir
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.linkage == Linkage::GpuKernel)
    {
        if limit > 96 * 1024
            || f.locals
                .iter()
                .filter(|s| s.shared)
                .try_fold(limit, |left, slot| left.checked_sub(slot.size))
                .is_none()
        {
            return Err(BUDGET);
        }
        let shuffle = f
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.kind, I::GpuWarpShuffleXor(..)));
        let mut block = 0;
        for caller in &ir.functions {
            for i in caller.blocks.iter().flat_map(|b| &b.insts) {
                if let I::GpuLaunch {
                    kernel, block_x, ..
                } = i.kind
                    && kernel == id
                {
                    // Host calls can mutate a slot through an alias. Only
                    // direct SSA constants constrain launch dimensions.
                    let constants: Facts = caller
                        .blocks
                        .iter()
                        .flat_map(|b| &b.insts)
                        .filter_map(|i| match i.kind {
                            I::Const(n) => Some((i.outputs[0].id, C(n.cast_unsigned()))),
                            _ => None,
                        })
                        .collect();
                    let n = match constants.get(&block_x.id) {
                        Some(C(n)) => *n,
                        _ if shuffle => return Err(DIVERGE),
                        _ => 1024,
                    };
                    if shuffle && (n == 0 || n % 32 != 0) {
                        return Err(DIVERGE);
                    }
                    block = block.max(n);
                }
            }
        }
        kernel(f, if block == 0 { 1024 } else { block })?;
    }
    Ok(())
}
