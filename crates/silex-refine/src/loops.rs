//! Loop induction and joins over immutable snapshots.
use super::{
    Answer, BTreeMap, BTreeSet, Clauses, Diagnostic, E, ErrorCode, HirBlock, HirExpr, Id,
    LoopContext, Span, State, Ty, Value, Verifier, Writes, domain,
};

use super::{ContractTerm, LoopProof, LoopProofKind, solver::Measure};
use silex_typeck::refinement::BOOL;

impl<'a> Verifier<'a, '_> {
    fn invariant(&mut self, clauses: Clauses<'a>, code: ErrorCode, site: Span) {
        if self.state.dead {
            return;
        }
        for (term, span) in super::ranges::parts(clauses) {
            if matches!(term, ContractTerm::Forall { .. }) {
                let kind = if code == ErrorCode::E0705_LOOP_INVARIANT_ENTRY {
                    "invariant_entry"
                } else {
                    "invariant_preservation"
                };
                self.range_clause(term, &[], kind, Some((site, code)));
                continue;
            }
            let goal = self.contract(term, &[], &[], None);
            match self.solver.contract_query(&self.state.facts, goal) {
                Ok(Answer::Proven) => (),
                Err(e) => self.report(Err(e), site, span, None),
                Ok(answer) => {
                    let message = if code == ErrorCode::E0705_LOOP_INVARIANT_ENTRY {
                        "loop invariant may fail on entry"
                    } else {
                        "loop invariant may fail on the next iteration"
                    };
                    let mut d = Diagnostic::error(code, site, message)
                        .with_label(span, "required loop invariant");
                    if let Answer::Model(m) = answer {
                        d.obligation.counterexample = Some(m);
                    }
                    self.d.push(d);
                }
            }
        }
    }
    pub(super) fn fact(&mut self, op: &'static str, a: Id, b: Id) {
        self.state.facts.push((self.solver.test(op, a, b), true));
    }
    pub(super) fn measure(&mut self, t: &ContractTerm, args: &[Value]) -> Measure {
        let value = self.contract(t, args, &[], None);
        let endpoints = if let ContractTerm::Binary(silex_ast::BinOp::Sub, a, b, _) = t {
            Some((
                self.contract(a, args, &[], None),
                self.contract(b, args, &[], None),
            ))
        } else {
            None
        };
        Measure { value, endpoints }
    }
    pub(super) fn descent_error(&mut self, site: Span, clause: Span) {
        self.d.push(
            Diagnostic::error(
                ErrorCode::E0707_DECREASES_DESCENT,
                site,
                "cannot prove strict descent without unsigned wraparound",
            )
            .with_label(clause, "required decreases measure"),
        );
    }
    pub(super) fn preserve(&mut self, span: Span) {
        let Some(cx) = self.loops.last() else { return };
        let clauses = cx.invariants;
        let decreases = cx.decreases;
        if (clauses.is_empty() && decreases.is_none()) || self.state.dead {
            return;
        }
        if let Some((i, lo, hi)) = cx.limits {
            let one = self.solver.lit(1);
            let width = domain(&self.f.locals[i.0 as usize].ty.ty, self.p.target_layout);
            let next = self.solver.op("+", self.local(i).id, one, width);
            self.state.locals[i.0 as usize] = next.into();
            // The immutable counter was strictly below its frozen limit.
            self.fact("<=", lo, next);
            self.fact("<=", next, hi);
        }
        self.invariant(clauses, ErrorCode::E0706_LOOP_INVARIANT_PRESERVATION, span);
        if let Some((term, clause, head)) = decreases {
            let post = self.measure(term, &[]);
            match self.solver.descent(&self.state.facts, head, post) {
                Ok(true) => (),
                Ok(false) => self.descent_error(span, clause),
                Err(e) => self.report(Err(e), span, clause, None),
            }
        }
    }
    pub(super) fn verify_loop(&mut self, e: &'a HirExpr, body: &'a HirBlock) -> Id {
        let mut writes = Writes::default();
        writes.block(body);
        let mut exits = vec![];
        let mut limits = None;
        let mut condition = None;
        let mut measure = None;
        let invariants: Clauses = match &e.kind {
            E::While {
                cond,
                invariants,
                decreases,
                ..
            } => {
                measure = decreases.as_ref();
                if invariants.is_empty() && decreases.is_none() {
                    writes.expr(cond);
                }
                condition = Some(cond);
                invariants
            }
            E::ForRange {
                binding,
                start,
                end,
                invariants,
                ..
            } => {
                let lo = self.expr(start);
                let hi = self.expr(end);
                limits = Some((*binding, lo, hi));
                writes.ids.insert(*binding);
                invariants
            }
            _ => &[],
        };
        if self.state.dead {
            return self.solver.lit(0);
        }
        let entry = self.state.clone();
        if let Some((i, lo, hi)) = limits {
            self.state.locals[i.0 as usize] = lo.into();
            self.fact("<=", lo, hi);
        }
        self.invariant(invariants, ErrorCode::E0705_LOOP_INVARIANT_ENTRY, e.span);
        self.state = entry.clone();
        for id in writes.contents {
            self.invalidate(id, None);
        }
        for id in writes.ids {
            self.havoc(id);
        }
        let base = if let Some((i, lo, hi)) = limits {
            let head = self.state.clone();
            self.state = entry.clone();
            self.solver.begin_join();
            // At equality the checked entry invariant already holds at hi.
            // Include that case in the abstract normal exit for range proofs.
            let quantified = super::ranges::parts(invariants)
                .iter()
                .any(|(t, _)| matches!(t, ContractTerm::Forall { .. }));
            self.fact(if quantified { ">" } else { ">=" }, lo, hi);
            exits.push(self.state.clone());
            self.state = head.clone();
            self.fact(if quantified { "<=" } else { "<" }, lo, hi);
            self.solver.end_join();
            self.state.locals[i.0 as usize] = hi.into();
            self.clauses(invariants, &[], &[], None, None);
            exits.push(self.state.clone());
            self.state = head;
            let x = self.local(i).id;
            self.fact("<=", lo, x);
            self.fact("<", x, hi);
            self.clauses(invariants, &[], &[], None, None);
            entry
        } else {
            self.clauses(invariants, &[], &[], None, None);
            let head = self.state.clone();
            if let Some(cond) = condition {
                let c = self.expr(cond);
                let mut normal = self.state.clone();
                if !self.opaque.contains(&c) {
                    normal.facts.push((c, false));
                }
                exits.push(normal);
                if !self.opaque.contains(&c) {
                    self.state.facts.push((c, true));
                }
            }
            head
        };
        // Snapshot immutable solver IDs only after havoc, invariants and guard.
        let decreases = measure.map(|(term, span)| {
            let head = self.measure(term, &[]);
            if let Some((hi, lo)) = head.endpoints {
                let goal = self.solver.test("<=", lo, hi);
                match self.solver.contract_query(&self.state.facts, goal) {
                    Ok(Answer::Proven) => (),
                    Ok(_) => self.descent_error(e.span, *span),
                    Err(err) => self.report(Err(err), e.span, *span, None),
                }
            }
            (term, *span, head)
        });
        // Proofs are published only if the entire verification succeeds.
        if let Some(kind) = limits
            .map(|_| LoopProofKind::BoundedRange)
            .or_else(|| decreases.map(|_| LoopProofKind::DescentProven))
        {
            self.proofs
                .loops
                .entry(self.f.id)
                .or_default()
                .push(LoopProof { span: e.span, kind });
        }
        // Header transfers still target the enclosing loop.
        self.loops.push(LoopContext {
            decreases,
            invariants,
            limits,
            breaks: vec![],
        });
        self.block(body);
        self.preserve(body.span);
        exits.extend(self.loops.pop().unwrap().breaks);
        if let Some((i, _, _)) = limits {
            for state in &mut exits {
                state.locals[i.0 as usize] = base.locals[i.0 as usize].clone();
            }
        }
        self.join_paths(base, exits);
        self.solver.lit(0)
    }

    // One fresh selector per edge, shared by every changed local and field.
    // A candidate over joined values must prove on every edge after replacing
    // each choice with its value on that edge. A timeout discards the candidate.
    pub(super) fn join_paths(&mut self, base: State, mut paths: Vec<State>) {
        paths.retain(|p| !p.dead);
        if paths.len() <= 1 {
            self.state = if let Some(mut path) = paths.pop() {
                path.bound = base.bound;
                path
            } else {
                State { dead: true, ..base }
            };
            return;
        }
        let changed: Vec<_> = base
            .bound
            .iter()
            .copied()
            .filter(|id| {
                let j = id.0 as usize;
                paths.iter().any(|p| p.locals[j].id != base.locals[j].id)
            })
            .collect();
        self.solver.begin_join();
        if self.solver.can_join() {
            self.merge_paths(&base, paths);
        }
        self.solver.end_join();
        if !self.solver.can_join() {
            // Discard even partially pruned paths. Keep all possible exits.
            self.state = base;
            self.invalidate(None, None);
            for id in changed {
                self.havoc(id);
            }
        }
    }

    fn merge_paths(&mut self, base: &State, mut paths: Vec<State>) {
        let impossible = self.solver.lit(0);
        paths.retain(|p| !self.solver.join_proves(&p.facts, impossible, true));
        let Some(mut out) = paths.pop() else {
            self.state = base.clone();
            self.state.dead = true;
            return;
        };
        let mut merged = BTreeSet::new();
        while let Some(left) = paths.pop() {
            if !self.solver.can_join() {
                return;
            }
            out.mem.intersect(&left.mem);
            let mut maps = [BTreeMap::new(), BTreeMap::new()];
            let mut reverse = [BTreeMap::new(), BTreeMap::new()];
            let mut guard = None;
            for id in &base.bound {
                let j = id.0 as usize;
                if left.locals[j].id != out.locals[j].id {
                    merged.insert(*id);
                    let c = *guard.get_or_insert_with(|| self.solver.var("edge".into(), BOOL));
                    out.locals[j] = self.merge_value(
                        c,
                        &self.f.locals[j].ty.ty,
                        [&left.locals[j], &out.locals[j]],
                        &mut maps,
                        &mut reverse,
                    );
                }
            }
            let edges = [&left.facts, &out.facts];
            let sets = edges.map(|facts| facts.iter().copied().collect::<BTreeSet<_>>());
            if let Some(c) = guard
                && self.loops.iter().any(|cx| cx.decreases.is_some())
            {
                self.solver.record_guard(c, &sets);
            }
            let mut common = Vec::new();
            let mut candidates = BTreeSet::new();
            for (k, facts) in edges.iter().enumerate() {
                for &(v, t) in *facts {
                    if k == 0 && sets[1].contains(&(v, t)) {
                        common.push((v, t));
                    }
                    if let Some(x) = self.solver.substitute(v, &mut maps[k])
                        && (x != v || !sets[1 - k].contains(&(v, t)))
                    {
                        candidates.insert((x, t));
                    }
                }
            }
            for (v, t) in candidates {
                if (0..2).all(|k| {
                    self.solver.substitute(v, &mut reverse[k]).is_some_and(|x| {
                        sets[k].contains(&(x, t)) || self.solver.join_proves(edges[k], x, t)
                    })
                }) {
                    common.push((v, t));
                }
            }
            out.facts = common;
        }
        out.bound.clone_from(&base.bound);
        self.state = out;
        for id in merged {
            self.assume(
                self.f.locals[id.0 as usize].refinement.as_ref(),
                self.local(id).id,
            );
        }
    }
    fn merge_value(
        &mut self,
        c: Id,
        ty: &Ty,
        values: [&Value; 2],
        maps: &mut [BTreeMap<Id, Id>; 2],
        reverse: &mut [BTreeMap<Id, Id>; 2],
    ) -> Value {
        let [a, b] = values;
        if a.id == b.id {
            return a.clone();
        }
        let dom = domain(ty, self.p.target_layout);
        let joined = if self.solver.has_shift(a.id) || self.solver.has_shift(b.id) {
            self.solver.var("joined".into(), dom)
        } else {
            self.solver.choose(c, a.id, b.id, dom)
        };
        for k in 0..2 {
            // Literals are interned across types. They cannot identify a
            // particular binding (notably boolean false and integer zero).
            if !self.solver.is_literal(values[k].id) {
                maps[k].insert(values[k].id, joined);
            }
            reverse[k].insert(joined, values[k].id);
        }
        let Ty::Struct { id, args } = ty else {
            return joined.into();
        };
        let mut fields = BTreeMap::new();
        for j in self
            .tracked
            .range((*id, 0)..=(*id, usize::MAX))
            .map(|x| x.1)
            .collect::<Vec<_>>()
        {
            let field = self.p.structs[id.0 as usize].fields[j]
                .ty
                .ty
                .substitute(args);
            if !self.solver.can_join() {
                break;
            }
            let left = self.project(a, *id, j, &field);
            if !self.solver.can_join() {
                break;
            }
            let right = self.project(b, *id, j, &field);
            fields.insert(
                j,
                self.merge_value(c, &field, [&left, &right], maps, reverse),
            );
        }
        Value::record(joined, fields)
    }
}
