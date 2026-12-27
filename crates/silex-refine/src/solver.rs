//! Finite-domain solver. Nodes are immutable snapshots in topological order.
//! Intervals over-approximate sets of machine values. A wrapping range loses
//! precision, never values. Subdivision eventually reaches exact bitvectors.
use silex_diag::CounterexampleBinding;

use std::collections::{BTreeMap, BTreeSet};
pub type Id = usize;
use silex_typeck::refinement::{BOOL, Range, exact};
pub use silex_typeck::refinement::{WORD, domain};
fn range(op: &str, (low, high): Range, (rhs_min, rhs_max): Range, width: Range) -> Range {
    if low == high && rhs_min == rhs_max {
        return exact(op, low, rhs_min, width).map_or(width, |x| (x, x));
    }
    let r = match op {
        "+" => match (low.checked_add(rhs_min), high.checked_add(rhs_max)) {
            (Some(l), Some(h)) => (l, h),
            _ => return width,
        },
        "-" => match (low.checked_sub(rhs_max), high.checked_sub(rhs_min)) {
            (Some(l), Some(h)) => (l, h),
            _ => return width,
        },
        "cast" => (low, high),
        "*" if rhs_min == rhs_max => {
            let (Some(x), Some(y)) = (low.checked_mul(rhs_min), high.checked_mul(rhs_min)) else {
                return width;
            };
            (x.min(y), x.max(y))
        }
        "/" if rhs_min == rhs_max && rhs_min != 0 => (
            (low / rhs_min).min(high / rhs_min),
            (low / rhs_min).max(high / rhs_min),
        ),
        "%" if rhs_min == rhs_max && rhs_min != 0 => (
            if low < 0 { 1 - rhs_min.abs() } else { 0 },
            rhs_min.abs() - 1,
        ),
        "&" if rhs_min >= 0 => (0, rhs_max),
        "&" if low >= 0 => (0, high),
        ">>" if rhs_min == rhs_max
            && (0..i128::from((width.1 - width.0).count_ones())).contains(&rhs_min) =>
        {
            (low >> rhs_min, high >> rhs_min)
        }
        "<" if high < rhs_min => (1, 1),
        "<" if low >= rhs_max => (0, 0),
        "<=" if high <= rhs_min => (1, 1),
        "<=" if low > rhs_max => (0, 0),
        "==" if high < rhs_min || rhs_max < low => (0, 0),
        "!=" if high < rhs_min || rhs_max < low => (1, 1),
        "&&" => (low.min(rhs_min), high.min(rhs_max)),
        "||" => (low.max(rhs_min), high.max(rhs_max)),
        _ => width,
    };
    if r.0 < width.0 || r.1 > width.1 {
        width
    } else {
        r
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Node {
    Choice(Id, Id, Id),
    Var(usize),
    Lit(i128),
    Op(&'static str, Id, Id),
}
#[derive(Clone, Copy)]
pub struct Timeout;
pub type Checked<T> = Result<T, Timeout>;
#[derive(Clone, Copy)]
pub(super) struct Measure {
    pub value: Id,
    pub endpoints: Option<(Id, Id)>,
}

fn strict_increment(a: Range, k: Range, max: i128) -> bool {
    a.0 >= 0 && k.0 >= 1 && a.1 <= max - k.1
}
fn strict_decrement(a: Range, k: Range) -> bool {
    k.0 >= 1 && k.1 <= a.0
}
// Both endpoints must stay ordered. At least one moves strictly inward.
fn inward_step<T: Copy>(
    head: (T, T),
    post: (T, T),
    mut prove: impl FnMut(&'static str, T, T) -> Checked<bool>,
) -> Checked<bool> {
    let (hi0, lo0) = head;
    let (hi1, lo1) = post;
    Ok(prove("<=", lo1, hi1)?
        && ((prove("<", lo0, lo1)? && prove("<=", hi1, hi0)?)
            || (prove("<", hi1, hi0)? && prove("<=", lo0, lo1)?)))
}
pub struct Solver {
    nodes: Vec<(Node, Range)>,
    has_shift: Vec<bool>,
    join_depth: usize,
    edge_guards: BTreeMap<Id, (Id, bool)>,
    names: Vec<String>,
    index: BTreeMap<(Node, Range), Id>,
    steps: usize,
    contract_steps: usize,
    join_steps: usize,
    witness_steps: usize,
    vacuity_steps: usize,
    window_steps: usize,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum WindowProof {
    Endpoints,
    Scaled { base: bool, offset: bool },
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Vacuity {
    ProvedContradiction,
    Satisfiable,
    UnknownOrTimeout,
}
pub enum Answer {
    Proven,
    Unknown,
    Model(Vec<CounterexampleBinding>),
    InvalidShift(Vec<CounterexampleBinding>),
}
impl Solver {
    pub fn new(steps: usize) -> Self {
        Self {
            nodes: vec![(Node::Lit(0), (0, 0))],
            has_shift: vec![false],
            join_depth: 0,
            edge_guards: BTreeMap::new(),
            names: vec![],
            index: BTreeMap::new(),
            steps,
            contract_steps: steps,
            join_steps: steps,
            witness_steps: steps,
            vacuity_steps: steps,
            window_steps: steps,
        }
    }
    pub(super) fn check_contract_budget(&self) -> Checked<()> {
        (self.contract_steps != 0).then_some(()).ok_or(Timeout)
    }
    pub fn contract_query(&mut self, facts: &[(Id, bool)], goal: Id) -> Checked<Answer> {
        std::mem::swap(&mut self.steps, &mut self.contract_steps);
        let answer = self.query(facts, goal, true);
        std::mem::swap(&mut self.steps, &mut self.contract_steps);
        answer
    }
    pub(super) fn vacuity(&mut self, facts: &[(Id, bool)]) -> Vacuity {
        // solve only reads the DAG. Do not intern false: that would charge
        // contract fuel and change node IDs and later table costs.
        let goal = self.nodes.len();
        self.nodes.push((Node::Lit(0), (0, 0)));
        std::mem::swap(&mut self.steps, &mut self.vacuity_steps);
        let answer = self.solve(facts, goal, true);
        std::mem::swap(&mut self.steps, &mut self.vacuity_steps);
        self.nodes.pop();
        match answer {
            Ok(Answer::Proven) => Vacuity::ProvedContradiction,
            Ok(Answer::Model(_)) => Vacuity::Satisfiable,
            _ => Vacuity::UnknownOrTimeout,
        }
    }

    // A counterexample to false witnesses a feasible path. Keep this optional
    // inspection query from consuming the budget for later proof obligations.
    pub(super) fn has_path_witness(&mut self, facts: &[(Id, bool)]) -> bool {
        let goal = self.lit(0);
        std::mem::swap(&mut self.steps, &mut self.witness_steps);
        let answer = self.solve(facts, goal, true);
        std::mem::swap(&mut self.steps, &mut self.witness_steps);
        matches!(answer, Ok(Answer::Model(_)))
    }

    pub(super) fn descent(
        &mut self,
        facts: &[(Id, bool)],
        head: Measure,
        post: Measure,
    ) -> Checked<bool> {
        std::mem::swap(&mut self.steps, &mut self.contract_steps);
        let result = self.prove_descent(facts, head, post);
        std::mem::swap(&mut self.steps, &mut self.contract_steps);
        result
    }
    fn relation(&mut self, facts: &[(Id, bool)], op: &'static str, a: Id, b: Id) -> Checked<bool> {
        let goal = self.test(op, a, b);
        Ok(matches!(self.query(facts, goal, false)?, Answer::Proven))
    }
    // Split joined endpoints together when they share an edge selector.
    // Independent selectors give a conservative Cartesian product.
    fn prove_descent(
        &mut self,
        facts: &[(Id, bool)],
        head: Measure,
        post: Measure,
    ) -> Checked<bool> {
        if let Some((h, l)) = head.endpoints
            && !self.relation(facts, "<=", l, h)?
        {
            return Ok(false);
        }
        let (hi, lo) = post.endpoints.unwrap_or((post.value, post.value));
        let mut active = facts.to_vec();
        let mut work = vec![(hi, lo, active.len(), None)];
        while let Some((hi, lo, depth, edge)) = work.pop() {
            self.tick()?;
            active.truncate(depth);
            if let Some((c, truth)) = edge {
                let (guard, positive) = self.edge_guards.get(&c).copied().unwrap_or((c, true));
                active.push((guard, truth == positive));
            }
            let (selector, left, right) = match (self.nodes[hi].0, self.nodes[lo].0) {
                (Node::Choice(first, a, b), Node::Choice(second, x, y)) if first == second => {
                    (first, (a, x), (b, y))
                }
                (Node::Choice(c, a, b), _) => (c, (a, lo), (b, lo)),
                (_, Node::Choice(c, a, b)) => (c, (hi, a), (hi, b)),
                _ => {
                    let proven = if let Some((h, l)) = head.endpoints {
                        self.subtraction_descent(&active, h, l, hi, lo)?
                    } else {
                        self.relation(&active, "<", hi, head.value)?
                    };
                    if !proven {
                        return Ok(false);
                    }
                    continue;
                }
            };
            for ((x, y), truth) in [(left, true), (right, false)] {
                work.push((x, y, active.len(), Some((selector, truth))));
            }
        }
        self.tick()?;
        Ok(true)
    }
    // A fresh join selector may stand for a condition only if the incoming
    // paths contain opposite facts about the same immutable expression.
    pub(super) fn record_guard(&mut self, selector: Id, edges: &[BTreeSet<(Id, bool)>; 2]) {
        for &(id, truth) in &edges[0] {
            if self.tick().is_err() {
                break;
            }
            if edges[1].contains(&(id, !truth)) {
                self.edge_guards.insert(selector, (id, truth));
                break;
            }
        }
    }
    // Head order is checked before splitting the child endpoints.
    fn subtraction_descent(
        &mut self,
        facts: &[(Id, bool)],
        entry_hi: Id,
        entry_lo: Id,
        hi: Id,
        lo: Id,
    ) -> Checked<bool> {
        // For entry_lo < entry_hi, floor((entry_hi-entry_lo)/2) is in [0,entry_hi-entry_lo). Thus mid is in
        // [entry_lo,entry_hi), and mid+1 is in (entry_lo,entry_hi], without either addition wrapping.
        let width = self.nodes[entry_hi].1;
        if matches!(width,(0,max) if max>1) && self.nodes[entry_lo].1 == width {
            let one = self.lit(1);
            let mid = match self.nodes[lo] {
                (Node::Op("+", midpoint, amount), domain)
                    if hi == entry_hi && amount == one && domain == width =>
                {
                    Some(midpoint)
                }
                _ if lo == entry_lo => Some(hi),
                _ => None,
            };
            if let Some(midpoint) = mid
                && let (Node::Op("+", base, half), domain) = self.nodes[midpoint]
                && base == entry_lo
                && domain == width
                && let (Node::Op("/", diff, amount), domain) = self.nodes[half]
                && self.nodes[amount].0 == Node::Lit(2)
                && domain == width
                && self.nodes[diff] == (Node::Op("-", entry_hi, entry_lo), width)
            {
                return self.relation(facts, "<", entry_lo, entry_hi);
            }
        }
        inward_step((entry_hi, entry_lo), (hi, lo), |op, a, b| {
            self.relation(facts, op, a, b)
        })
    }
    pub fn can_join(&self) -> bool {
        (self.steps != 0 || self.contract_steps != 0) && self.join_steps != 0
    }
    pub fn begin_join(&mut self) {
        // Re-assuming a compound refinement can itself join short-circuit paths.
        self.join_depth += 1;
    }
    pub fn end_join(&mut self) {
        self.join_depth -= 1;
    }
    // No proof can rely on a placeholder from an exhausted shared budget.
    pub fn join_proves(&mut self, facts: &[(Id, bool)], goal: Id, truth: bool) -> bool {
        if !self.can_join() || goal == 0 {
            return false;
        }
        debug_assert!(self.join_depth != 0);
        let goal = if truth {
            goal
        } else {
            let z = self.lit(0);
            self.test("==", goal, z)
        };
        let proved = matches!(self.query(facts, goal, false), Ok(Answer::Proven));
        proved && self.can_join()
    }
    // Rewrite immutable DAGs iteratively, without recursing on program depth.
    pub fn substitute(&mut self, root: Id, map: &mut BTreeMap<Id, Id>) -> Option<Id> {
        let mut stack = vec![root];
        while let Some(i) = stack.pop() {
            if map.contains_key(&i) {
                continue;
            }
            self.join_steps = self.join_steps.checked_sub(1)?;
            let (node, d) = self.nodes[i];
            let value = if let Node::Op(op, x, y) = node {
                if let (Some(&a), Some(&b)) = (map.get(&x), map.get(&y)) {
                    self.op(op, a, b, d)
                } else {
                    stack.extend([i, x, y]);
                    continue;
                }
            } else {
                i
            };
            map.insert(i, value);
        }
        Some(map[&root])
    }
    fn tick(&mut self) -> Checked<()> {
        // Scheduling delays must never change proofs or emitted bounds checks.
        let fuel = if self.join_depth != 0 {
            &mut self.join_steps
        } else {
            &mut self.steps
        };
        *fuel = fuel.checked_sub(1).ok_or(Timeout)?;
        Ok(())
    }
    fn charge_table(&mut self) -> Checked<()> {
        for _ in 0..self.nodes.len() {
            self.tick()?;
        }
        Ok(())
    }
    fn intern(&mut self, n: Node, d: Range) -> Id {
        // A placeholder must never become a child of a real expression.
        if matches!(
            n,
            Node::Op(_, 0, _)
                | Node::Op(_, _, 0)
                | Node::Choice(0, _, _)
                | Node::Choice(_, 0, _)
                | Node::Choice(_, _, 0)
        ) {
            return 0;
        }
        if let Some(&id) = self.index.get(&(n, d)) {
            return id;
        }
        // A failed join is discarded before any of its values escape.
        if self.tick().is_err() && (self.join_depth != 0 || self.contract_steps == 0) {
            return 0;
        }
        if self.join_depth == 0 {
            self.contract_steps = self.contract_steps.saturating_sub(1);
        }
        self.has_shift.push(match n {
            Node::Op(op, x, y) => {
                matches!(op, "<<" | ">>") || self.has_shift[x] || self.has_shift[y]
            }
            Node::Choice(guard, left, right) => {
                self.has_shift[guard] || self.has_shift[left] || self.has_shift[right]
            }
            _ => false,
        });
        let id = self.nodes.len();
        self.nodes.push((n, d));
        self.index.insert((n, d), id);
        id
    }
    pub fn is_literal(&self, id: Id) -> bool {
        id != 0 && matches!(self.nodes[id].0, Node::Lit(_))
    }
    pub fn has_shift(&self, id: Id) -> bool {
        self.has_shift[id]
    }
    pub fn choose(&mut self, c: Id, x: Id, y: Id, d: Range) -> Id {
        self.intern(Node::Choice(c, x, y), d)
    }
    pub fn value(&self, i: Id) -> Option<String> {
        if i == 0 {
            return None;
        }
        let mut values: Vec<Option<i128>> = vec![];
        for &(node, d) in &self.nodes[..=i] {
            let v = match node {
                Node::Var(_) => None,
                Node::Lit(k) => Some(k),
                Node::Choice(c, x, y) => values[c].and_then(|t| values[if t == 1 { x } else { y }]),
                Node::Op(op, x, y) => values[x]
                    .zip(values[y])
                    .and_then(|(a, b)| exact(op, a, b, d)),
            };
            values.push(v);
        }
        values[i].map(|x| x.to_string())
    }
    pub fn var(&mut self, name: String, d: Range) -> Id {
        let n = self.names.len();
        let id = self.intern(Node::Var(n), d);
        if id != 0 {
            self.names.push(name);
        }
        id
    }
    pub fn lit(&mut self, x: i128) -> Id {
        self.intern(Node::Lit(x), (x, x))
    }
    pub fn op(&mut self, op: &'static str, x: Id, y: Id, d: Range) -> Id {
        match op {
            ">" => self.op("<", y, x, d),
            ">=" => self.op("<=", y, x, d),
            _ => self.intern(Node::Op(op, x, y), d),
        }
    }
    pub fn test(&mut self, op: &'static str, x: Id, y: Id) -> Id {
        self.op(op, x, y, BOOL)
    }
    // Only the two ordered endpoints describe a window in wrapping arithmetic.
    pub(super) fn window(
        &mut self,
        facts: &[(Id, bool)],
        len: Id,
        idx: Id,
        width: u8,
        word: Range,
    ) -> Checked<Option<WindowProof>> {
        // Interning normally charges both general and contract fuel. Keep
        // window-only nodes out of subsequent table scans as well.
        if self.window_steps == 0 || self.join_depth != 0 {
            return Err(Timeout);
        }
        let base = self.nodes.len();
        let contracts = std::mem::take(&mut self.contract_steps);
        std::mem::swap(&mut self.steps, &mut self.window_steps);
        let result = self.prove_window(facts, len, idx, width, word);
        std::mem::swap(&mut self.steps, &mut self.window_steps);
        self.contract_steps = contracts;
        for node in self.nodes.drain(base..) {
            self.index.remove(&node);
        }
        self.has_shift.truncate(base);
        result
    }

    fn prove_window(
        &mut self,
        facts: &[(Id, bool)],
        len: Id,
        idx: Id,
        width: u8,
        word: Range,
    ) -> Checked<Option<WindowProof>> {
        let count = self.lit(i128::from(width));
        let start = self.test("<=", idx, len);
        let left = self.op("-", len, idx, word);
        let fits = self.test("<=", count, left);
        let goal = self.test("&&", start, fits);
        if [len, idx, count, start, left, fits, goal].contains(&0) {
            return Err(Timeout);
        }
        if let Some(proof) = self.scaled_window(facts, len, idx, width, word)? {
            return Ok(Some(proof));
        }
        // Explicit guards can bound a wrapping cursor without proving
        // that any operation used to compute it was non-wrapping.
        Ok(matches!(self.query(facts, goal, false)?, Answer::Proven)
            .then_some(WindowProof::Endpoints))
    }

    fn scaled_window(
        &mut self,
        facts: &[(Id, bool)],
        len: Id,
        idx: Id,
        width: u8,
        word: Range,
    ) -> Checked<Option<WindowProof>> {
        // Peel only the optional trailing literal and the base on the left.
        // Keep their positions for the corresponding HIR arithmetic sites.
        let (inner, offset) = match self.nodes[idx] {
            (Node::Op("+", x, y), d) if d == word && self.is_literal(y) => (x, Some(y)),
            _ => (idx, None),
        };
        let (product, base) = match self.nodes[inner] {
            (Node::Op("+", x, y), d) if d == word => (y, Some(x)),
            _ => (inner, None),
        };
        if let (Node::Op("*", k, c), domain) = self.nodes[product] {
            let Node::Lit(scale) = self.nodes[c].0 else {
                return Ok(None);
            };
            let displacement = match offset.map(|i| self.nodes[i].0) {
                Some(Node::Lit(d)) => d,
                None => 0,
                _ => return Ok(None),
            };
            let (Ok(stride), Ok(delta), Ok(maximum)) = (
                u128::try_from(scale),
                u128::try_from(displacement),
                u128::try_from(word.1),
            ) else {
                return Ok(None);
            };
            let size = u128::from(width);
            if domain != word
                || word.0 != 0
                || size == 0
                || stride < size
                || stride > maximum
                || delta.checked_add(size).is_none_or(|end| end > stride)
                || self.nodes[k].1.0 < 0
            {
                return Ok(None);
            }
            // The contract language wraps. Establish the subtraction and
            // product domains separately before comparing their results.
            let available = if let Some(b) = base {
                if self.nodes[b].1.0 < 0 || !self.relation(facts, "<=", b, len)? {
                    return Ok(None);
                }
                self.op("-", len, b, word)
            } else {
                len
            };
            let max = self.lit(i128::try_from(maximum / stride).map_err(|_| Timeout)?);
            for &(fact, truth) in facts {
                self.tick()?;
                if truth
                    && let Node::Op("<", x, n) = self.nodes[fact].0
                    && x == k
                    && self.nodes[n].1.0 >= 0
                    && self.relation(facts, "<=", n, max)?
                {
                    let extent = self.op("*", n, c, word);
                    if self.relation(facts, "<=", extent, available)? {
                        return Ok(Some(WindowProof::Scaled {
                            base: base.is_some(),
                            offset: offset.is_some(),
                        }));
                    }
                }
            }
        }
        Ok(None)
    }
    // A shift is a partial operation. Prove its domain before using
    // the result, including when the surrounding comparison is tautological.
    pub fn query(&mut self, facts: &[(Id, bool)], goal: Id, explicit: bool) -> Checked<Answer> {
        if goal == 0 || facts.iter().any(|&(id, _)| id == 0) {
            return Err(Timeout);
        }
        self.tick()?;
        let mut stack = vec![(goal, Vec::new())];
        let mut visited = BTreeSet::new();
        while let Some((i, path)) = stack.pop() {
            self.tick()?;
            if !self.has_shift[i] || !visited.insert((i, path.clone())) {
                continue;
            }
            match self.nodes[i] {
                (Node::Op(op, left, right), width) => {
                    let mut rhs_path = path.clone();
                    if matches!(op, "&&" | "||") {
                        rhs_path.push((left, op == "&&"));
                    }
                    stack.push((right, rhs_path));
                    stack.push((left, path.clone()));
                    if matches!(op, "<<" | ">>") {
                        let mut active = facts.to_vec();
                        active.extend(path);
                        let zero = self.lit(0);
                        let limit = self.lit(i128::from((width.1 - width.0).count_ones()));
                        let lower = self.test("<=", zero, right);
                        let upper = self.test("<", right, limit);
                        for guard in [lower, upper] {
                            match self.solve(&active, guard, explicit)? {
                                Answer::Proven => (),
                                Answer::Model(mut bindings) => {
                                    if let Some(value) = self.value(right) {
                                        bindings.push(CounterexampleBinding {
                                            name: "shift amount".into(),
                                            value,
                                        });
                                    }
                                    return Ok(Answer::InvalidShift(bindings));
                                }
                                other => return Ok(other),
                            }
                        }
                    }
                }
                (Node::Choice(c, x, y), _) => {
                    for (branch, truth) in [(y, false), (x, true)] {
                        let mut guarded = path.clone();
                        guarded.push((c, truth));
                        stack.push((branch, guarded));
                    }
                    stack.push((c, path));
                }
                _ => (),
            }
        }
        if self.range_proof(facts, goal)? {
            return Ok(Answer::Proven);
        }
        let answer = self.solve(facts, goal, explicit)?;
        self.tick()?;
        Ok(answer)
    }
    // Prove both ends of a slice together. Only subtract after proving
    // order in the same unsigned domain, so neither bound can wrap.
    fn range_proof(&mut self, facts: &[(Id, bool)], goal: Id) -> Checked<bool> {
        let (upper, lower) = match self.nodes[goal].0 {
            Node::Op("&&", lo, hi) => (hi, Some(lo)),
            _ => (goal, None),
        };
        let Node::Op(op @ ("<" | "<="), sum, limit) = self.nodes[upper].0 else {
            return Ok(false);
        };
        // A positive unsigned step is strict only when it cannot wrap.
        // Reuse the cursor proof for addition. Its <= goal cannot re-enter
        // this strict branch. Subtraction needs the original operand order.
        if lower.is_none() && op == "<" {
            let step = match (self.nodes[sum], self.nodes[limit]) {
                (_, (Node::Op("+", a, k), (0, max))) if a == sum => Some((a, k, max, true)),
                ((Node::Op("-", a, k), (0, max)), _) if a == limit => Some((a, k, max, false)),
                _ => None,
            };
            if let Some((a, k, max, add)) = step
                && max > 1
                && [a, k]
                    .iter()
                    .all(|&id| self.nodes[id].1.0 >= 0 && self.nodes[id].1.1 <= max)
            {
                let one = self.lit(1);
                let positive = self.test("<=", one, k);
                if matches!(self.solve(facts, positive, false)?, Answer::Proven) {
                    if !add {
                        let ordered = self.test("<=", k, a);
                        return Ok(matches!(self.solve(facts, ordered, false)?, Answer::Proven));
                    }
                    let ordered = self.test("<=", a, limit);
                    if self.range_proof(facts, ordered)?
                        || matches!(self.solve(facts, ordered, false)?, Answer::Proven)
                    {
                        return Ok(true);
                    }
                }
            }
        }
        // A cursor guard can also establish non-wrap relationally:
        // base <= end and k <= end - base imply base <= base + k.
        if lower.is_none()
            && op == "<="
            && let (Node::Op("+", a, k), width @ (0, max)) = self.nodes[limit]
            && a == sum
            && max > 1
            && self.nodes[a].1.0 >= 0
            && self.nodes[k].1.0 >= 0
        {
            if self.nodes[k].1.1 <= max
                && let Some(&bound) = self.index.get(&(Node::Lit(max), (max, max)))
                && let Some(&room) = self.index.get(&(Node::Op("-", bound, k), width))
            {
                let fits = self.test("<=", a, room);
                if matches!(self.solve(facts, fits, false)?, Answer::Proven) {
                    return Ok(true);
                }
            }
            for i in 0..self.nodes.len() {
                self.tick()?;
                if let (Node::Op("-", end, start), d) = self.nodes[i]
                    && start == a
                    && d == width
                    && self.nodes[end].1.0 >= 0
                    && self.nodes[end].1.1 <= max
                {
                    let ordered = self.test("<=", a, end);
                    let fits = self.test("<=", k, i);
                    if matches!(self.solve(facts, ordered, false)?, Answer::Proven)
                        && matches!(self.solve(facts, fits, false)?, Answer::Proven)
                    {
                        return Ok(true);
                    }
                }
            }
        }
        let (base, offset, width) = match self.nodes[sum] {
            (Node::Op("+", base, offset), width @ (0, _)) => (base, offset, width),
            (_, width @ (0, _)) if op == "<" && lower.is_none() && width.1 > 1 => {
                (sum, self.lit(0), width)
            }
            _ => return Ok(false),
        };
        if lower.is_some_and(|lo| self.nodes[lo].0 != Node::Op("<=", base, sum))
            || self.nodes[limit].1.0 < 0
            || self.nodes[limit].1.1 > width.1
            || self.nodes[base].1.0 < 0
            || self.nodes[offset].1.0 < 0
        {
            return Ok(false);
        }
        let ordered = self.test("<=", base, limit);

        // Avoid spending elision fuel on differences absent from the facts.
        if offset == 0 {
            return Err(Timeout);
        }
        if offset == self.lit(0)
            && !self
                .index
                .contains_key(&(Node::Op("-", limit, base), width))
        {
            return Ok(false);
        }
        let remaining = self.op("-", limit, base, width);
        let fits = self.test(op, offset, remaining);
        Ok(matches!(self.solve(facts, ordered, false)?, Answer::Proven)
            && matches!(self.solve(facts, fits, false)?, Answer::Proven))
    }
    fn solve(&mut self, facts: &[(Id, bool)], goal: Id, explicit: bool) -> Checked<Answer> {
        if goal == 0 || facts.iter().any(|&(id, _)| id == 0) {
            return Err(Timeout);
        }
        let mut pending = vec![goal];
        while let Some(term) = pending.pop() {
            self.tick()?;
            if let Node::Op("&&", x, y) = self.nodes[term].0 {
                pending.extend([y, x]);
            } else {
                let answer = self.solve_term(facts, term, explicit)?;
                if !matches!(answer, Answer::Proven) {
                    return Ok(answer);
                }
            }
        }
        Ok(Answer::Proven)
    }

    fn strict_step(&self, x: Id, y: Id, ranges: &[Range]) -> bool {
        if let (Node::Op(op, a, k), (0, max)) = self.nodes[x]
            && max > 1
            && ranges[a].0 >= 0
            && ranges[a].1 <= max
            && ranges[k].0 >= 0
            && ranges[k].1 <= max
        {
            match op {
                "%" if y == k && ranges[k].0 > 0 => return true,
                "/" if y == a && ranges[a].0 > 0 && ranges[k].0 >= 2 => return true,
                ">>" if y == a
                    && ranges[a].0 > 0
                    && ranges[k].0 >= 1
                    && ranges[k].1 < i128::from(max.count_ones()) =>
                {
                    return true;
                }
                _ => (),
            }
        }
        matches!(self.nodes[y], (Node::Op("+", a, k), (0, max))
            if a == x && strict_increment(ranges[a], ranges[k], max))
            || matches!(self.nodes[x], (Node::Op("-", a, k), (0, max))
            if a == y && ranges[a].1 <= max && strict_decrement(ranges[a], ranges[k]))
    }
    // Only use the sum's machine domain. A narrowed signed operand
    // can have a nonnegative interval without being unsigned.
    fn monotone(&self, x: Id, y: Id, ranges: &[Range]) -> bool {
        matches!(self.nodes[y], (Node::Op("+", a, k), (0, max))
            if a == x && max > 1 && ranges[a].0 >= 0 && ranges[k].0 >= 0 && ranges[a].1 <= max - ranges[k].1)
    }

    fn solve_term(&mut self, facts: &[(Id, bool)], goal: Id, explicit: bool) -> Checked<Answer> {
        if let Node::Op("==", x, y) = self.nodes[goal].0
            && x == y
        {
            return Ok(Answer::Proven);
        }
        // The contract fragment excludes signed monotonicity, even if
        // bisection could enumerate a small, constrained signed domain.
        if let Node::Op("<=", base, sum) = self.nodes[goal].0
            && let (Node::Op("+", a, _), (min, _)) = self.nodes[sum]
            && min < 0
            && a == base
        {
            return Ok(Answer::Unknown);
        }
        let mut required = facts.to_vec();
        required.push((goal, false));
        let mut edges = vec![];
        let mut seen = BTreeSet::new();
        let mut todo = required.clone();
        while let Some((i, truth)) = todo.pop() {
            self.tick()?;
            if !seen.insert((i, truth)) {
                continue;
            }
            if seen.contains(&(i, !truth)) {
                return Ok(Answer::Proven);
            }
            if let Node::Op(op, x, y) = self.nodes[i].0 {
                match (op, truth) {
                    ("==", _) if self.nodes[x].1 == BOOL && self.nodes[y].0 == Node::Lit(0) => {
                        todo.push((x, !truth));
                    }
                    ("&&", true) | ("||", false) => {
                        todo.push((x, truth));
                        todo.push((y, truth));
                    }
                    ("<" | "<=", true) => edges.push((x, y, op == "<")),
                    ("<" | "<=", false) => edges.push((y, x, op == "<=")),
                    ("==", false) | ("!=", true)
                        if self.nodes[x].1.0 >= 0 && self.nodes[y].0 == Node::Lit(0) =>
                    {
                        edges.push((y, x, true));
                    }
                    ("==", true) | ("!=", false) => {
                        edges.push((x, y, false));
                        edges.push((y, x, false));
                    }
                    _ => (),
                }
            }
        }
        if let Node::Op("==", x, y) = self.nodes[goal].0
            && edges.contains(&(x, y, false))
            && edges.contains(&(y, x, false))
        {
            return Ok(Answer::Proven);
        }
        // A strict upper bound in the addition's machine domain excludes
        // MAX. Singleton literals carry their value instead of a type.
        if let Node::Op("<=", sum, b) = self.nodes[goal].0
            && let (Node::Op("+", a, k), width) = self.nodes[sum]
            && self.nodes[k].0 == Node::Lit(1)
            && [a, b].iter().all(|&i| {
                self.nodes[i].1 == width
                    || matches!(self.nodes[i].0,Node::Lit(n) if width.0<=n && n<=width.1)
            })
            && edges.contains(&(a, b, true))
        {
            return Ok(Answer::Proven);
        }
        // A transitive guard (cursor < n <= len) also excludes wrap.
        if let Node::Op("<=", sum, b) = self.nodes[goal].0
            && let (Node::Op("+", a, k), width @ (0, _)) = self.nodes[sum]
            && self.nodes[k].0 == Node::Lit(1)
            && self.nodes[a].1 == width
            && self.nodes[b].1.1 <= width.1
            && edges
                .iter()
                .any(|&(x, y, strict)| x == a && strict && edges.contains(&(y, b, false)))
        {
            return Ok(Answer::Proven);
        }
        // Mirror the unit increment rule for a decreasing upper endpoint.
        if let Node::Op("<=", a, diff) = self.nodes[goal].0
            && let (Node::Op("-", b, k), width @ (0, _)) = self.nodes[diff]
            && self.nodes[k].0 == Node::Lit(1)
            && self.nodes[a].1.0 >= 0
            && self.nodes[b].1.1 <= width.1
            && edges.contains(&(a, b, true))
        {
            return Ok(Answer::Proven);
        }
        // A cycle with a strict edge has no integer solution.
        for &(src, dst, strict) in &edges {
            if !strict {
                continue;
            }
            let mut work = vec![dst];
            let mut visited = BTreeSet::new();
            while let Some(v) = work.pop() {
                if v == src {
                    return Ok(Answer::Proven);
                }
                if visited.insert(v) {
                    for &(a, b, _) in &edges {
                        self.tick()?;
                        if a == v {
                            work.push(b);
                        }
                    }
                }
            }
        }
        let mut live = BTreeSet::new();
        let mut stack: Vec<_> = required.iter().map(|p| p.0).collect();
        while let Some(i) = stack.pop() {
            self.tick()?;
            if live.insert(i) {
                match self.nodes[i].0 {
                    Node::Op(_, x, y) => stack.extend([x, y]),
                    Node::Choice(c, x, y) => stack.extend([c, x, y]),
                    _ => (),
                }
            }
        }
        self.charge_table()?;
        let mut ranges: Vec<_> = self.nodes.iter().map(|n| n.1).collect();
        for (i, t) in seen {
            let v = i128::from(t);
            if ranges[i].0 > v || ranges[i].1 < v {
                return Ok(Answer::Proven);
            }
            ranges[i] = (v, v);
        }
        let mut vars = vec![];
        let mut corners = vec![0, 1, -1];
        for &i in &live {
            match self.nodes[i].0 {
                Node::Var(_) => vars.push(i),
                Node::Lit(k) => corners.extend([k, k - 1, k + 1]),
                Node::Op(..) | Node::Choice(..) => (),
            }
        }
        let mut pending = vec![ranges];
        let mut first = true;
        while let Some(mut r) = pending.pop() {
            self.tick()?;
            let mut impossible = false;
            for _ in 0..=edges.len() + 1 {
                let mut changed = false;
                for &i in &live {
                    self.tick()?;
                    {
                        let (lo, hi) = match self.nodes[i] {
                            (Node::Choice(c, x, y), _) => match r[c] {
                                (1, 1) => r[x],
                                (0, 0) => r[y],
                                _ => (r[x].0.min(r[y].0), r[x].1.max(r[y].1)),
                            },
                            (Node::Op("<", x, y), _) if self.strict_step(x, y, &r) => (1, 1),
                            (Node::Op("<=", x, y), _) if self.monotone(x, y, &r) => (1, 1),
                            (Node::Op(op, x, y), d) => range(op, r[x], r[y], d),
                            _ => continue,
                        };
                        let old = r[i];
                        r[i] = (lo.max(old.0), hi.min(old.1));
                        changed |= old != r[i];
                        if r[i].0 > r[i].1 {
                            impossible = true;
                            break;
                        }
                    }
                }
                for &(x, y, s) in &edges {
                    self.tick()?;
                    let delta = i128::from(s);
                    let hi = r[x].1.min(r[y].1 - delta);
                    let lo = r[y].0.max(r[x].0 + delta);
                    changed |= r[x].1 != hi || r[y].0 != lo;
                    r[x].1 = hi;
                    r[y].0 = lo;
                    if r[x].0 > hi || lo > r[y].1 {
                        impossible = true;
                        break;
                    }
                }
                if impossible || !changed {
                    break;
                }
            }
            if impossible {
                continue;
            }
            if !explicit {
                return Ok(Answer::Unknown);
            }
            if first {
                first = false;
                let mut candidates = vec![];
                for &i in &vars {
                    let (l, h) = r[i];
                    let mut values = vec![];
                    for v in [l, h, 0, 1, -1, h - 1, l + 1]
                        .into_iter()
                        .chain(corners.iter().copied())
                    {
                        self.tick()?;
                        if l <= v && v <= h && !values.contains(&v) {
                            values.push(v);
                        }
                    }
                    candidates.push(values);
                }
                let mut val = vec![0; r.len()];
                for mut n in 0..512 {
                    self.tick()?;

                    for (&i, vs) in vars.iter().zip(&candidates) {
                        val[i] = vs[n % vs.len()];
                        n /= vs.len();
                    }
                    if n > 0 {
                        break;
                    }
                    let mut valid = true;
                    for &i in &live {
                        self.tick()?;
                        match self.nodes[i] {
                            (Node::Choice(c, x, y), _) => {
                                val[i] = val[if val[c] == 1 { x } else { y }];
                            }
                            (Node::Var(_), _) => (),
                            (Node::Lit(k), _) => val[i] = k,
                            (Node::Op(op, x, y), d) => {
                                if let Some(v) = exact(op, val[x], val[y], d) {
                                    val[i] = v;
                                } else {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                    }
                    if valid && required.iter().all(|&(i, t)| val[i] == i128::from(t)) {
                        let mut bindings = vec![];
                        for &i in &vars {
                            if let Node::Var(k) = self.nodes[i].0 {
                                bindings.push(CounterexampleBinding {
                                    name: self.names[k].clone(),
                                    value: val[i].to_string(),
                                });
                            }
                        }
                        return Ok(Answer::Model(bindings));
                    }
                }
            }
            // Partition a finite domain. Both halves must be infeasible for a proof.
            let Some(&i) = vars.iter().find(|&&i| r[i].0 < r[i].1) else {
                return Ok(Answer::Unknown);
            };
            if pending.len() >= 256 {
                return Err(Timeout);
            }
            let mid = r[i].0 + (r[i].1 - r[i].0) / 2;
            self.charge_table()?;
            let mut upper = r.clone();
            upper[i].0 = mid + 1;
            r[i].1 = mid;
            pending.push(upper);
            pending.push(r);
        }
        Ok(Answer::Proven)
    }
}

#[cfg(test)]
mod tests {
    use super::{Answer, Solver, Vacuity, exact, range};
    use super::{strict_decrement, strict_increment};
    #[test]
    fn vacuity_isolated_even_on_timeout() {
        let mut s = Solver::new(1000);
        let zero = s.lit(0);
        let before = (s.steps, s.contract_steps, s.witness_steps, s.nodes.len());
        assert_eq!(s.vacuity(&[]), Vacuity::Satisfiable);
        assert_eq!(s.vacuity(&[(zero, true)]), Vacuity::ProvedContradiction);
        s.vacuity_steps = 0;
        assert_eq!(s.vacuity(&[(zero, true)]), Vacuity::UnknownOrTimeout);
        assert_eq!(
            before,
            (s.steps, s.contract_steps, s.witness_steps, s.nodes.len())
        );
    }
    #[test]
    fn window_preserves_mandatory_fuel() {
        let mut s = Solver::new(1000);
        let len = s.lit(16);
        let idx = s.lit(0);
        let fuel = (s.steps, s.contract_steps);
        let nodes = s.nodes.clone();
        assert!(matches!(s.window(&[], len, idx, 16, (0, 255)), Ok(Some(_))));
        assert!(s.window_steps < 1000);
        s.window_steps = 1;
        assert!(s.window(&[], len, idx, 16, (0, 255)).is_err());
        assert_eq!(s.window_steps, 0);
        assert!(s.nodes == nodes);
        assert_eq!(fuel, (s.steps, s.contract_steps));
    }
    #[test]
    fn modular_sum_cannot_certify_a_scaled_window() {
        for bits in [32, 64] {
            let word = (0, (1i128 << bits) - 1);
            let mut s = Solver::new(100_000);
            let k = s.var("k".into(), word);
            let n = s.lit((1i128 << (bits - 4)) - 2);
            let len = s.lit(100);
            let base = s.lit(50);
            let c = s.lit(16);
            let product = s.op("*", k, c, word);
            let idx = s.op("+", base, product, word);
            let extent = s.op("*", n, c, word);
            let sum = s.op("+", base, extent, word);
            assert_eq!(s.value(sum).as_deref(), Some("18"));
            let facts = [(s.test("<", k, n), true), (s.test("<=", sum, len), true)];
            assert!(matches!(s.window(&facts, len, idx, 16, word), Ok(None)));
        }
    }

    #[test]
    fn scaled_window_uses_target_limit() {
        for bits in [32, 64] {
            let word = (0, (1i128 << bits) - 1);
            for extra in [0, 1] {
                let mut s = Solver::new(100_000);
                let k = s.var("k".into(), word);
                let n = s.var("n".into(), word);
                let len = s.var("len".into(), word);
                let c = s.lit(16);
                let cap = s.lit(word.1 / 16 + extra);
                let idx = s.op("*", k, c, word);
                let extent = s.op("*", n, c, word);
                let facts = [
                    (s.test("<", k, n), true),
                    (s.test("<=", n, cap), true),
                    (s.test("<=", extent, len), true),
                ];
                assert_eq!(
                    s.window(&facts, len, idx, 16, word)
                        .ok()
                        .flatten()
                        .is_some(),
                    extra == 0
                );
            }
        }
    }
    #[test]
    fn unsigned_descent_all_byte_pairs() {
        let mut s = Solver::new(1000);
        let byte = (0, 255);
        let a = s.var("a".into(), byte);
        let k = s.var("k".into(), byte);
        let rem = s.op("%", a, k, byte);
        let div = s.op("/", a, k, byte);
        let shr = s.op(">>", a, k, byte);
        let mut r: Vec<_> = s.nodes.iter().map(|n| n.1).collect();
        for x in 0..=u8::MAX {
            for y in 0..=u8::MAX {
                r[a] = (x.into(), x.into());
                r[k] = (y.into(), y.into());
                assert_eq!(s.strict_step(rem, k, &r), y != 0 && x % y < y);
                assert_eq!(s.strict_step(div, a, &r), y >= 2 && x / y < x);
                assert_eq!(s.strict_step(shr, a, &r), y < 8 && (x >> y) < x);
            }
        }
    }
    #[test]
    fn relational_unsigned_steps() {
        for max in [255, i128::from(u32::MAX), i128::from(u64::MAX)] {
            let mut s = Solver::new(200_000);
            let width = (0, max);
            let a = s.var("a".into(), width);
            let k = s.var("k".into(), width);
            let one = s.lit(1);
            let top = s.lit(max);
            let room = s.op("-", top, k, width);
            let positive = s.test("<=", one, k);
            let sum = s.op("+", a, k, width);
            let diff = s.op("-", a, k, width);
            for (x, y, fits) in [
                (a, sum, s.test("<=", a, room)),
                (diff, a, s.test("<=", k, a)),
            ] {
                let goal = s.test("<", x, y);
                assert!(s.range_proof(&[(positive, true), (fits, true)], goal).ok() == Some(true));
                for guard in [positive, fits] {
                    assert!(s.range_proof(&[(guard, true)], goal).ok() == Some(false));
                }
            }
        }
    }
    #[test]
    fn unsigned_steps_all_byte_pairs() {
        for a in 0u8..=255 {
            for k in 0u8..=255 {
                let point = |v: u8| (i128::from(v), i128::from(v));
                assert_eq!(
                    strict_increment(point(a), point(k), 255),
                    a.wrapping_add(k) > a
                );
                assert_eq!(strict_decrement(point(a), point(k)), a.wrapping_sub(k) < a);
            }
        }
    }
    #[test]
    fn subtraction_all_translated_endpoints() {
        // Translate the head low endpoint to zero. Every inward step
        // has this form, including both endpoints moving together.
        for gap in 0u8..=255 {
            for high in 0u8..=255 {
                for low in 0u8..=255 {
                    let actual = super::inward_step((gap, 0), (high, low), |op, a, b| {
                        Ok(match op {
                            "<" => a < b,
                            "<=" => a <= b,
                            _ => unreachable!(),
                        })
                    });
                    let expected =
                        high <= gap && high.checked_sub(low).is_some_and(|post| post < gap);
                    assert_eq!(actual.ok(), Some(expected));
                }
            }
        }
    }
    #[test]
    fn subtraction_descent_all_byte_pairs() {
        for h in 0u8..=255 {
            for l in 0u8..=h {
                let mut solver = Solver::new(10000);
                let hi = solver.lit(h.into());
                let lo = solver.lit(l.into());
                let up = solver.lit(l.wrapping_add(1).into());
                let down = solver.lit(h.wrapping_sub(1).into());
                for (x, y) in [(hi, up), (down, lo), (hi, lo)] {
                    let expected = h > l && (x, y) != (hi, lo);
                    assert_eq!(
                        solver.subtraction_descent(&[], hi, lo, x, y).ok(),
                        Some(expected)
                    );
                }
            }
        }
    }
    #[test]
    fn strict_bound_all_byte_pairs() {
        for width in [(0, 255), (-128, 127)] {
            let mut s = Solver::new(1000);
            let a = s.var("a".into(), width);
            let b = s.var("b".into(), width);
            let one = s.lit(1);
            let sum = s.op("+", a, one, width);
            let goal = s.test("<=", sum, b);
            let guard = s.test("<", a, b);
            assert!(matches!(
                s.contract_query(&[(guard, true)], goal),
                Ok(Answer::Proven)
            ));
            for x in width.0..=width.1 {
                for y in width.0..=width.1 {
                    let mut pair = Solver::new(1000);
                    let lhs = pair.lit(x);
                    let rhs = pair.lit(y);
                    let one = pair.lit(1);
                    let sum = pair.op("+", lhs, one, width);
                    let goal = pair.test("<=", sum, rhs);
                    let guard = pair.test("<", lhs, rhs);
                    assert!(matches!(
                        pair.contract_query(&[(guard, true)], goal),
                        Ok(Answer::Proven)
                    ));
                    let next = if x == width.1 { width.0 } else { x + 1 };
                    match pair.contract_query(&[], goal) {
                        Ok(Answer::Proven) => assert!(next <= y),
                        Ok(Answer::Model(_)) => assert!(next > y),
                        _ => panic!("undecided byte pair {x}, {y}"),
                    }
                }
            }
        }
    }

    #[test]
    fn strict_bound_requires_strict_order_unit_step_and_matching_domain() {
        for (op, k, width) in [
            ("<=", 1, (-128, 127)),
            ("<", 2, (-128, 127)),
            ("<", 1, (0, 255)),
        ] {
            let mut s = Solver::new(100_000);
            let a = s.var("a".into(), (-128, 127));
            let b = s.var("b".into(), (-128, 127));
            let step = s.lit(k);
            let sum = s.op("+", a, step, width);
            let goal = s.test("<=", sum, b);
            let guard = s.test(op, a, b);
            assert!(
                matches!(
                    s.contract_query(&[(guard, true)], goal),
                    Ok(Answer::Model(_))
                ),
                "{op} {k} {width:?}"
            );
        }
    }

    #[test]
    fn join_nodes_use_only_join_fuel() {
        let mut s = Solver::new(1000);
        let x = s.var("x".into(), super::WORD);
        let y = s.lit(1);
        let goal = s.test("<", x, y);
        let fuel = (s.steps, s.contract_steps);
        s.begin_join();
        let c = s.var("edge".into(), super::BOOL);
        let choice = s.choose(c, x, y, super::WORD);
        let mut map = std::collections::BTreeMap::from([(x, choice)]);
        let rewritten = s.substitute(goal, &mut map).unwrap();
        assert_ne!(rewritten, goal);
        assert!(s.join_proves(&[(rewritten, false)], rewritten, false));
        s.end_join();
        assert_eq!(fuel, (s.steps, s.contract_steps));
        assert!(s.join_steps < 1000);
        s.steps = 0;
        s.contract_steps = 0;
        assert!(!s.join_proves(&[(0, true)], 0, true));
    }

    #[test]
    fn byte_contract_rules() {
        for width in [(0, 255), (-128, 127)] {
            let mut s = Solver::new(100_000);
            let a = s.var("a".into(), width);
            let k = s.var("k".into(), width);
            let sum = s.op("+", a, k, width);
            let eq = s.test("==", sum, sum);
            assert!(matches!(s.contract_query(&[], eq), Ok(Answer::Proven)));
            let goal = s.test(">=", sum, a);
            assert_eq!(goal, s.test("<=", a, sum));
            let mut ranges = vec![width; s.nodes.len()];
            for x in width.0..=width.1 {
                ranges[a] = (x, x);
                for y in width.0..=width.1 {
                    ranges[k] = (y, y);
                    let z = if width.0 == 0 {
                        i128::from(
                            u8::try_from(x)
                                .unwrap()
                                .wrapping_add(u8::try_from(y).unwrap()),
                        )
                    } else {
                        i128::from(
                            i8::try_from(x)
                                .unwrap()
                                .wrapping_add(i8::try_from(y).unwrap()),
                        )
                    };
                    assert_eq!(exact("+", x, y, width), Some(z));
                    assert_eq!(exact("==", z, z, super::BOOL), Some(1));
                    assert_eq!(s.monotone(a, sum, &ranges), width.0 == 0 && x <= z);
                }
            }
        }
    }

    #[test]
    fn range_table_cost_includes_inactive_nodes() {
        let mut solver = Solver::new(100);
        let x = solver.var("x".into(), (0, 255));
        let ten = solver.lit(10);
        let goal = solver.test("<", x, ten);
        for n in 11..61 {
            solver.lit(n);
        }
        assert!(solver.contract_query(&[], goal).is_err());
    }

    #[test]
    fn allocations_stop_at_budget() {
        let mut s = Solver::new(3);
        for _ in 0..100 {
            s.var("field".into(), super::WORD);
        }
        assert_eq!(s.names.len(), 3);
        assert_eq!(s.nodes.len(), 4);
        assert!(s.contract_query(&[], 0).is_err());
    }

    #[test]
    fn deep_conjunction_respects_fuel() {
        let mut solver = Solver::new(10_001);
        let x = solver.var("x".into(), super::BOOL);
        let mut goal = x;
        for _ in 0..10_000 {
            goal = solver.test("&&", goal, x);
        }
        assert!(solver.solve(&[(x, true)], goal, true).is_err());
        solver.steps = 100_000;
        assert!(matches!(
            solver.solve(&[(x, true)], goal, true),
            Ok(Answer::Proven)
        ));
    }

    #[test]
    fn interval_results_cover_every_byte_pair() {
        for width in [(0, 255), (-128, 127)] {
            for x in width.0..=width.1 {
                for y in width.0..=width.1 {
                    for op in ["+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"] {
                        let lhs = (x & !15, x | 15);
                        let rhs = (y, y);
                        if let Some(value) = exact(op, x, y, width) {
                            let (lo, hi) = range(op, lhs, rhs, width);
                            assert!((lo..=hi).contains(&value), "{x} {op} {y}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn shared_shift_requires_a_proof_on_each_path() {
        let mut s = Solver::new(10000);
        let byte = (0, 255);
        let k = s.var("k".into(), byte);
        let one = s.lit(1);
        let eight = s.lit(8);
        let safe = s.test("<", k, eight);
        let shift = s.op("<<", one, k, byte);
        let guarded = s.choose(safe, shift, one, byte);
        let goal = s.test("==", guarded, shift);
        assert!(matches!(
            s.query(&[], goal, true),
            Ok(Answer::InvalidShift(_))
        ));
    }

    #[test]
    fn join_timeout_only_discards_the_candidate() {
        let mut solver = Solver::new(1000);
        let x = solver.var("x".into(), super::WORD);
        let goal = solver.test("==", x, x);
        solver.join_steps = 1;
        let fuel = (solver.steps, solver.contract_steps);
        solver.begin_join();
        assert!(!solver.join_proves(&[], goal, true));
        solver.end_join();
        assert_eq!(fuel, (solver.steps, solver.contract_steps));
        assert!(matches!(
            solver.contract_query(&[], goal),
            Ok(Answer::Proven)
        ));
        assert!(matches!(solver.query(&[], goal, false), Ok(Answer::Proven)));
    }
    #[test]
    fn contract_timeout_preserves_bounds_fuel() {
        let mut solver = Solver::new(100);
        let one = solver.lit(1);
        let two = solver.lit(2);
        let goal = solver.test("<", one, two);
        while solver.contract_query(&[], goal).is_ok() {}
        assert!(matches!(solver.query(&[], goal, false), Ok(Answer::Proven)));
    }

    #[test]
    fn scheduler_delay_does_not_consume_bounds_fuel() {
        let mut s = Solver::new(100);
        let one = s.lit(1);
        let two = s.lit(2);
        let goal = s.test("<", one, two);
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert!(matches!(s.query(&[], goal, false), Ok(Answer::Proven)));
    }
}
