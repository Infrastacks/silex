#![forbid(unsafe_code)]
//! Replay any lane with `SILEX_SIM_SEED` (decimal or hexadecimal).
//! Lane 1 sends seeded hostile input to the M144, M145 and M146 features and
//! compares each result with a separate model. Lane 2 must kill every named
//! mutant with one typed failure. Lane 3 holds the pins of earlier releases.
//! The tests are independent and run in no fixed order.
//!
//! Guest code runs on the x86-64 interpreter in `boot_image/igvm/machine.rs`,
//! and OpenSSL 3 signs the synthetic evidence. No test uses AMD SEV-SNP, Intel
//! TDX or NVIDIA GPU hardware.
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

use std::{fs, process::Command};

const X86: &str = "x86_64-unknown-none-elf";
const MODES: [&str; 2] = ["--dev", "--release"];
const PAGE: u64 = 4096;
const DEFAULT_SEED: u64 = 0x511e_7218;
const GATE: &str = "m147_v218_fuzz_gate";
include!("common/fuzz_gate.rs");
const CORE_TEE: &str = include_str!("../core/tee.sx");
const STD_X509: &str = include_str!("../std/crypto/x509.sx");

/// The emitters call the value `name` of one intrinsic `%{kind}{b}_{i}{name}`.
fn local(token: &str) -> &str {
    let name = token.strip_prefix('%').and_then(|t| t.split_once('_'));
    name.map_or("", |(_, n)| {
        n.trim_start_matches(|c: char| c.is_ascii_digit())
    })
}
fn mentions(line: &str, name: &str) -> bool {
    line.split([' ', ',', '[']).any(|w| local(w) == name)
}
/// Change the right side of the only definition of `name`.
fn redefine(text: &str, name: &str, change: impl Fn(&str) -> String) -> String {
    let parts = |l: &str| {
        let (lhs, rhs) = l.split_once(" = ")?;
        (local(lhs.trim()) == name).then(|| (lhs.to_owned(), rhs.to_owned()))
    };
    edit(
        text,
        1,
        |l| parts(l).is_some(),
        |l| parts(l).map(|(lhs, rhs)| format!("{lhs} = {}", change(&rhs))),
    )
}
/// Replace `from` in the only definition of `name`.
fn tweak(text: &str, name: &str, from: &str, to: &str) -> String {
    redefine(text, name, |rhs| swap(rhs, from, to))
}
/// Make the condition `name` always true in the LLVM IR and in the MLIR.
fn always([ll, ml]: [&str; 2], name: &str) -> [String; 2] {
    [
        redefine(ll, name, |_| "icmp eq i64 0, 0".into()),
        redefine(ml, name, |_| "arith.constant 1 : i1".into()),
    ]
}
/// Compile the lowered MLIR if the MLIR tools exist. The strict CI job also
/// validates each intrinsic, and a missing tool fails that job.
fn probe_mlir(ml: &str) {
    if let Some(ll) = lower_mlir(ml) {
        assert!(!compile(&ll).is_empty());
    }
}
fn overlaps(a: u64, n: u64, b: u64, m: u64) -> bool {
    let [a, n, b, m] = [a, n, b, m].map(u128::from);
    a < b + m && b < a + n
}

/// Def-use queries for the MLIR contracts. None of them uses a value name.
mod flow {
    use super::ssa::{Graph, Op};

    /// The operands of `value` if the operation `name` defines it.
    pub fn args<'a, 'g>(g: &'g Graph<'a>, value: &str, name: &str) -> Option<&'g [&'a str]> {
        g.def_by(value, name).map(|op| &op.args[..])
    }
    /// `value` is `name(a, b)`, where `right` checks the operand `b`.
    pub fn is(
        g: &Graph,
        value: &str,
        name: &str,
        left: &str,
        right: impl Fn(&str) -> bool,
    ) -> bool {
        args(g, value, name).is_some_and(|a| a[0] == left && right(a[1]))
    }
    /// The operands of a comparison with one predicate.
    pub fn compare<'a, 'g>(op: &'g Op<'a>, predicate: &str) -> Option<&'g [&'a str]> {
        let found = op.name == "arith.cmpi" && op.rest.split(',').next() == Some(predicate);
        found.then_some(&op.args[..])
    }
    /// The number of comparisons in `ops` that pass `test`.
    pub fn count(ops: &[&Op], predicate: &str, test: impl Fn(&str, &str) -> bool) -> usize {
        ops.iter()
            .filter(|op| compare(op, predicate).is_some_and(|a| test(a[0], a[1])))
            .count()
    }
    /// Every operation that can make a disjunction true.
    pub fn disjuncts<'a, 'g>(g: &'g Graph<'a>, value: &str) -> Vec<&'g Op<'a>> {
        match g.def(value) {
            Some(op) if op.name == "arith.ori" => {
                op.args.iter().flat_map(|v| disjuncts(g, v)).collect()
            }
            op => op.into_iter().collect(),
        }
    }
    /// The conditions of all branches in order.
    pub fn branches<'a>(g: &Graph<'a>) -> Vec<(usize, &'a str)> {
        (0..g.ops.len())
            .filter(|&i| g.ops[i].name == "scf.if")
            .map(|i| (i, g.ops[i].args[0]))
            .collect()
    }
    /// The branches around each operation, as the position of the `scf.if` and
    /// the side that runs.
    pub fn regions(g: &Graph) -> Vec<Vec<(usize, bool)>> {
        let mut path = vec![];
        let mut all = vec![];
        for (i, op) in g.ops.iter().enumerate() {
            if op.name == "}"
                && let Some((at, _)) = path.pop()
                && op.rest == "else {"
            {
                path.push((at, false));
            }
            all.push(path.clone());
            if op.name == "scf.if" {
                path.push((i, true));
            }
        }
        assert!(path.is_empty(), "open branch");
        all
    }
    pub fn volatile_load(op: &Op) -> bool {
        op.name == "llvm.load" && op.rest.starts_with("volatile ")
    }
    /// The number of memory accesses with `volatile` before `end`.
    pub fn accesses(g: &Graph, end: usize) -> usize {
        g.ops[..end]
            .iter()
            .filter(|op| volatile_load(op) || op.volatile_store())
            .count()
    }
    /// The first part of a contract that has the wrong count.
    pub fn first_error(sites: &[(&'static str, usize, usize)]) -> Option<(&'static str, usize)> {
        let wrong = sites.iter().find(|(_, found, expected)| found != expected);
        wrong.map(|&(site, found, _)| (site, found))
    }
}

/// `tee_smp_run` workers must not reach any of the three intrinsics.
mod workers {
    use super::{Seed, killed, lower};
    use silex_ir::{IrInst, IrProgram};

    #[derive(Debug, PartialEq, Eq)]
    struct WorkerEffect {
        intrinsic: &'static str,
        function: &'static str,
    }
    const WORKER: &str = "fn helper(let u:cap Unsafe){tee_vmgexit(2u64);}
fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){helper(u);}
fn dispatch(let u:cap Unsafe,let input:Slice[u8],inout chunk:MutSlice[u8]){tee_smp_run(u,input,inout chunk,worker);}";

    type Case = (&'static str, &'static str, fn(&IrInst) -> bool);
    #[test]
    fn m147_01_transitive_worker_rejection() {
        let _seed = Seed::new();
        let cases: [Case; 3] = [
            ("tee_snp_take_vmpck", super::secrets::PROBE, |i| {
                matches!(i, IrInst::TeeSnpTakeVmpck(..))
            }),
            (
                "tee_snp_extended_guest_request",
                super::extended::PROBE,
                |i| matches!(i, IrInst::TeeSnpExtendedGuestRequest(..)),
            ),
            ("tee_tdx_get_quote", super::get_quote::PROBE, |i| {
                matches!(i, IrInst::TeeTdxGetQuote(..))
            }),
        ];
        for (intrinsic, probe, select) in cases {
            // The probe itself calls the intrinsic, and no worker reaches it.
            let good = lower(&format!("{probe} {WORKER}"));
            let mut insts = good
                .functions
                .iter()
                .flat_map(|f| &f.blocks)
                .flat_map(|b| &b.insts);
            let call = insts.find(|i| select(&i.kind)).unwrap().clone();
            for function in ["worker", "helper"] {
                let check = |inject: &bool| {
                    let mut ir: IrProgram = good.clone();
                    if *inject {
                        let mut all = ir.functions.iter_mut();
                        let f = all.find(|f| f.source_name == function).unwrap();
                        f.blocks[0].insts.push(call.clone());
                    }
                    let Err(errors) = silex_ir::verify_ir(&ir) else {
                        return Ok(());
                    };
                    let text = errors.join(" ");
                    assert!(
                        text.contains("E0604_UNSUPPORTED_TARGET") && text.contains("worker effect"),
                        "{text}"
                    );
                    Err(WorkerEffect {
                        intrinsic,
                        function,
                    })
                };
                killed(
                    &format!("M147-01 {intrinsic} in {function}"),
                    &false,
                    &true,
                    check,
                    &WorkerEffect {
                        intrinsic,
                        function,
                    },
                );
            }
        }
    }
}

/// `tee_snp_take_vmpck` (M144).
mod secrets {
    use super::machine::snp::{Guest, Stop};
    use super::tee_abi_ref::*;
    use super::{
        PAGE, Seed, always, compile, emit, flow, image, killed, lower, mentions, overlaps,
        probe_mlir, remove, ssa, tweak, vp,
    };
    use silex_codegen_mlir::boot_image::{Format, build};

    /// One variant for each assertion that can kill a mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// The Secrets page has the wrong permission bits.
        SecretsPage { writable: bool },
        /// A rejected output range was followed by a memory access.
        Touched { what: &'static str, len: u64 },
        /// An invalid header or key number gave a key.
        Accepted { id: u8, version: u32, imi_en: u32 },
        /// The slot kept a part of the key.
        SlotResidue { offset: usize },
        /// The same slot gave a key twice.
        Reused,
        /// A failed call left old bytes in the output.
        StaleOutput { offset: usize },
        /// The MLIR emitter lost one part of the same contract.
        Mlir { site: &'static str, found: usize },
    }

    pub const PROBE: &str = "fn take(copy id:u8,inout dst:MutSlice[u8]@enclave,let u:cap Unsafe)->bool{tee_snp_take_vmpck(id,inout dst)}";
    const SLOTS: [usize; 4] = [
        SNP_SECRETS_OFF_VMPCK0,
        SNP_SECRETS_OFF_VMPCK1,
        SNP_SECRETS_OFF_VMPCK2,
        SNP_SECRETS_OFF_VMPCK3,
    ];
    const LEN: u64 = SNP_VMPCK_LEN as u64;
    const FILL: u8 = 0xcc;
    /// The byte offsets of the four words of a key.
    const WORDS: [usize; 4] = [0, 8, 16, 24];
    type Page = [u8; SNP_SECRETS_PAGE_SIZE];

    fn page(seed: &mut Seed, version: u32, imi_en: u32) -> Page {
        let mut p: Page = seed.bytes();
        p[SNP_SECRETS_OFF_VERSION..][..4].copy_from_slice(&version.to_le_bytes());
        p[SNP_SECRETS_OFF_IMI_EN..][..4].copy_from_slice(&imi_en.to_le_bytes());
        // Every word of every key is nonzero, so a missed word is visible.
        for word in p[SLOTS[0]..SLOTS[3] + SNP_VMPCK_LEN].chunks_exact_mut(8) {
            word[0] |= 1;
        }
        p
    }
    struct Probe {
        entry: Guest,
        secrets: u64,
        dst: u64,
    }
    impl Probe {
        fn new(image: &[u8]) -> Self {
            let mut entry = Guest::vp(image, vp(1, 0));
            let secrets = entry.secrets.unwrap();
            assert_eq!(entry.run(), Stop::Main);
            // An odd address below every frame of the call.
            let dst = entry.r[4] - 2_049;
            Self {
                entry,
                secrets,
                dst,
            }
        }
        fn enter(&self, page: &Page, id: u8, dst: u64, len: u64) -> Guest {
            let mut g = self.entry.clone();
            for (i, w) in page.chunks_exact(8).enumerate() {
                let word = u64::from_le_bytes(w.try_into().unwrap());
                g.store(self.secrets + 8 * i as u64, 8, word);
            }
            self.arm(g, id, dst, len)
        }
        /// Call again with the memory that `done` left.
        fn again(&self, done: &mut Guest, id: u8) -> Guest {
            let mut g = self.entry.clone();
            g.share_memory(done);
            self.arm(g, id, self.dst, LEN)
        }
        fn arm(&self, mut g: Guest, id: u8, dst: u64, len: u64) -> Guest {
            for i in 0..LEN + 2 {
                g.store(self.dst - 1 + i, 1, FILL.into());
            }
            // The caller can leave any bits above the `u8` argument.
            (g.r[7], g.r[6], g.r[2]) = (id.into(), dst, len);
            g.writes.clear();
            g.reads.clear();
            g
        }
        fn page(&self, g: &Guest) -> Page {
            read(g, self.secrets)
        }
        /// The output with one byte on each side.
        fn output(&self, g: &Guest) -> [u8; SNP_VMPCK_LEN + 2] {
            read(g, self.dst - 1)
        }
        fn touches_secrets(&self, a: u64, n: usize) -> bool {
            overlaps(a, n as u64, self.secrets, PAGE)
        }
    }
    fn read<const N: usize>(g: &Guest, at: u64) -> [u8; N] {
        std::array::from_fn(|i| u8::try_from(g.load(at + i as u64, 1)).unwrap())
    }
    fn output(key: &[u8]) -> [u8; SNP_VMPCK_LEN + 2] {
        let mut out = [FILL; SNP_VMPCK_LEN + 2];
        out[1..=SNP_VMPCK_LEN].copy_from_slice(key);
        out
    }
    fn returned(g: &Guest) -> bool {
        // The ABI defines only the low byte of the `bool`.
        g.r[0] & 0xff == 1
    }
    fn link(ll: &str) -> Vec<u8> {
        build(&[("m".into(), compile(ll))], Format::IgvmSevSnp, 16_384).unwrap()
    }

    #[test]
    fn seeded_secrets_pages() {
        let mut seed = Seed::new();
        let p = Probe::new(&link(&emit(&lower(PROBE)).0));
        let (mut taken, mut refused) = (0, 0);
        for trial in 0..160 {
            let version = match trial % 8 {
                0 => seed.pick(&[0, 1, 6, u32::MAX]),
                1 => u32::try_from(seed.below(1 << 32)).unwrap(),
                _ => 2 + u32::try_from(seed.below(4)).unwrap(),
            };
            let imi_en = u32::try_from(seed.below(1 << 32)).unwrap();
            let imi_en = if trial % 5 == 2 {
                imi_en | 1
            } else {
                imi_en & !1
            };
            let mut before = page(&mut seed, version, imi_en);
            let id = if trial % 7 == 3 {
                seed.byte()
            } else {
                seed.byte() % 4
            };
            let slot = SLOTS.get(usize::from(id)).copied();
            if let Some(at) = slot
                && trial % 9 == 4
            {
                before[at..at + SNP_VMPCK_LEN].fill(0);
            }
            let header = (SNP_SECRETS_VERSION_MIN..=SNP_SECRETS_VERSION_MAX).contains(&version)
                && imi_en & 1 == 0;
            let key = slot
                .map(|at| before[at..at + SNP_VMPCK_LEN].to_vec())
                .filter(|key| header && key.iter().any(|&b| b != 0));
            let label = format!("trial {trial}: id={id} version={version} imi={imi_en:#x}");
            let mut g = p.enter(&before, id, p.dst, LEN);
            assert_eq!(g.run(), Stop::Returned, "{label}");
            assert_eq!(returned(&g), key.is_some(), "{label}");
            assert_eq!(p.output(&g), output(key.as_deref().unwrap_or(&[0; 32])));
            let Some(_) = key else {
                refused += 1;
                assert!(!g.writes.iter().any(|w| p.touches_secrets(w.0, w.1)));
                assert!(p.page(&g) == before, "{label}");
                continue;
            };
            taken += 1;
            // Only this slot changes, and it gives no second key.
            let at = slot.unwrap();
            let mut after = before;
            after[at..at + SNP_VMPCK_LEN].fill(0);
            assert!(p.page(&g) == after, "{label}");
            let mut g = p.again(&mut g, id);
            assert_eq!(g.run(), Stop::Returned);
            assert!(!returned(&g) && p.output(&g) == output(&[0; 32]), "{label}");
            assert!(p.page(&g) == after, "{label}");
            // A sibling slot still gives its own key.
            let other = (id + 1 + seed.byte() % 3) % 4;
            let at = SLOTS[usize::from(other)];
            let mut g = p.again(&mut g, other);
            assert_eq!(g.run(), Stop::Returned);
            assert!(returned(&g), "{label}");
            assert_eq!(p.output(&g), output(&before[at..at + SNP_VMPCK_LEN]));
        }
        assert!(taken >= 40 && refused >= 40, "{taken} {refused}");
    }

    #[test]
    fn seeded_output_ranges() {
        let mut seed = Seed::new();
        let p = Probe::new(&link(&emit(&lower(PROBE)).0));
        let before = page(&mut seed, 2, 0);
        for trial in 0..80 {
            let (dst, len) = match trial % 4 {
                0 => (p.dst, seed.pick(&[0, 1, 31, 33, 64, u64::MAX])),
                1 => (p.dst, seed.next() | 1),
                // Every overlap with the page, from one byte at each end.
                2 => (p.secrets - 31 + seed.below(PAGE + 31), LEN),
                _ => (u64::MAX - seed.below(LEN), LEN),
            };
            let mut g = p.enter(&before, seed.byte() % 4, dst, len);
            assert_eq!(untouched(&p, &mut g, dst, len), Ok(()), "{dst:#x} {len}");
            assert!(!returned(&g));
            assert_eq!(p.output(&g), [FILL; 34]);
            assert!(p.page(&g) == before);
        }
        // Both neighbours of the page are valid ranges. The guard logic must
        // accept them, so the call continues to the header.
        for dst in [p.secrets - LEN, p.secrets + PAGE] {
            let mut g = p.enter(&before, 4, dst, LEN);
            while !g.reads.iter().any(|r| p.touches_secrets(r.0, r.1)) {
                assert_eq!(g.step(), None, "{dst:#x}");
            }
        }
    }
    /// Run to the end and stop at the first access that a guard must prevent.
    fn untouched(p: &Probe, g: &mut Guest, dst: u64, len: u64) -> Result<(), MutantFail> {
        for _ in 0..10_000 {
            let stop = g.step();
            if g.reads.iter().any(|r| p.touches_secrets(r.0, r.1)) {
                let what = "Secrets read";
                return Err(MutantFail::Touched { what, len });
            }
            let output = |a: u64| a.wrapping_sub(dst) < LEN;
            if g.writes
                .iter()
                .any(|w| p.touches_secrets(w.0, w.1) || output(w.0))
            {
                let what = "write";
                return Err(MutantFail::Touched { what, len });
            }
            if let Some(stop) = stop {
                assert_eq!(stop, Stop::Returned);
                return Ok(());
            }
        }
        panic!("instruction limit")
    }

    /// One complete extraction from slot 1.
    fn extraction(image: &[u8], page: &Page) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        let mut g = p.enter(page, 1, p.dst, LEN);
        assert_eq!(g.run(), Stop::Returned);
        assert!(returned(&g));
        assert_eq!(p.output(&g), output(&page[SLOTS[1]..SLOTS[2]]));
        if let Some(at) = p.page(&g)[SLOTS[1]..SLOTS[2]].iter().position(|&b| b != 0) {
            return Err(MutantFail::SlotResidue { offset: at });
        }
        Ok(())
    }
    /// A second call must fail, whatever the slot holds.
    fn one_shot(image: &[u8], page: &Page) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        let mut g = p.enter(page, 1, p.dst, LEN);
        assert_eq!(g.run(), Stop::Returned);
        assert!(returned(&g));
        let mut g = p.again(&mut g, 1);
        assert_eq!(g.run(), Stop::Returned);
        if returned(&g) {
            return Err(MutantFail::Reused);
        }
        Ok(())
    }
    /// Valid headers give a key and one invalid header does not.
    fn header(
        image: &[u8],
        valid: &Page,
        id: u8,
        version: u32,
        imi_en: u32,
    ) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        for (id, version, imi_en, ok) in [
            (3, 2, 2, true),
            (0, 5, 0, true),
            (id, version, imi_en, false),
        ] {
            let mut page = *valid;
            page[SNP_SECRETS_OFF_VERSION..][..4].copy_from_slice(&version.to_le_bytes());
            page[SNP_SECRETS_OFF_IMI_EN..][..4].copy_from_slice(&imi_en.to_le_bytes());
            let mut g = p.enter(&page, id, p.dst, LEN);
            assert_eq!(g.run(), Stop::Returned);
            if ok {
                assert!(returned(&g));
                continue;
            }
            if returned(&g) {
                return Err(MutantFail::Accepted {
                    id,
                    version,
                    imi_en,
                });
            }
            let out = p.output(&g);
            if let Some(offset) = out[1..=SNP_VMPCK_LEN].iter().position(|&b| b != 0) {
                return Err(MutantFail::StaleOutput { offset });
            }
            assert_eq!(out, output(&[0; 32]));
        }
        Ok(())
    }

    /// The same steps in the MLIR, along its def-use edges.
    fn mlir_contract(ml: &str) -> Result<(), MutantFail> {
        use flow::{args, compare, count, disjuncts, is};
        let g = ssa::Graph::new(ml);
        let branches = flow::branches(&g);
        let [(first, safe), (second, valid), (third, nonzero)] = branches[..] else {
            panic!("{branches:?}")
        };
        let regions = flow::regions(&g);
        let taken = [(first, true), (second, true), (third, true)];
        let empty = [(first, true), (second, true), (third, false)];
        let refused = [(first, true), (second, false)];
        let n = |v: &str, c: i64| g.is(v, c, "i64");
        let secrets = |v: &str| {
            g.def_by(v, "llvm.mlir.addressof")
                .is_some_and(|op| op.rest.starts_with("@__silex_snp_secrets "))
        };
        let base = |v: &str| args(&g, v, "llvm.ptrtoint").is_some_and(|a| secrets(a[0]));
        let guard = g.conjuncts(safe);
        // The output address is the right side of the wrap check.
        let nowrap = guard.iter().find_map(|op| compare(op, "uge"));
        let dst = nowrap.map_or("", |a| a[1]);
        let end = |v: &str| is(&g, v, "arith.addi", dst, |b| n(b, 32));
        let disjoint = guard
            .iter()
            .filter(|op| op.name == "arith.ori")
            .filter(|op| {
                let sides: Vec<_> = op.args.iter().flat_map(|v| disjuncts(&g, v)).collect();
                let limit = |v: &str| {
                    args(&g, v, "arith.addi").is_some_and(|a| base(a[0]) && n(a[1], 4_096))
                };
                sides.len() == 2
                    && count(&sides, "ule", |a, b| end(a) && base(b)) == 1
                    && count(&sides, "uge", |a, b| a == dst && limit(b)) == 1
            })
            .count();
        let header = g.conjuncts(valid);
        let field = |v: &str, at: usize| {
            g.def(v).is_some_and(|op| {
                flow::volatile_load(op)
                    && if at == 0 {
                        secrets(op.args[0])
                    } else {
                        g.field(op.args[0])
                            .is_some_and(|(p, o)| secrets(p) && o == at)
                    }
            })
        };
        let word = |v: &str, c: i64| g.is(v, c, "i32");
        let version = count(&header, "uge", |a, b| field(a, 0) && word(b, 2))
            + count(&header, "ule", |a, b| field(a, 0) && word(b, 5));
        let imi_en = count(&header, "eq", |a, b| {
            word(b, 0) && args(&g, a, "arith.andi").is_some_and(|a| field(a[0], 4) && word(a[1], 1))
        });
        let id = count(&header, "ule", |_, b| g.is(b, 3, "i8"));
        // The volatile stores that one branch always runs.
        let stores = |path: &[(usize, bool)]| -> Vec<&ssa::Op<'_>> {
            (0..g.ops.len())
                .filter(|&i| regions[i] == path && g.ops[i].volatile_store())
                .map(|i| &g.ops[i])
                .collect()
        };
        let output = |v: &str| args(&g, v, "llvm.inttoptr").is_some_and(|a| a[0] == dst);
        // Follow each key word from the slot to the output.
        let mut slots = std::collections::BTreeSet::new();
        let copied: std::collections::BTreeSet<_> = stores(&taken)
            .iter()
            .filter_map(|op| {
                let load = g.def(op.args[0]).filter(|d| flow::volatile_load(d))?;
                let (slot, from) = g.field(load.args[0]).unwrap();
                let (out, to) = g.field(op.args[1]).unwrap();
                slots.insert(slot);
                (from == to && output(out)).then_some(to)
            })
            .collect();
        assert_eq!(slots.len(), 1, "{slots:?}");
        // The number of different key words that one branch clears. A second
        // store to the same word does not count.
        let zeroed = |path: &[(usize, bool)], base: &dyn Fn(&str) -> bool| {
            let cleared: std::collections::BTreeSet<_> = stores(path)
                .iter()
                .filter(|op| n(op.args[0], 0))
                .filter_map(|op| g.field(op.args[1]))
                .filter(|(p, _)| base(p))
                .map(|(_, offset)| offset)
                .collect();
            WORDS.iter().filter(|w| cleared.contains(w)).count()
        };
        let used = g.conjuncts(nonzero);
        let words = used
            .iter()
            .filter_map(|op| compare(op, "ne"))
            .filter(|a| n(a[1], 0))
            .flat_map(|a| disjuncts(&g, a[0]))
            .filter(|op| flow::volatile_load(op))
            .filter_map(|op| g.field(op.args[0]))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let yields = g.ops.iter().filter(|op| op.name == "scf.yield");
        let success = yields.filter(|op| g.is(op.args[0], 1, "i8")).count();
        let sites = [
            ("early access", flow::accesses(&g, first), 0),
            ("length", count(&guard, "eq", |_, b| n(b, 32)), 1),
            ("wrap", count(&guard, "uge", |a, _| end(a)), 1),
            ("disjoint", disjoint, 1),
            ("version", version, 2),
            ("IMI_EN", imi_en, 1),
            ("key number", id, 1),
            ("key words", words, 4),
            ("copy", copied.len(), 4),
            ("slot wipe", zeroed(&taken, &|p| slots.contains(p)), 4),
            // Each failure branch clears the output.
            ("empty slot output wipe", zeroed(&empty, &output), 4),
            ("refused output wipe", zeroed(&refused, &output), 4),
            ("success", success, 1),
        ];
        flow::first_error(&sites).map_or(Ok(()), |(site, found)| {
            Err(MutantFail::Mlir { site, found })
        })
    }
    fn kill_mlir(name: &str, good: &String, bad: &String, site: &'static str, found: usize) {
        killed(
            &format!("{name}, MLIR"),
            good,
            bad,
            |m| mlir_contract(m),
            &MutantFail::Mlir { site, found },
        );
    }

    /// The Secrets page is writable only if an object refers to it. The CPUID
    /// page after it is never writable.
    fn mapping(image: &[u8], used: bool) -> Result<(), MutantFail> {
        let g = Guest::vp(image, vp(1, 0));
        let at = g.secrets.unwrap();
        let private = 1 << 63 | 1 << SEV_SNP_CBIT_POS;
        assert_eq!(g.leaves[&(at + PAGE)], private | (at + PAGE) | 1);
        let bits = g.leaves[&at] ^ (private | at);
        assert!(bits == 1 || bits == 3, "{bits:#x}");
        let writable = bits == 3;
        if writable != used {
            return Err(MutantFail::SecretsPage { writable });
        }
        Ok(())
    }
    #[test]
    fn m147_02_secrets_page_permissions() {
        let _seed = Seed::new();
        let flags = ["--boot-format=igvm", "--boot-tee=sev-snp"];
        let unused = image(M134_BASELINE_SOURCE, &flags);
        let used = link(&emit(&lower(PROBE)).0);
        // Change the page table entry in the image file.
        for (image, bits) in [(&unused, 1u64), (&used, 3)] {
            let at = Guest::vp(image, vp(1, 0)).secrets.unwrap();
            let entry = (1 << 63 | 1 << SEV_SNP_CBIT_POS | at | bits).to_le_bytes();
            let found: Vec<_> = (0..image.len())
                .filter(|&i| image[i..].starts_with(&entry))
                .collect();
            let [offset] = found[..] else {
                panic!("{found:?}")
            };
            let mut bad = image.clone();
            bad[offset] ^= 2;
            killed(
                &format!("M147-02 Secrets page bits {bits} changed"),
                image,
                &bad,
                |i| mapping(i, bits == 3),
                &MutantFail::SecretsPage {
                    writable: bits == 1,
                },
            );
        }
        // The optimizer removes a dead call, but the anchor keeps the symbol.
        let dead = "fn main(let u:cap Unsafe){var key:[u8;32]@enclave=[0u8;32];if false{tee_snp_take_vmpck(0u8,inout key[..]);}}";
        let ll = emit(&lower(dead)).0;
        let anchor = r#"asm sideeffect "", "r"(ptr @__silex_snp_secrets)"#;
        killed(
            "M147-02 no relocation anchor in a dead branch",
            &link(&ll),
            &link(&remove(&ll, 1, |l| l.contains(anchor))),
            |i| mapping(i, true),
            &MutantFail::SecretsPage { writable: false },
        );
    }
    #[test]
    fn m147_03_output_guard() {
        let mut seed = Seed::new();
        let before = page(&mut seed, 2, 0);
        let (ll, ml) = emit(&lower(PROBE));
        let good = link(&ll);
        let p = Probe::new(&good);
        let inside = p.secrets + seed.below(PAGE);
        let short = seed.pick(&[0, 1, 31, 33]);
        for (what, name, site, dst, len) in [
            ("overlap check", "apart", "disjoint", inside, LEN),
            ("length check", "size", "length", p.dst, short),
            ("wrap check", "nowrap", "wrap", u64::MAX - 31, LEN),
        ] {
            let [bad, bad_ml] = always([&ll, &ml], name);
            let name = format!("M147-03 no {what}");
            let what = "Secrets read";
            killed(
                &name,
                &good,
                &link(&bad),
                |image| {
                    let p = Probe::new(image);
                    untouched(&p, &mut p.enter(&before, 0, dst, len), dst, len)
                },
                &MutantFail::Touched { what, len },
            );
            kill_mlir(&name, &ml, &bad_ml, site, 0);
        }
    }
    #[test]
    fn m147_04_one_shot_wipe_and_header() {
        let mut seed = Seed::new();
        let valid = page(&mut seed, 2, 0);
        let (ll, ml) = emit(&lower(PROBE));
        let good = link(&ll);
        // The zero stores to the slot, one at a time and all together.
        let cut = |text: &str, offsets: &[usize]| {
            remove(text, offsets.len(), |l| {
                l.contains("store volatile")
                    && (l.contains("i64 0,") || l.contains("zero,"))
                    && offsets.iter().any(|o| mentions(l, &format!("s{o}")))
            })
        };
        for offset in [0, 8, 16, 24] {
            let name = format!("M147-04 no wipe of slot bytes {offset}..{}", offset + 8);
            killed(
                &name,
                &good,
                &link(&cut(&ll, &[offset])),
                |i| extraction(i, &valid),
                &MutantFail::SlotResidue { offset },
            );
            kill_mlir(&name, &ml, &cut(&ml, &[offset]), "slot wipe", 3);
        }
        killed(
            "M147-04 no wipe of the slot",
            &good,
            &link(&cut(&ll, &[0, 8, 16, 24])),
            |i| one_shot(i, &valid),
            &MutantFail::Reused,
        );
        let i32_const = |text: &str, name: &str, from: u32, to: u32| {
            tweak(text, name, &format!(", {from}"), &format!(", {to}"))
        };
        let ml_const = |name: &str, from: u32, to: u32| {
            tweak(
                &ml,
                name,
                &format!("constant {from} "),
                &format!("constant {to} "),
            )
        };
        let imi_en = u32::try_from(seed.below(1 << 31)).unwrap() << 1 | 1;
        for (what, bad, bad_ml, site, found, case) in [
            (
                "version 1",
                i32_const(&ll, "min", 2, 1),
                ml_const("c2", 2, 1),
                "version",
                1,
                (0, 1, 0),
            ),
            (
                "version 6",
                i32_const(&ll, "max", 5, 6),
                ml_const("c5", 5, 6),
                "version",
                1,
                (0, 6, 0),
            ),
            (
                "IMI_EN",
                i32_const(&ll, "bit", 1, 0),
                ml_const("c1", 1, 0),
                "IMI_EN",
                0,
                (0, 2, imi_en),
            ),
            (
                "key number 4",
                i32_const(&ll, "validid", 3, 4),
                ml_const("last", 3, 4),
                "key number",
                0,
                (4, 2, 0),
            ),
        ] {
            let (id, version, imi_en) = case;
            let name = format!("M147-04 accepts {what}");
            killed(
                &name,
                &good,
                &link(&bad),
                |i| header(i, &valid, id, version, imi_en),
                &MutantFail::Accepted {
                    id,
                    version,
                    imi_en,
                },
            );
            kill_mlir(&name, &ml, &bad_ml, site, found);
        }
        let stale = |text: &str, count: usize| {
            remove(text, count, |l| {
                l.contains("store volatile")
                    && (l.contains("i64 0,") || l.contains("zero,"))
                    && [0, 8, 16, 24].iter().any(|o| mentions(l, &format!("d{o}")))
            })
        };
        let name = "M147-04 no wipe of a refused output";
        killed(
            name,
            &good,
            &link(&stale(&ll, 4)),
            |i| header(i, &valid, 0, 1, 0),
            &MutantFail::StaleOutput { offset: 0 },
        );
        kill_mlir(name, &ml, &stale(&ml, 8), "empty slot output wipe", 0);
    }
    /// Four stores that do not clear four different words are not a wipe.
    #[test]
    fn m147_04_redirected_wipes() {
        let mut seed = Seed::new();
        let valid = page(&mut seed, 2, 0);
        let (ll, ml) = emit(&lower(PROBE));
        let good = link(&ll);
        // Send zero store number `nth` for the pointer `from` to `to` instead.
        let redirect = |text: &str, from: &str, to: &str, nth: usize| {
            let zero = |l: &str| {
                l.contains("store volatile")
                    && (l.contains("i64 0,") || l.contains("zero,"))
                    && mentions(l, from)
            };
            let (at, line) = text
                .lines()
                .enumerate()
                .filter(|(_, l)| zero(l))
                .nth(nth)
                .unwrap();
            let old = line.split([' ', ',']).find(|w| super::local(w) == from);
            let old = old.unwrap();
            let new = format!("{}{to}", old.strip_suffix(from).unwrap());
            let mut lines: Vec<_> = text.lines().map(str::to_owned).collect();
            lines[at] = super::swap(line, old, &new);
            lines.join("\n") + "\n"
        };
        for offset in [8, 16, 24] {
            let (from, to) = (format!("s{offset}"), "s0");
            let name = format!("M147-04 slot wipe of byte {offset} goes to byte 0");
            killed(
                &name,
                &good,
                &link(&redirect(&ll, &from, to, 0)),
                |i| extraction(i, &valid),
                &MutantFail::SlotResidue { offset },
            );
            kill_mlir(&name, &ml, &redirect(&ml, &from, to, 0), "slot wipe", 3);
        }
        // Both failure paths of the LLVM IR share one block. The MLIR has two.
        let name = "M147-04 output wipe of byte 8 goes to byte 0";
        killed(
            name,
            &good,
            &link(&redirect(&ll, "d8", "d0", 0)),
            |i| header(i, &valid, 0, 1, 0),
            &MutantFail::StaleOutput { offset: 8 },
        );
        for (nth, site) in ["empty slot output wipe", "refused output wipe"]
            .into_iter()
            .enumerate()
        {
            let bad = redirect(&ml, "d8", "d0", nth);
            kill_mlir(&format!("{name}, {site}"), &ml, &bad, site, 3);
        }
    }
    /// New value names change nothing, and a changed edge is still found.
    #[test]
    fn m147_16_mlir_take_vmpck() {
        let _seed = Seed::new();
        let ml = emit(&lower(PROBE)).1;
        probe_mlir(&ml);
        let renamed = ssa::rename(&ml);
        assert!(!renamed.contains("nonzero") && !renamed.contains("range"));
        assert_eq!(mlir_contract(&renamed), Ok(()));
        for (what, bad, site, found) in [
            (
                "or for a guard",
                tweak(&ml, "range", "andi", "ori"),
                "wrap",
                0,
            ),
            (
                "signed version compare",
                tweak(&ml, "max", "ule", "sle"),
                "version",
                1,
            ),
            (
                "one key word unchecked",
                tweak(&ml, "hi", "w24", "w16"),
                "key words",
                3,
            ),
            (
                "success for an empty slot",
                {
                    let at = ml.rfind("scf.yield").unwrap();
                    let (before, after) = ml.split_at(at);
                    format!("{before}{}", after.replacen("no :", "yes :", 1))
                },
                "success",
                2,
            ),
        ] {
            let bad = ssa::rename(&bad);
            kill_mlir(
                &format!("M147-16 take, {what}"),
                &renamed,
                &bad,
                site,
                found,
            );
        }
    }
}

/// `tee_snp_extended_guest_request` (M145).
mod extended {
    use super::machine::snp::{Guest, Stop};
    use super::tee_abi_ref::*;
    use super::{
        PAGE, Seed, always, compile, edit, emit, flow, image, killed, lower, mentions, overlaps,
        probe_mlir, remove, ssa, swap, tweak, vp,
    };
    use silex_codegen_mlir::boot_image::{Format, Windows, build_with_windows};
    use std::sync::{Arc, Mutex};

    /// One variant for each assertion that can kill a mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// The guest sent overlapping pages to the host.
        OverlapSent { pair: &'static str },
        /// The guest refused two ranges that only touch.
        AdjacentRefused { pair: &'static str },
        /// The host sees other valid GHCB fields.
        ValidBitmap { low: u64, high: u64 },
        /// `out[2]` is not zero after a reply that gives no size.
        SizeHint { info2: u64 },
        /// A GHCB field was not cleared after the exit.
        ScrubMissing { offset: usize },
        /// The MLIR emitter lost one part of the same contract.
        Mlir { site: &'static str, found: usize },
    }

    pub const PROBE: &str = "fn request(inout dma:MutSlice[u8]@dma_shared,copy a:usize,copy b:usize,copy c:usize,copy n:usize,inout dst:MutSlice[u64],let u:cap Unsafe)->u64{tee_snp_extended_guest_request(inout dma,a,b,c,n,inout dst)}";
    const SIZE: u64 = 8 * PAGE;
    const ENOSPC: u64 = SNP_GUEST_VMM_ERR_INVALID_LEN;
    const VMGEXIT: &str = ".byte 0xf3, 0x0f, 0x01, 0xd9";
    /// The fields that both scrubs clear.
    const SCRUBBED: [usize; 9] = [
        GHCB_OFF_SHARED_BUFFER,
        GHCB_OFF_VALID_BITMAP,
        GHCB_OFF_VALID_BITMAP + 8,
        GHCB_OFF_SW_EXIT_CODE,
        GHCB_OFF_SW_EXIT_INFO_1,
        GHCB_OFF_SW_EXIT_INFO_2,
        GHCB_OFF_SW_SCRATCH,
        GHCB_OFF_RAX,
        GHCB_OFF_RBX,
    ];

    /// Byte offsets of the request, the response and the certificates, and the
    /// number of certificate pages.
    #[derive(Clone, Copy, Debug)]
    struct Args {
        req: u64,
        resp: u64,
        certs: u64,
        pages: u64,
    }
    struct Probe {
        entry: Guest,
        ghcb: u64,
        dma: u64,
        out: u64,
    }
    impl Probe {
        fn new(image: &[u8]) -> Self {
            let mut entry = Guest::vp(image, vp(1, 0));
            assert_eq!(entry.run(), Stop::Main);
            Self {
                ghcb: entry.registered.unwrap(),
                dma: entry.r[7],
                out: entry.r[4] - 1_024,
                entry,
            }
        }
        fn enter(&self, a: Args, out: [u64; 2]) -> Guest {
            self.enter_at(self.dma, a, out)
        }
        fn enter_at(&self, dma: u64, a: Args, out: [u64; 2]) -> Guest {
            let mut g = self.entry.clone();
            for i in 0..3 {
                g.store(self.out + 8 * i, 8, 111 + i);
            }
            // The last two arguments are on the stack above the return address.
            let ret = g.load(g.r[4], 8);
            g.r[4] -= 16;
            for (i, v) in [ret, out[0], out[1]].into_iter().enumerate() {
                g.store(g.r[4] + 8 * i as u64, 8, v);
            }
            let args = [dma, SIZE, a.req, a.resp, a.certs, a.pages];
            for (r, v) in [7, 6, 2, 1, 8, 9].into_iter().zip(args) {
                g.r[r] = v;
            }
            g.writes.clear();
            g.reads.clear();
            g.requests.clear();
            g
        }
        fn words(&self, g: &Guest) -> [u64; 3] {
            [0, 8, 16].map(|i| g.load(self.out + i, 8))
        }
        fn field(&self, g: &Guest, offset: usize) -> u64 {
            g.load(self.ghcb + offset as u64, 8)
        }
        /// Stop at the last store before the exit. The interpreter panics on an
        /// invalid request, and this gate accepts only typed failures. `false`
        /// means that the guest refused the arguments.
        fn sends(&self, g: &mut Guest) -> bool {
            let last = self.ghcb + GHCB_OFF_VALID_BITMAP_BYTE14 as u64;
            loop {
                let stop = g.step();
                if g.writes.last().is_some_and(|w| w.0 == last) {
                    return true;
                }
                if let Some(stop) = stop {
                    assert_eq!((stop, g.r[0]), (Stop::Returned, u64::MAX));
                    assert!(g.requests.is_empty());
                    return false;
                }
            }
        }
        fn scrubbed(&self, g: &Guest) -> Result<(), MutantFail> {
            let last = self.ghcb + GHCB_OFF_VALID_BITMAP_BYTE14 as u64;
            let sent = g.writes.iter().position(|w| w.0 == last).unwrap();
            for offset in SCRUBBED {
                let store = (self.ghcb + offset as u64, 8, 0);
                if !g.writes[sent..].contains(&store) {
                    return Err(MutantFail::ScrubMissing { offset });
                }
                assert_eq!(self.field(g, offset), 0);
            }
            Ok(())
        }
    }
    fn link(ll: &str) -> Vec<u8> {
        let mut w = Windows::default();
        w.set_dma(SIZE).unwrap();
        let object = vec![("m".into(), compile(ll))];
        build_with_windows(&object, Format::IgvmSevSnp, 16_384, w).unwrap()
    }
    fn read(g: &Guest, at: u64, len: usize) -> Vec<u8> {
        (0..len as u64)
            .map(|i| u8::try_from(g.load(at + i, 1)).unwrap())
            .collect()
    }

    #[test]
    fn seeded_transport() {
        let mut seed = Seed::new();
        let p = Probe::new(&link(&emit(&lower(PROBE)).0));
        let (mut sent, mut refused) = (0, 0);
        for trial in 0..240 {
            let mut a = Args {
                req: seed.below(8) * PAGE,
                resp: seed.below(8) * PAGE,
                certs: seed.below(8) * PAGE,
                pages: 1 + seed.below(3),
            };
            match trial % 6 {
                0 => a.pages = seed.pick(&[0, 9, 512, 513, 1 << 52, u64::MAX]),
                1 => {
                    let any = 1 + seed.below(PAGE - 1);
                    let wrong =
                        seed.pick(&[any, SIZE, SIZE - PAGE + 1, PAGE.wrapping_neg(), u64::MAX]);
                    match seed.below(3) {
                        0 => a.req = wrong,
                        1 => a.resp = wrong,
                        _ => a.certs = wrong,
                    }
                }
                // Always valid, so no seed can miss the quota below.
                2 => {
                    a.certs = seed.below(4) * PAGE;
                    a.req = a.certs + a.pages * PAGE;
                    a.resp = a.req + PAGE;
                }
                _ => {}
            }
            let bytes = u128::from(a.pages) * u128::from(PAGE);
            let fits = |at: u64, n: u128| u128::from(at) + n <= u128::from(SIZE);
            let page = u128::from(PAGE);
            let valid = [a.req, a.resp, a.certs].iter().all(|v| v % PAGE == 0)
                && (1..=512).contains(&a.pages)
                && fits(a.req, page)
                && fits(a.resp, page)
                && fits(a.certs, bytes)
                && a.req != a.resp
                && !overlaps(a.certs, a.pages * PAGE, a.req, PAGE)
                && !overlaps(a.certs, a.pages * PAGE, a.resp, PAGE);
            let label = format!("trial {trial}: {a:x?}");
            let mut g = p.enter(a, [p.out, 3]);
            if !valid {
                refused += 1;
                assert_eq!(g.run(), Stop::Returned, "{label}");
                assert_eq!(g.r[0], u64::MAX, "{label}");
                assert!(g.requests.is_empty(), "{label}");
                assert_eq!(p.words(&g), [0; 3], "{label}");
                continue;
            }
            sent += 1;
            let info2 = match seed.below(7) {
                0 | 1 => 0,
                2 | 3 => ENOSPC,
                4 => ENOSPC | (1 + seed.below(0xffff_ffff)),
                5 => SNP_GUEST_VMM_ERR_BUSY,
                _ => seed.next(),
            };
            let (rbx, response) = (seed.next() | 1, seed.bytes::<4096>());
            let certs: Vec<u8> = seed.bytes::<200>().to_vec();
            let reply = certs.clone();
            g.on_extended = Some(Arc::new(move |_, _| (response, reply.clone(), info2, rbx)));
            assert_eq!(g.run(), Stop::Returned, "{label}");
            assert_eq!(g.r[0], 0, "{label}");
            let code = GHCB_SW_EXITCODE_SNP_EXT_GUEST_REQUEST;
            let [req, resp] = [p.dma + a.req, p.dma + a.resp];
            assert_eq!(g.calls, [[code, req, resp, 0, 0]], "{label}");
            let size = if info2 == ENOSPC { rbx } else { 0 };
            assert_eq!(p.words(&g), [req, info2, size], "{label}");
            assert!(read(&g, resp, 4_096) == response, "{label}");
            assert_eq!(read(&g, p.dma + a.certs, 200), certs, "{label}");
            assert_eq!(p.scrubbed(&g), Ok(()), "{label}");
            // The guest itself writes nothing to the shared window.
            let window = p.dma..p.dma + SIZE;
            assert!(!g.writes.iter().any(|w| window.contains(&w.0)), "{label}");
        }
        assert!(sent >= 40 && refused >= 40, "{sent} {refused}");
        // A short output is refused before any access to the GHCB pointer.
        for len in [0, 1, 2, 1 << 61, (1 << 61) + seed.below(1 << 60)] {
            let mut g = p.enter(CONTROL, [p.out, len]);
            assert_eq!(g.run(), Stop::Returned);
            assert_eq!(g.r[0], u64::MAX);
            assert!(g.requests.is_empty() && g.calls.is_empty());
            let ranges = [
                (g.gs, 16),
                (p.out, 24),
                (p.dma, SIZE),
                (p.ghcb - PAGE, 3 * PAGE),
            ];
            let hit = |a: u64, n: usize| ranges.iter().any(|&(b, m)| overlaps(a, n as u64, b, m));
            assert!(!g.reads.iter().any(|r| hit(r.0, r.1)), "{len}");
            assert!(!g.writes.iter().any(|w| hit(w.0, w.1)), "{len}");
        }
    }

    /// The documented retry policy: resend the same page, with strictly more
    /// certificate pages, inside the window and a bounded number of times.
    #[test]
    fn seeded_enospc_retries() {
        const TRIES: usize = 4;
        const ROOM: u64 = SIZE / PAGE - 2;
        const OTHER: u64 = ENOSPC | 0x16;
        /// A name, the replies of the host, and the page counts that the guest
        /// must send.
        type Host = (&'static str, &'static [(u64, u64)], &'static [u64]);
        let mut seed = Seed::new();
        let guest = image(
            "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
 let u=cap_unsafe(root);
 var words=[0u64;3];
 var pages=1usize;
 var tries=0u32;
 while tries<4u32 {
  if tee_snp_extended_guest_request(inout dma,0usize,4096usize,8192usize,pages,inout words[..])!=0u64 {trap();}
  if words[1]!=4294967296u64 {return;}
  let need=words[2];
  if need<=(pages as u64) || need>6u64 || need>512u64 {return;}
  pages=need as usize;
  tries=tries+1u32;
 }
}",
            &[
                "--boot-format=igvm",
                "--boot-tee=sev-snp",
                "--boot-dma-shared=32768",
            ],
        );
        let mut entry = Guest::vp(&guest, vp(1, 0));
        assert_eq!(entry.run(), Stop::Main);
        // One host for each retry depth and each reason to stop. The seed does
        // not select any of them.
        let named: [Host; 13] = [
            ("depth 1, success", &[(0, 2)], &[1]),
            ("depth 1, other error", &[(OTHER, 2)], &[1]),
            ("depth 1, zero pages", &[(ENOSPC, 0)], &[1]),
            ("depth 1, same size", &[(ENOSPC, 1)], &[1]),
            ("depth 1, above the window", &[(ENOSPC, ROOM + 1)], &[1]),
            ("depth 1, 513 pages", &[(ENOSPC, 513)], &[1]),
            ("depth 1, u64::MAX pages", &[(ENOSPC, u64::MAX)], &[1]),
            ("depth 2, success", &[(ENOSPC, 2), (0, 3)], &[1, 2]),
            (
                "depth 2, full window",
                &[(ENOSPC, ROOM), (0, 0)],
                &[1, ROOM],
            ),
            ("depth 2, fewer pages", &[(ENOSPC, 3), (ENOSPC, 2)], &[1, 3]),
            (
                "depth 3, success",
                &[(ENOSPC, 2), (ENOSPC, 3), (0, 4)],
                &[1, 2, 3],
            ),
            (
                "depth 4, success",
                &[(ENOSPC, 2), (ENOSPC, 3), (ENOSPC, 4), (0, 5)],
                &[1, 2, 3, 4],
            ),
            (
                "depth 4, limit",
                &[(ENOSPC, 2), (ENOSPC, 3), (ENOSPC, 4), (ENOSPC, 5)],
                &[1, 2, 3, 4],
            ),
        ];
        let model = |replies: &[(u64, u64)]| {
            let mut expected = vec![1];
            for &(info2, need) in replies {
                let old = *expected.last().unwrap();
                if info2 != ENOSPC || need <= old || need > ROOM || expected.len() == TRIES {
                    break;
                }
                expected.push(need);
            }
            expected
        };
        let mut cases = vec![];
        let mut depths = std::collections::BTreeSet::new();
        for (name, replies, expected) in named {
            assert_eq!(model(replies), expected, "{name}");
            depths.insert(expected.len());
            cases.push((name.to_owned(), replies.to_vec()));
        }
        assert!(depths.into_iter().eq(1..=TRIES));
        for trial in 0..60 {
            // Honest hosts ask for a little more. Hostile hosts ask for the
            // same size, for less, for zero or for more than the window.
            let mut replies = vec![];
            let mut last = 1;
            for _ in 0..TRIES {
                let info2 = seed.pick(&[ENOSPC, ENOSPC, ENOSPC, ENOSPC, 0, OTHER]);
                let need = match seed.below(8) {
                    0 => seed.pick(&[0, last, ROOM + 1, 513, u64::MAX]),
                    _ => last + 1,
                };
                replies.push((info2, need));
                last = need.clamp(1, ROOM);
            }
            cases.push((format!("trial {trial}"), replies));
        }
        for (name, replies) in cases {
            let expected = model(&replies);
            let request = seed.bytes::<4096>();
            let mut g = entry.clone();
            for (i, w) in request.chunks_exact(8).enumerate() {
                let word = u64::from_le_bytes(w.try_into().unwrap());
                g.store(entry.r[7] + 8 * i as u64, 8, word);
            }
            let log = Arc::new(Mutex::new(vec![]));
            let calls = log.clone();
            let script = replies.clone();
            g.on_extended = Some(Arc::new(move |page, pages| {
                assert!(page == &request, "the retry sent other bytes");
                let mut calls = calls.lock().unwrap();
                let (info2, need) = script[calls.len()];
                calls.push(pages);
                ([0; 4096], vec![], info2, need)
            }));
            assert_eq!(g.run(), Stop::Returned, "{name}");
            assert_eq!(*log.lock().unwrap(), expected, "{name} {replies:x?}");
        }
    }

    const CONTROL: Args = Args {
        req: 0,
        resp: PAGE,
        certs: 2 * PAGE,
        pages: 2,
    };
    /// Every pair of ranges that overlaps by at least one page is refused.
    fn disjoint(image: &[u8]) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        assert!(p.sends(&mut p.enter(CONTROL, [p.out, 3])));
        let at = |req, resp, certs, pages| Args {
            req,
            resp,
            certs,
            pages,
        };
        for (pair, a) in [
            ("request/response", at(PAGE, PAGE, 2 * PAGE, 1)),
            ("certificates/request", at(3 * PAGE, 0, 2 * PAGE, 2)),
            ("certificates/response", at(0, 3 * PAGE, 2 * PAGE, 2)),
        ] {
            let mut g = p.enter(a, [p.out, 3]);
            if p.sends(&mut g) {
                return Err(MutantFail::OverlapSent { pair });
            }
            assert_eq!(p.words(&g), [0; 3]);
        }
        // The first page after the GHCB is a guard page of its own window.
        let mut g = p.enter_at(p.ghcb + PAGE, at(PAGE, 2 * PAGE, 0, 1), [p.out, 3]);
        if p.sends(&mut g) {
            let pair = "certificates/GHCB";
            return Err(MutantFail::OverlapSent { pair });
        }
        Ok(())
    }
    /// Ranges that touch without an overlap are valid.
    fn adjacent(image: &[u8]) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        for (pair, req, resp, certs) in [
            ("certificates, request", 4, 0, 2),
            ("request, certificates", 1, 7, 2),
            ("certificates, response", 0, 4, 2),
            ("response, certificates", 7, 1, 2),
        ] {
            let a = Args {
                req: req * PAGE,
                resp: resp * PAGE,
                certs: certs * PAGE,
                pages: 2,
            };
            if !p.sends(&mut p.enter(a, [p.out, 3])) {
                return Err(MutantFail::AdjacentRefused { pair });
            }
        }
        Ok(())
    }
    #[test]
    fn m147_05_three_way_page_overlap() {
        let _seed = Seed::new();
        let (ll, ml) = emit(&lower(PROBE));
        let good = link(&ll);
        for (pair, name, site, found) in [
            ("request/response", "distinct", "distinct", 0),
            ("certificates/request", "noreq", "disjoint", 1),
            ("certificates/response", "noresp", "disjoint", 1),
            ("certificates/GHCB", "apart", "GHCB window", 2),
        ] {
            let [bad, bad_ml] = always([&ll, &ml], name);
            let name = format!("M147-05 no {pair} check");
            killed(
                &name,
                &good,
                &link(&bad),
                |i| disjoint(i),
                &MutantFail::OverlapSent { pair },
            );
            kill_mlir(&name, &ml, &bad_ml, site, found);
        }
        for (pair, name, from, to) in [
            ("certificates, request", "leftreq", "ule", "ult"),
            ("request, certificates", "rightreq", "uge", "ugt"),
            ("certificates, response", "leftresp", "ule", "ult"),
            ("response, certificates", "rightresp", "uge", "ugt"),
        ] {
            let title = format!("M147-05 refuses adjacent {pair}");
            killed(
                &title,
                &good,
                &link(&tweak(&ll, name, from, to)),
                |i| adjacent(i),
                &MutantFail::AdjacentRefused { pair },
            );
            kill_mlir(&title, &ml, &tweak(&ml, name, from, to), "disjoint", 1);
        }
    }

    /// The exact GHCB fields, then every kind of reply.
    fn exchange(image: &[u8]) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        let mut g = p.enter(CONTROL, [p.out, 3]);
        assert!(p.sends(&mut g));
        let [low, high] = [0, 8].map(|o| p.field(&g, GHCB_OFF_VALID_BITMAP + o));
        if (low, high) != (GHCB_SNP_EXT_VALID_BITMAP_LO, GHCB_SNP_EXT_VALID_BITMAP_HI) {
            return Err(MutantFail::ValidBitmap { low, high });
        }
        assert_eq!(p.field(&g, GHCB_OFF_RAX), p.dma + CONTROL.certs);
        assert_eq!(p.field(&g, GHCB_OFF_RBX), CONTROL.pages);
        for info2 in [
            ENOSPC,
            ENOSPC | 0x16,
            SNP_GUEST_VMM_ERR_BUSY,
            0x16,
            0,
            u64::MAX,
        ] {
            let mut g = p.enter(CONTROL, [p.out, 3]);
            g.on_extended = Some(Arc::new(move |_, _| ([0; 4096], vec![], info2, 7)));
            assert_eq!(g.run(), Stop::Returned);
            assert_eq!(g.r[0], 0);
            let [info1, status, size] = p.words(&g);
            assert_eq!((info1, status), (p.dma, info2));
            if info2 == ENOSPC {
                assert_eq!(size, 7);
            } else if size != 0 {
                return Err(MutantFail::SizeHint { info2 });
            }
            p.scrubbed(&g)?;
        }
        Ok(())
    }
    #[test]
    fn m147_06_ghcb_fields_and_rbx() {
        let _seed = Seed::new();
        let (ll, ml) = emit(&lower(PROBE));
        let good = link(&ll);
        let (low, high) = (GHCB_SNP_EXT_VALID_BITMAP_LO, GHCB_SNP_EXT_VALID_BITMAP_HI);
        for (field, byte, wrong, low, high, constant) in [
            ("RAX", 128, 0, 0, high, "raxbit"),
            ("RBX", 8, 0, low, 0x1c << 48, "rbxbit"),
            ("RCX for RBX", 8, 2, low, 0x001c_0002_0000_0000, "rbxbit"),
            ("SW_SCRATCH", 28, 60, low, high | 0x20 << 48, "v1022"),
        ] {
            let bad = swap(
                &ll,
                &format!("store volatile i8 {byte},"),
                &format!("store volatile i8 {wrong},"),
            );
            let name = format!("M147-06 VALID_BITMAP {field}");
            let expected = MutantFail::ValidBitmap { low, high };
            killed(&name, &good, &link(&bad), |i| exchange(i), &expected);
            let from = format!("constant {byte} ");
            let bad = tweak(&ml, constant, &from, &format!("constant {wrong} "));
            kill_mlir(&name, &ml, &bad, "bitmap", 2);
        }
        // Compare only the VMM half of the word, and then accept every reply.
        let half = edit(
            &ll,
            1,
            |l| mentions(l, "retry") && l.contains(" = icmp "),
            |l| {
                let (lhs, rhs) = l.split_once(" = ").unwrap();
                let info2 = rhs.split([' ', ',']).nth(3).unwrap();
                Some(format!(
                    "  %half = lshr i64 {info2}, 32\n{lhs} = icmp eq i64 %half, 1"
                ))
            },
        );
        let half_ml = tweak(&ml, "retry", "eq,", "uge,");
        let [any, any_ml] = always([&ll, &ml], "retry");
        let info2 = ENOSPC | 0x16;
        for (what, bad, bad_ml) in [
            ("a firmware error", half, half_ml),
            ("any reply", any, any_ml),
        ] {
            let name = format!("M147-06 RBX published for {what}");
            killed(
                &name,
                &good,
                &link(&bad),
                |i| exchange(i),
                &MutantFail::SizeHint { info2 },
            );
            kill_mlir(&name, &ml, &bad_ml, "size hint", 0);
        }
        // Keep the scrub before the exit. Remove one store after it.
        let cut = |text: &str, offset: usize| {
            let at = text.find(VMGEXIT).unwrap();
            let (before, after) = text.split_at(text[..at].rfind('\n').unwrap() + 1);
            let after = remove(after, 1, |l| {
                l.contains("store volatile") && mentions(l, &format!("p{offset}"))
            });
            format!("{before}{after}")
        };
        for offset in SCRUBBED {
            let name = format!("M147-06 no scrub of {offset:#x}");
            killed(
                &name,
                &good,
                &link(&cut(&ll, offset)),
                |i| exchange(i),
                &MutantFail::ScrubMissing { offset },
            );
            kill_mlir(&name, &ml, &cut(&ml, offset), "scrub", 8);
        }
    }

    /// The same steps in the MLIR, from the GHCB address of `VMGEXIT`.
    fn mlir_contract(ml: &str) -> Result<(), MutantFail> {
        use flow::{args, compare, count, disjuncts, is};
        let g = ssa::Graph::new(ml);
        let exit = g.asm(VMGEXIT);
        let ghcb = g.ops[exit].args[0];
        let n = |v: &str, c: i64| g.is(v, c, "i64");
        let field = |pointer: &str| {
            let (page, offset) = g.field(pointer)?;
            (args(&g, page, "llvm.inttoptr")?[0] == ghcb).then_some(offset)
        };
        let stores = |ops: &[ssa::Op<'_>]| -> Vec<(usize, String)> {
            ops.iter()
                .filter(|op| op.volatile_store())
                .filter_map(|op| Some((field(op.args[1])?, op.args[0].to_owned())))
                .collect()
        };
        let (before, after) = (stores(&g.ops[..exit]), stores(&g.ops[exit..]));
        let sent = |offset: usize| {
            let last = before.iter().rfind(|s| s.0 == offset);
            last.map_or("", |s| s.1.as_str())
        };
        let bitmap = [
            (GHCB_OFF_VALID_BITMAP_BYTE7, 128),
            (GHCB_OFF_VALID_BITMAP_BYTE12, 8),
            (GHCB_OFF_VALID_BITMAP_BYTE14, 28),
        ];
        let bitmap = bitmap.iter().filter(|(o, v)| g.is(sent(*o), *v, "i8"));
        let scrub = SCRUBBED
            .iter()
            .filter(|&&o| after.iter().any(|s| s.0 == o && n(&s.1, 0)));
        let [req, resp] = [GHCB_OFF_SW_EXIT_INFO_1, GHCB_OFF_SW_EXIT_INFO_2].map(sent);
        let (certs, pages) = (sent(GHCB_OFF_RAX), sent(GHCB_OFF_RBX));
        let branches = flow::branches(&g);
        let (_, last) = *branches.iter().rfind(|b| b.0 < exit).unwrap();
        let guards = g.conjuncts(last);
        let distinct = count(&guards, "ne", |a, b| {
            [a, b] == [req, resp] || [a, b] == [resp, req]
        });
        let next = |v: &str, page: &str| is(&g, v, "arith.addi", page, |b| n(b, 4_096));
        let end = |v: &str| {
            is(&g, v, "arith.addi", certs, |b| {
                is(&g, b, "arith.shli", pages, |c| n(c, 12))
            })
        };
        // `end <= other` or `start >= limit` for each guarded range.
        let sides: Vec<Vec<_>> = guards
            .iter()
            .filter(|op| op.name == "arith.ori")
            .map(|op| op.args.iter().flat_map(|v| disjuncts(&g, v)).collect())
            .collect();
        let apart = |below: &dyn Fn(&str, &str) -> bool, above: &dyn Fn(&str, &str) -> bool| {
            sides
                .iter()
                .filter(|s| {
                    s.len() == 2 && count(s, "ule", below) == 1 && count(s, "uge", above) == 1
                })
                .count()
        };
        let disjoint: usize = [req, resp]
            .iter()
            .map(|page| {
                apart(&|a, b| end(a) && b == *page, &|a, b| {
                    a == certs && next(b, page)
                })
            })
            .sum();
        // The window starts one page below the symbol and ends one page above it.
        let symbol = |v: &str| args(&g, v, "llvm.ptrtoint").is_some();
        let low =
            |v: &str| args(&g, v, "arith.subi").is_some_and(|a| symbol(a[0]) && n(a[1], 4_096));
        let high = |v: &str| {
            args(&g, v, "arith.addi").is_some_and(|a| {
                n(a[1], 4_096) && args(&g, a[0], "arith.addi").is_some_and(|a| symbol(a[0]))
            })
        };
        let window: usize = [req, resp, certs]
            .iter()
            .map(|page| {
                let last = |v: &str| {
                    if *page == certs {
                        end(v)
                    } else {
                        next(v, page)
                    }
                };
                apart(&|a, b| last(a) && low(b), &|a, b| a == *page && high(b))
            })
            .sum();
        let aligned = count(&guards, "eq", |a, b| {
            n(b, 0)
                && [req, resp, certs]
                    .iter()
                    .any(|page| is(&g, a, "arith.andi", page, |m| n(m, 4_095)))
        });
        let bounds = count(&guards, "uge", |a, b| a == pages && n(b, 1))
            + count(&guards, "ule", |a, b| a == pages && n(b, 512));
        let short: Vec<_> = disjuncts(&g, branches[0].1);
        let length =
            count(&short, "ult", |_, b| n(b, 3)) + count(&short, "ugt", |_, b| n(b, (1 << 61) - 1));
        // `out[2]` takes RBX only if SW_EXITINFO2 is exactly 1 << 32.
        let loaded = |v: &str, offset: usize| {
            g.def(v)
                .is_some_and(|op| flow::volatile_load(op) && field(op.args[0]) == Some(offset))
        };
        let hint = g.ops[exit..]
            .iter()
            .filter(|op| op.volatile_store() && field(op.args[1]).is_none())
            .filter(|op| g.field(op.args[1]).is_some_and(|(_, offset)| offset == 16))
            .filter(|op| {
                args(&g, op.args[0], "arith.select").is_some_and(|a| {
                    let retry = g.def(a[0]).and_then(|op| compare(op, "eq"));
                    let exact = retry
                        .is_some_and(|c| loaded(c[0], GHCB_OFF_SW_EXIT_INFO_2) && n(c[1], 1 << 32));
                    exact && loaded(a[1], GHCB_OFF_RBX) && n(a[2], 0)
                })
            })
            .count();
        let code = n(sent(GHCB_OFF_SW_EXIT_CODE), 0x8000_0012);
        let checks = [
            ("early access", flow::accesses(&g, branches[0].0), 0),
            ("output length", length, 2),
            ("exit code", usize::from(code), 1),
            ("bitmap", bitmap.count(), 3),
            ("scrub", scrub.count(), SCRUBBED.len()),
            ("distinct", distinct, 1),
            ("disjoint", disjoint, 2),
            ("GHCB window", window, 3),
            ("aligned", aligned, 3),
            ("page count", bounds, 2),
            ("size hint", hint, 1),
        ];
        flow::first_error(&checks).map_or(Ok(()), |(site, found)| {
            Err(MutantFail::Mlir { site, found })
        })
    }
    fn kill_mlir(name: &str, good: &String, bad: &String, site: &'static str, found: usize) {
        killed(
            &format!("{name}, MLIR"),
            good,
            bad,
            |m| mlir_contract(m),
            &MutantFail::Mlir { site, found },
        );
    }
    /// New value names change nothing, and a changed edge is still found.
    #[test]
    fn m147_16_mlir_extended_request() {
        let _seed = Seed::new();
        let ml = emit(&lower(PROBE)).1;
        probe_mlir(&ml);
        let renamed = ssa::rename(&ml);
        assert!(!renamed.contains("retry") && !renamed.contains("noresp"));
        assert_eq!(mlir_contract(&renamed), Ok(()));
        for (what, name, from, to, site, found) in [
            ("standard exit code", "v912", "3666", "3665", "exit code", 0),
            ("513 pages", "c512", "512 ", "513 ", "page count", 1),
            ("either check", "separate", "andi", "ori", "disjoint", 0),
            (
                "two output words",
                "short",
                "c3 ",
                "c2 ",
                "output length",
                1,
            ),
            ("swapped size", "needed", "rbx", "info1", "size hint", 0),
            (
                "no request alignment",
                "reqbits",
                "4095",
                "4096",
                "aligned",
                2,
            ),
        ] {
            let bad = ssa::rename(&tweak(&ml, name, from, to));
            kill_mlir(
                &format!("M147-16 extended, {what}"),
                &renamed,
                &bad,
                site,
                found,
            );
        }
    }
}

/// `tee_tdx_get_quote` (M146).
mod get_quote {
    use super::machine::{
        TAG,
        snp::{Guest, Stop},
    };
    use super::tee_abi_ref::*;
    use super::{
        PAGE, Seed, always, compile, emit, flow, image, killed, lower, probe_mlir, ssa, swap,
        tweak, vp,
    };
    use silex_codegen_mlir::boot_image::{Format, Windows, build_with_windows};
    use std::sync::Arc;
    include!("common/tdx_get_quote.rs");

    /// One variant for each assertion that can kill a mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// `TDCALL` got another value in this register.
        Register { name: &'static str, found: u64 },
        /// An invalid buffer reached the host.
        Submitted { size: u64 },
        /// A failed call left a success value in `out[0]`.
        FailureHidden { status: u64, out: u64 },
        /// The guest did not read the reply of a finished request.
        CompletionMissed,
        /// The guest read the shared buffer again after its private copy.
        SecondSnapshot,
        /// The guest wrote to a range that the host can still use.
        QuarantineBroken { case: &'static str },
        /// The MLIR emitter lost one part of the same contract.
        Mlir { site: &'static str, found: usize },
    }

    pub const PROBE: &str = "fn request(inout dma:MutSlice[u8]@dma_shared,copy a:usize,copy b:usize,inout dst:MutSlice[u64],let u:cap Unsafe)->u64{tee_tdx_get_quote(inout dma,a,b,inout dst)}";
    const SIZE: u64 = 8 * PAGE;
    const TDCALL: u64 = 0xcc01_0f66;
    const MAX_BUFFER: u64 = 2_097_152;
    const CONSTRAINTS: &str = "={rax},={rcx},={r10},={r11},={r12},={r13},={r14},0,1,2,3,4,5,6,~{dirflag},~{fpsr},~{flags},~{memory}";

    struct Probe {
        entry: Guest,
        dma: u64,
        out: u64,
    }
    impl Probe {
        fn new(image: &[u8]) -> Self {
            let mut entry = Guest::vp(image, vp(1, 0));
            assert_eq!(entry.run(), Stop::Main);
            Self {
                dma: entry.r[7],
                out: entry.r[4] - 512,
                entry,
            }
        }
        fn enter(&self, args: [u64; 6]) -> Guest {
            let mut g = self.entry.clone();
            g.store(self.out, 8, 111);
            g.store(self.out + 8, 8, 222);
            for (r, v) in [7, 6, 2, 1, 8, 9].into_iter().zip(args) {
                g.r[r] = v;
            }
            g.writes.clear();
            g.reads.clear();
            g
        }
        fn call(&self, offset: u64, size: u64) -> Guest {
            self.enter([self.dma, SIZE, offset, size, self.out, 2])
        }
        fn words(&self, g: &Guest) -> [u64; 2] {
            [0, 8].map(|i| g.load(self.out + i, 8))
        }
    }
    /// Stop in front of the `TDCALL`. The interpreter panics on an invalid one.
    /// `false` means that the guest refused the arguments.
    fn submits(g: &mut Guest) -> bool {
        while g.load(g.ip, 4) != TDCALL {
            if let Some(stop) = g.step() {
                assert_eq!((stop, g.r[0]), (Stop::Returned, u64::MAX));
                return false;
            }
        }
        true
    }
    fn link(ll: &str) -> Vec<u8> {
        let mut w = Windows::default();
        w.set_dma(SIZE).unwrap();
        let object = vec![("m".into(), compile(ll))];
        build_with_windows(&object, Format::IgvmTdx, 16_384, w).unwrap()
    }

    #[test]
    fn seeded_transport() {
        let mut seed = Seed::new();
        let p = Probe::new(&link(&emit(&lower(PROBE)).0));
        let (mut sent, mut refused) = (0, 0);
        for trial in 0..240 {
            let mut offset = seed.below(8) * PAGE;
            let mut size = (1 + seed.below(8)) * PAGE;
            match trial % 5 {
                0 => size = seed.pick(&[0, 1, 4_095, 4_097, SIZE + PAGE, MAX_BUFFER + PAGE]),
                1 => {
                    let any = seed.next();
                    offset = seed.pick(&[1, any | 1, SIZE, any & !(PAGE - 1)]);
                }
                // Always valid, so no seed can miss the quota below.
                2 => offset = 0,
                _ => {}
            }
            let valid = (PAGE..=MAX_BUFFER).contains(&size)
                && size.is_multiple_of(PAGE)
                && offset.is_multiple_of(PAGE)
                && u128::from(offset) + u128::from(size) <= u128::from(SIZE);
            let label = format!("trial {trial}: {offset:#x} {size:#x}");
            // A module error can come with any value in R10, also with zero.
            let rax = seed.pick(&[0, 0, 1, 0xc000_0100_0000_0000, u64::MAX]);
            let any = seed.next();
            let r10 = seed.pick(&[0, 1, 1 << 63, any]);
            let mut g = p.call(offset, size);
            g.on_quote = Some(Arc::new(move |_| (rax, r10, None)));
            assert_eq!(g.run(), Stop::Returned, "{label}");
            if valid {
                sent += 1;
                assert_eq!(g.quotes, [(p.dma + offset, size)], "{label}");
                let word = if rax == 0 { r10 } else { u64::MAX };
                assert_eq!((g.r[0], p.words(&g)), (rax, [word, 222]), "{label}");
            } else {
                refused += 1;
                assert!(g.quotes.is_empty(), "{label}");
                assert_eq!((g.r[0], p.words(&g)), (u64::MAX, [u64::MAX, 222]));
            }
            let window = p.dma..p.dma + SIZE;
            assert!(!g.writes.iter().any(|w| window.contains(&w.0)), "{label}");
        }
        assert!(sent >= 40 && refused >= 40, "{sent} {refused}");
        // An output that is short, wraps or overlaps the window stays unchanged.
        for _ in 0..40 {
            let inside = p.dma - 8 + 8 * seed.below(SIZE / 8 + 1);
            let long = (1 << 61) + seed.below(1 << 60);
            let few = 1 + seed.below(4);
            let (out, len) =
                seed.pick(&[(p.out, 0), (p.out, long), (inside, 2), (u64::MAX - 7, few)]);
            let mut g = p.enter([p.dma, SIZE, 0, PAGE, out, len]);
            assert_eq!(g.run(), Stop::Returned);
            assert_eq!(g.r[0], u64::MAX, "{out:#x} {len}");
            assert!(g.quotes.is_empty());
            assert_eq!(p.words(&g), [111, 222]);
            let hit = |a: u64| (p.dma - 8..p.dma + SIZE).contains(&a);
            assert!(!g.writes.iter().any(|w| hit(w.0)));
            assert!(!g.reads.iter().any(|r| hit(r.0)));
        }
    }

    /// The registers of a valid call, and then both kinds of failure.
    fn call(image: &[u8]) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        let mut g = p.call(PAGE, 2 * PAGE);
        assert!(submits(&mut g));
        for (name, r, expected) in [
            ("RAX", 0, TDG_VP_VMCALL_LEAF),
            ("RCX", 1, TDG_VP_VMCALL_MASK_GET_QUOTE),
            ("R10", 10, 0),
            ("R11", 11, TDG_VP_VMCALL_SUBFUNC_GET_QUOTE),
            ("R12", 12, (p.dma + PAGE) | TAG),
            ("R13", 13, 2 * PAGE),
            ("R14", 14, 0),
        ] {
            let found = g.r[r];
            if found != expected {
                return Err(MutantFail::Register { name, found });
            }
        }
        let run = |mut g: Guest, rax: u64, r10: u64| {
            g.on_quote = Some(Arc::new(move |_| (rax, r10, None)));
            assert_eq!(g.run(), Stop::Returned);
            (g.r[0], p.words(&g)[0])
        };
        assert_eq!(run(p.call(0, PAGE), 0, 0), (0, 0));
        assert_eq!(run(p.call(0, PAGE), 0, 1), (0, 1));
        for g in [p.call(0, PAGE), p.call(1, PAGE)] {
            let (status, out) = run(g, 7, 0);
            assert_ne!(status, 0);
            if out != u64::MAX {
                return Err(MutantFail::FailureHidden { status, out });
            }
        }
        Ok(())
    }
    fn refuses(image: &[u8], window: u64, size: u64) -> Result<(), MutantFail> {
        assert_eq!(call(image), Ok(()));
        let p = Probe::new(image);
        let mut g = p.enter([p.dma, window, 0, size, p.out, 2]);
        if submits(&mut g) {
            return Err(MutantFail::Submitted { size });
        }
        assert_eq!(p.words(&g), [u64::MAX, 222]);
        Ok(())
    }
    #[test]
    fn m147_13_tdcall_registers_and_status() {
        let _seed = Seed::new();
        let (ll, ml) = emit(&lower(PROBE));
        let good = link(&ll);
        let shared = (Probe::new(&good).dma + PAGE) | TAG;
        let with = |from: &str, to: &str| swap(&ll, from, to);
        // The MLIR constant `c0` serves four registers, so change one operand.
        let ml_leaf = {
            let call = ml.lines().find(|l| l.contains(CONSTRAINTS)).unwrap();
            let (head, tail) = call.split_once("~{memory}\" ").unwrap();
            let first = tail.split(',').next().unwrap();
            let mask = tail.split(", ").nth(1).unwrap();
            let bad = format!("{head}~{{memory}}\" {}", tail.replacen(first, mask, 1));
            swap(&ml, call, &bad)
        };
        for (name, bad, bad_ml, site, found, expected) in [
            (
                "leaf",
                with("(i64 0, i64 15360,", "(i64 4, i64 15360,"),
                ml_leaf,
                "registers",
                4,
                MutantFail::Register {
                    name: "RAX",
                    found: 4,
                },
            ),
            (
                "RCX exposes R14",
                with("i64 15360,", "i64 31744,"),
                tweak(&ml, "mask", "15360", "31744"),
                "registers",
                4,
                MutantFail::Register {
                    name: "RCX",
                    found: 0x7c00,
                },
            ),
            (
                "MapGPA for GetQuote",
                with("i64 65538,", "i64 65537,"),
                tweak(&ml, "op", "65538", "65537"),
                "registers",
                4,
                MutantFail::Register {
                    name: "R11",
                    found: 0x10001,
                },
            ),
            (
                "no shared bit",
                tweak(&ll, "shared", "140737488355328", "0"),
                tweak(&ml, "shared", "bit", "c0"),
                "shared bit",
                0,
                MutantFail::Register {
                    name: "R12",
                    found: shared ^ TAG,
                },
            ),
            (
                "module error hidden",
                always([&ll, &ml], "ok")[0].clone(),
                always([&ll, &ml], "ok")[1].clone(),
                "module status",
                0,
                MutantFail::FailureHidden { status: 7, out: 0 },
            ),
            (
                "local error hidden",
                with("store volatile i64 -1,", "store volatile i64 0,"),
                super::edit(
                    &ml,
                    1,
                    |l| l.contains("store volatile") && super::mentions(l, "err"),
                    |l| Some(swap(l, "err,", "c0,")),
                ),
                "local status",
                0,
                MutantFail::FailureHidden {
                    status: u64::MAX,
                    out: 0,
                },
            ),
        ] {
            let name = format!("M147-13 {name}");
            killed(&name, &good, &link(&bad), |i| call(i), &expected);
            kill_mlir(&name, &ml, &bad_ml, site, found);
        }
        for (name, condition, window, size) in [
            ("minimum", "minimum", SIZE, 0),
            ("maximum", "maximum", MAX_BUFFER + PAGE, MAX_BUFFER + PAGE),
            ("page multiple", "multiple", SIZE, PAGE + 1),
            ("window end", "enough", PAGE, 2 * PAGE),
        ] {
            // `size - buffer` wraps without the capacity check.
            let [bad, bad_ml] = always([&ll, &ml], condition);
            let name = format!("M147-13 no {name} check");
            killed(
                &name,
                &good,
                &link(&bad),
                |i| refuses(i, window, size),
                &MutantFail::Submitted { size },
            );
            kill_mlir(&name, &ml, &bad_ml, "buffer", 7);
        }
    }

    /// The same steps in the MLIR, from the operands of `TDCALL`.
    fn mlir_contract(ml: &str) -> Result<(), MutantFail> {
        use flow::{args, compare, count, disjuncts, is};
        let g = ssa::Graph::new(ml);
        let at = g.asm(".byte 0x66, 0x0f, 0x01, 0xcc");
        let n = |v: &str, c: i64| g.is(v, c, "i64");
        let bit = |v: &str| n(v, 1 << 47);
        let regs = &g.ops[at].args;
        assert_eq!(regs.len(), 7);
        let constants = [(0, 0), (1, 0x3c00), (2, 0), (3, 0x10002), (6, 0)];
        let constants = constants.iter().filter(|(i, c)| n(regs[*i], *c)).count();
        let shared = args(&g, regs[4], "arith.ori").filter(|a| bit(a[1]));
        let (addr, size) = (shared.map_or("", |a| a[0]), regs[5]);
        let branches = flow::branches(&g);
        let [(first, reject), (_, valid)] = branches[..] else {
            panic!("{branches:?}")
        };
        let guards = g.conjuncts(valid);
        let left = |v: &str| args(&g, v, "arith.subi").is_some_and(|a| a[1] == size);
        let buffer = count(&guards, "uge", |a, b| a == size && n(b, 4_096))
            + count(&guards, "ule", |a, b| a == size && n(b, 1 << 21))
            + count(&guards, "eq", |a, b| {
                n(b, 0) && is(&g, a, "arith.andi", size, |m| n(m, 4_095))
            })
            + count(&guards, "uge", |_, b| b == size)
            + count(&guards, "ule", |_, b| left(b))
            + count(&guards, "eq", |a, b| {
                n(b, 0) && is(&g, a, "arith.andi", addr, |m| n(m, 4_095))
            })
            + count(&guards, "ult", |a, b| a == addr && bit(b))
            + count(&guards, "ule", |a, b| {
                a == size && args(&g, b, "arith.subi").is_some_and(|b| bit(b[0]) && b[1] == addr)
            });
        // Without a shared address the last three checks cannot match either.
        let sides = disjuncts(&g, reject);
        // `ptr` is the address of the output, `out_len` is its word count, and
        // `past` is its end. `dma` and `dend` are the limits of a window of
        // `window` bytes.
        let ptr = g
            .ops
            .iter()
            .filter(|op| op.volatile_store())
            .find_map(|op| args(&g, op.args[1], "llvm.inttoptr"))
            .map_or("", |a| a[0]);
        let out_len = sides
            .iter()
            .filter_map(|op| compare(op, "ugt"))
            .find_map(|a| n(a[1], (1 << 61) - 1).then_some(a[0]))
            .or_else(|| {
                sides
                    .iter()
                    .filter_map(|op| compare(op, "eq"))
                    .find_map(|a| n(a[1], 0).then_some(a[0]))
            })
            .unwrap_or("");
        let (dma, window) = sides
            .iter()
            .filter_map(|op| compare(op, "ult"))
            .filter(|a| a[1] != ptr)
            .find_map(|a| args(&g, a[0], "arith.addi").filter(|sum| sum[0] == a[1]))
            .map_or(("", ""), |sum| (sum[0], sum[1]));
        let dend = |v: &str| is(&g, v, "arith.addi", dma, |b| b == window);
        let past = |v: &str| {
            !out_len.is_empty()
                && is(&g, v, "arith.addi", ptr, |b| {
                    args(&g, b, "arith.shli").is_some_and(|a| a[0] == out_len && n(a[1], 3))
                })
        };
        let output = count(&sides, "eq", |a, b| a == out_len && n(b, 0))
            + count(&sides, "ugt", |a, b| a == out_len && n(b, (1 << 61) - 1))
            + count(&sides, "ult", |a, b| past(a) && b == ptr)
            + count(&sides, "ult", |a, b| dend(a) && b == dma);
        // One conjunction must hold these three different terms and no other.
        // A repeated term counts once.
        let conjunctions: Vec<Vec<_>> = sides
            .iter()
            .filter(|op| op.name == "arith.andi")
            .map(|op| op.args.iter().flat_map(|v| g.conjuncts(v)).collect())
            .collect();
        let overlap = match &conjunctions[..] {
            [terms] if terms.len() == 3 => {
                usize::from(count(terms, "ult", |a, b| a == ptr && dend(b)) == 1)
                    + usize::from(count(terms, "ugt", |a, b| past(a) && b == dma) == 1)
                    + usize::from(count(terms, "ne", |a, b| a == window && n(b, 0)) == 1)
            }
            _ => 0,
        };
        // The overlap check must use the window that the request is in.
        let base = is(&g, addr, "arith.addi", dma, |_| true)
            && count(&guards, "ule", |_, b| {
                is(&g, b, "arith.subi", window, |c| c == size)
            }) == 1;
        let result = |v: &str, index: &str| {
            g.def_by(v, "llvm.extractvalue").is_some_and(|op| {
                op.rest.split(['[', ']']).nth(1) == Some(index)
                    && g.def(op.args[0])
                        .is_some_and(|d| std::ptr::eq(d, &raw const g.ops[at]))
            })
        };
        let stores: Vec<_> = g.ops.iter().filter(|op| op.volatile_store()).collect();
        let module = stores
            .iter()
            .filter(|op| {
                args(&g, op.args[0], "arith.select").is_some_and(|a| {
                    let ok = g.def(a[0]).and_then(|op| compare(op, "eq"));
                    ok.is_some_and(|c| result(c[0], "0") && n(c[1], 0))
                        && result(a[1], "2")
                        && n(a[2], -1)
                })
            })
            .count();
        let failed = stores.iter().filter(|op| n(op.args[0], -1)).count();
        let clobbers = usize::from(g.ops[at].rest.contains(CONSTRAINTS));
        let checks = [
            ("early access", flow::accesses(&g, first), 0),
            ("output range", output, 4),
            ("output overlap", overlap, 3),
            ("constraints", clobbers, 1),
            ("registers", constants, 5),
            ("shared bit", usize::from(shared.is_some()), 1),
            ("window base", usize::from(base), 1),
            ("buffer", buffer, 8),
            ("module status", module, 1),
            ("local status", failed, 1),
        ];
        flow::first_error(&checks).map_or(Ok(()), |(site, found)| {
            Err(MutantFail::Mlir { site, found })
        })
    }
    fn kill_mlir(name: &str, good: &String, bad: &String, site: &'static str, found: usize) {
        killed(
            &format!("{name}, MLIR"),
            good,
            bad,
            |m| mlir_contract(m),
            &MutantFail::Mlir { site, found },
        );
    }
    /// New value names change nothing, and a changed edge is still found.
    #[test]
    fn m147_16_mlir_get_quote() {
        let _seed = Seed::new();
        let ml = emit(&lower(PROBE)).1;
        probe_mlir(&ml);
        let renamed = ssa::rename(&ml);
        assert!(!renamed.contains("shared,") && !renamed.contains("lowbits"));
        assert_eq!(mlir_contract(&renamed), Ok(()));
        for (what, name, from, to, site, found) in [
            (
                "R11 as the VMM status",
                "r10",
                "[2]",
                "[3]",
                "module status",
                0,
            ),
            (
                "inverted module status",
                "ok",
                "eq,",
                "ne,",
                "module status",
                0,
            ),
            ("either check", "address", "andi", "ori", "buffer", 5),
            ("empty output", "short", "eq,", "ult,", "output range", 3),
            (
                "no overlap check",
                "cross",
                "above",
                "below",
                "output overlap",
                1,
            ),
            (
                "no upper overlap limit",
                "cross",
                "below",
                "above",
                "output overlap",
                1,
            ),
            (
                "overlap with an empty window",
                "overlap",
                "nonempty",
                "above",
                "output overlap",
                1,
            ),
            (
                "overlap limit at the window start",
                "below",
                "dend",
                "dma",
                "output overlap",
                2,
            ),
            ("48-bit address", "low", "ult,", "ule,", "buffer", 7),
        ] {
            let bad = ssa::rename(&tweak(&ml, name, from, to));
            kill_mlir(
                &format!("M147-16 quote, {what}"),
                &renamed,
                &bad,
                site,
                found,
            );
        }
        let bad = ssa::rename(&swap(&ml, ",~{memory}\" %", "\" %"));
        kill_mlir(
            "M147-16 quote, no memory clobber",
            &renamed,
            &bad,
            "constraints",
            0,
        );
        // Changing the shifted word count in `past` to another i64 operand must fail.
        let shli = ml
            .lines()
            .find(|l| l.contains("bytes = arith.shli "))
            .unwrap();
        let len_arg = shli
            .split_once("arith.shli ")
            .unwrap()
            .1
            .split(',')
            .next()
            .unwrap();
        let offset_arg = ml
            .lines()
            .find(|l| l.contains("fits = arith.cmpi ule, "))
            .unwrap()
            .split_once("arith.cmpi ule, ")
            .unwrap()
            .1
            .split(',')
            .next()
            .unwrap();
        assert_ne!(len_arg, offset_arg);
        let wrong_len = ssa::rename(&tweak(&ml, "bytes", len_arg, offset_arg));
        kill_mlir(
            "M147-16 quote, wrong output length in past",
            &renamed,
            &wrong_len,
            "output range",
            3,
        );
    }

    /// What a complete guest did with the shared range.
    #[derive(Debug, PartialEq)]
    struct Trace {
        headers: usize,
        snapshots: usize,
        /// The quote bytes that the guest took from its private copy.
        quote: Option<Vec<u8>>,
        /// The writes to the shared range after the submission.
        writes: usize,
    }
    fn build(src: &str) -> Guest {
        let flags = [
            "--boot-format=igvm",
            "--boot-tee=tdx",
            "--boot-dma-shared=8192",
        ];
        let mut g = Guest::vp(&image(src, &flags), vp(1, 0));
        assert_eq!(g.run(), Stop::Main);
        g
    }
    fn trace(guest: &Guest, first: &[u8], polls: &[Vec<u8>]) -> Trace {
        const LEN: usize = 8_192;
        let mut g = guest.clone();
        let start = g.r[7];
        let first = first.to_vec();
        g.on_quote = Some(Arc::new(move |buf| {
            assert_eq!(buf[..TDX_GET_QUOTE_HDR_SIZE], reply(0, &[]));
            (0, 0, Some(first.clone()))
        }));
        g.quote_polls = polls.to_vec().into();
        g.reads.clear();
        g.writes.clear();
        assert_eq!(g.run(), Stop::Returned);
        assert_eq!(g.quotes, [(start, LEN as u64)]);
        let shared = |a: u64| (start..start + LEN as u64).contains(&a);
        let read: usize = g.reads.iter().filter(|r| shared(r.0)).map(|r| r.1).sum();
        // The submission writes each byte of the range once.
        let writes: Vec<_> = g.writes.iter().filter(|w| shared(w.0)).collect();
        let quote = writes[LEN..].split_last().and_then(|(last, bytes)| {
            assert_eq!((last.0, last.1), (start + LEN as u64 - 4, 4));
            let quote: Vec<_> = bytes.iter().map(|w| w.2.to_le_bytes()[0]).collect();
            (last.2 == quote.len() as u64 && !quote.is_empty()).then_some(quote)
        });
        Trace {
            headers: read % LEN / TDX_GET_QUOTE_HDR_SIZE,
            snapshots: read / LEN,
            quote,
            writes: writes.len() - LEN,
        }
    }
    /// The private copy decides, whatever the host writes at each read.
    fn expected(first: &[u8], polls: &[Vec<u8>]) -> Trace {
        // A reply replaces only the bytes that it contains.
        let mut memory = vec![0; 8_192];
        let mut apply = |bytes: &[u8]| {
            memory[..bytes.len()].copy_from_slice(bytes);
            memory.clone()
        };
        let mut now = apply(first);
        let word = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let mut script = polls.iter();
        for headers in 1..=3 {
            if headers > 1
                && let Some(bytes) = script.next()
            {
                now = apply(bytes);
            }
            if word(&now, 0) == 1 && word(&now, 8) == u64::MAX {
                continue;
            }
            if let Some(bytes) = script.next() {
                now = apply(bytes);
            }
            let len = usize::try_from(word(&now, 16) >> 32).unwrap();
            let ok = word(&now, 0) == 1 && word(&now, 8) == 0 && (1..=8_168).contains(&len);
            let quote = ok.then(|| now[24..24 + len].to_vec());
            return Trace {
                headers,
                snapshots: 1,
                writes: quote.as_ref().map_or(0, |q| q.len() + 1),
                quote,
            };
        }
        Trace {
            headers: 3,
            snapshots: 0,
            quote: None,
            writes: 0,
        }
    }
    #[test]
    fn seeded_hostile_replies() {
        let mut seed = Seed::new();
        let guest = build(GUEST);
        let (mut quotes, mut held) = (0, 0);
        for trial in 0..80 {
            let one = |seed: &mut Seed| {
                let mut payload = vec![0; 1 + seed.index(300)];
                payload.fill_with(|| seed.byte());
                let any = seed.next();
                let status = match seed.below(8) {
                    0..=3 => TDX_GET_QUOTE_STATUS_SUCCESS,
                    4 | 5 => TDX_GET_QUOTE_STATUS_IN_FLIGHT,
                    6 => seed.pick(&[
                        TDX_GET_QUOTE_STATUS_ERROR,
                        TDX_GET_QUOTE_STATUS_SERVICE_UNAVAILABLE,
                    ]),
                    _ => any,
                };
                let mut bytes = reply(status, &payload);
                match seed.below(8) {
                    0 => bytes[seed.index(8)] ^= 1 << seed.below(8),
                    1 => {
                        let len = seed.pick(&[0, 8_169, 8_192, u32::MAX, 1 << 31]);
                        bytes[20..24].copy_from_slice(&len.to_le_bytes());
                    }
                    _ => {}
                }
                bytes
            };
            let mut first = one(&mut seed);
            let mut polls: Vec<_> = (0..seed.below(5)).map(|_| one(&mut seed)).collect();
            // One accepted and one refused reply in each group of eight trials,
            // so no seed can miss the quotas below.
            if trial % 8 < 2 {
                let status = [TDX_GET_QUOTE_STATUS_SUCCESS, TDX_GET_QUOTE_STATUS_ERROR];
                first = reply(status[trial % 8], &[seed.byte()]);
                polls.clear();
            }
            let want = expected(&first, &polls);
            assert_eq!(trace(&guest, &first, &polls), want, "trial {trial}");
            if want.quote.is_some() {
                quotes += 1;
            } else {
                held += 1;
            }
        }
        assert!(quotes >= 10 && held >= 10, "{quotes} {held}");
    }

    #[test]
    fn m147_15_two_stage_poll_and_quarantine() {
        let _seed = Seed::new();
        let pending = reply(TDX_GET_QUOTE_STATUS_IN_FLIGHT, &[42]);
        let done = reply(TDX_GET_QUOTE_STATUS_SUCCESS, &[1, 2, 3]);
        let unknown = reply(77, &[1]);
        let empty = reply(TDX_GET_QUOTE_STATUS_SUCCESS, &[]);
        let contract = |src: &String| {
            let guest = build(src);
            // A finished request gives its quote after one private copy.
            let got = trace(&guest, &pending, std::slice::from_ref(&done));
            if got.snapshots == 0 {
                assert_eq!((got.headers, got.writes), (3, 0));
                return Err(MutantFail::CompletionMissed);
            }
            if got.snapshots > 1 {
                return Err(MutantFail::SecondSnapshot);
            }
            assert_eq!((got.headers, &got.quote), (2, &Some(vec![1, 2, 3])));
            for (case, first, polls) in [
                ("malformed", &pending, vec![empty.clone()]),
                ("unknown status", &pending, vec![unknown.clone()]),
                ("pending again", &done, vec![pending.clone()]),
                ("timeout", &pending, vec![]),
            ] {
                let got = trace(&guest, first, &polls);
                assert_eq!(got.quote, None);
                if got.writes != 0 {
                    return Err(MutantFail::QuarantineBroken { case });
                }
            }
            Ok(())
        };
        let good = GUEST.to_owned();
        let release = "dma_write_u32(inout dma,8188usize,0u32);";
        let success = "if h.status==TDX_GET_QUOTE_STATUS_SUCCESS {";
        let broken = |case| MutantFail::QuarantineBroken { case };
        for (what, bad, expected) in [
            (
                "one-stage poll",
                swap(&good, "Option::None=>false,", "Option::None=>true,"),
                MutantFail::CompletionMissed,
            ),
            (
                "second copy after the check",
                swap(
                    &good,
                    success,
                    &format!("{success}copy_from_dma(dma,inout buf[..]);"),
                ),
                MutantFail::SecondSnapshot,
            ),
            (
                "malformed reply releases the range",
                swap(
                    &good,
                    "Option::None=>{return;}",
                    &format!("Option::None=>{{{release}return;}}"),
                ),
                broken("malformed"),
            ),
            (
                "unknown status releases the range",
                swap(
                    &good,
                    success,
                    "if h.status!=TDX_GET_QUOTE_STATUS_IN_FLIGHT {",
                ),
                broken("unknown status"),
            ),
            (
                "pending copy releases the range",
                swap(
                    &good,
                    success,
                    "if h.status==TDX_GET_QUOTE_STATUS_SUCCESS || h.status==TDX_GET_QUOTE_STATUS_IN_FLIGHT {",
                ),
                broken("pending again"),
            ),
            (
                "timeout releases the range",
                format!(
                    "{}{release}\n}}",
                    good.trim_end().strip_suffix('}').unwrap()
                ),
                broken("timeout"),
            ),
        ] {
            killed(&format!("M147-15 {what}"), &good, &bad, contract, &expected);
        }
    }
}

/// The two parsers and the encoder in `core.tee` (M145 and M146).
mod parsers {
    use super::tee_abi_ref::*;
    use super::{CORE_TEE, MODES, Mutant, Seed, build_library_mutants, killed, swap, wasi};
    use std::{io::Write, process::Command, process::Stdio};

    /// One variant for each assertion that can kill a parser mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// The certificate table gave another result than the model.
        Table { mode: &'static str, case: String },
        /// The `GetQuote` header gave another result than the model.
        Header { mode: &'static str, case: String },
    }

    const TABLE: u32 = 0;
    const HEADER: u32 = 1;
    const ENCODE: u32 = 2;
    const WORDS: usize = 12;
    const MAX_INPUT: usize = 2_097_152;
    const PROGRAM: &str = r#"module m
import core.tee {parse_snp_cert_table,SnpCertSpan,parse_tdx_get_quote_header,encode_tdx_get_quote_header}
fn put(let s:Option[SnpCertSpan],copy at:usize,inout out:MutSlice[u64]){
 match s {Option::None=>{},Option::Some(x)=>{out[at]=x.offset as u64;out[at+1usize]=x.len as u64;}}
}
export "C" fn probe(copy op:u32,let raw:Slice[u8],inout out:MutSlice[u64])->u32{
 if op==0u32 {
  match parse_snp_cert_table(raw){Option::None=>{},Option::Some(t)=>{
   out[0]=1u64;
   out[1]=t.entry_count as u64;
   put(t.vcek,2usize,inout out);
   put(t.vlek,4usize,inout out);
   put(t.ask,6usize,inout out);
   put(t.ark,8usize,inout out);
   put(t.crl,10usize,inout out);
  }}
  return 7u32;
 }
 if op==1u32 {
  match parse_tdx_get_quote_header(raw){Option::None=>{},Option::Some(h)=>{
   out[0]=1u64;out[1]=h.status;out[2]=h.in_len as u64;out[3]=h.out_len as u64;
  }}
  return 7u32;
 }
 var hdr=[170u8;32];
 let size=from_le_bytes_u32([raw[0],raw[1],raw[2],raw[3]]);
 let n=raw[4] as usize;
 if encode_tdx_get_quote_header(size,inout hdr[..n]) {out[0]=1u64;}
 for i in 0..4 {
  let j=i*8;
  out[i+1]=from_le_bytes_u64([hdr[j],hdr[j+1],hdr[j+2],hdr[j+3],hdr[j+4],hdr[j+5],hdr[j+6],hdr[j+7]]);
 }
 7u32
}"#;
    /// Read all records before the first result, so no pipe can fill up.
    const DRIVER: &str = r"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern uint32_t probe(uint32_t,const uint8_t*,size_t,uint64_t*,size_t);
int main(void){
 size_t size=0,room=1<<20,n;
 uint8_t *all=malloc(room);
 while(all && (n=fread(all+size,1,room-size,stdin))){
  size+=n;
  if(size==room)all=realloc(all,room*=2);
 }
 if(!all)return 3;
 for(size_t p=0;p<size;){
  uint32_t head[2];
  uint64_t out[12]={0};
  if(size-p<8)return 4;
  memcpy(head,all+p,8);
  p+=8;
  if(size-p<head[1])return 5;
  // An exact allocation lets a sanitizer find each read outside the input.
  uint8_t *raw=malloc(head[1]+1);
  if(!raw)return 3;
  memcpy(raw,all+p,head[1]);
  if(probe(head[0],raw,head[1],out,12)!=7)return 6;
  free(raw);
  p+=head[1];
  if(fwrite(out,8,12,stdout)!=12)return 7;
 }
 return 0;
}";

    type Words = [u64; WORDS];
    type Entry = ([u8; 16], u32, u32);
    /// The name, the operation and the input of one call.
    type Case = (String, u32, Vec<u8>);

    fn results(exe: &std::path::Path, cases: &[Case]) -> Vec<Words> {
        let mut input = vec![];
        for (_, op, raw) in cases {
            input.extend(op.to_le_bytes());
            input.extend(u32::try_from(raw.len()).unwrap().to_le_bytes());
            input.extend(raw);
        }
        let mut child = Command::new(exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{} {}", exe.display(), out.status);
        let words: Vec<_> = out
            .stdout
            .chunks_exact(8)
            .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
            .collect();
        assert_eq!(words.len(), cases.len() * WORDS);
        let words = words.chunks_exact(WORDS);
        words.map(|w| w.try_into().unwrap()).collect()
    }

    fn u32_at(raw: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
    }
    const KNOWN: [[u8; 16]; 5] = [
        SNP_GUID_VCEK,
        SNP_GUID_VLEK,
        SNP_GUID_ASK,
        SNP_GUID_ARK,
        SNP_GUID_CRL,
    ];
    /// The directory rules of the specification, with sets and ranges in place
    /// of the pairwise loops of the library.
    fn table_model(raw: &[u8]) -> Option<Words> {
        if raw.len() > MAX_INPUT {
            return None;
        }
        let entries: Vec<&[u8]> = raw
            .chunks_exact(SNP_CERT_TABLE_ENTRY_SIZE)
            .take(SNP_CERT_TABLE_MAX_SLOTS)
            .collect();
        let count = entries.iter().position(|e| e[..16] == [0; 16])?;
        if entries[count][16..] != [0; 8] {
            return None;
        }
        let mut words = [0; WORDS];
        (words[0], words[1]) = (1, count as u64);
        let mut ids = std::collections::BTreeSet::new();
        let mut ranges = vec![];
        for e in &entries[..count] {
            let (start, len) = (u64::from(u32_at(e, 16)), u64::from(u32_at(e, 20)));
            if len == 0 || start + len > raw.len() as u64 || !ids.insert(&e[..16]) {
                return None;
            }
            ranges.push((start, start + len));
            if let Some(i) = KNOWN.iter().position(|id| *id == e[..16]) {
                (words[2 + 2 * i], words[3 + 2 * i]) = (start, len);
            }
        }
        // The directory with its terminator is one more range.
        ranges.push((0, (count as u64 + 1) * SNP_CERT_TABLE_ENTRY_SIZE as u64));
        ranges.sort_unstable();
        let apart = ranges.windows(2).all(|w| w[0].1 <= w[1].0);
        apart.then_some(words)
    }
    fn header_model(raw: &[u8]) -> Option<Words> {
        if raw.len() < TDX_GET_QUOTE_HDR_SIZE || raw.len() > MAX_INPUT {
            return None;
        }
        let word = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
        let out_len = u64::from(u32_at(raw, 20));
        let mut words = [0; WORDS];
        words[..3].copy_from_slice(&[1, word(8), u64::from(u32_at(raw, 16))]);
        if word(8) == TDX_GET_QUOTE_STATUS_SUCCESS {
            let room = (raw.len() - TDX_GET_QUOTE_HDR_SIZE) as u64;
            if out_len == 0 || out_len > room {
                return None;
            }
            words[3] = out_len;
        }
        (word(0) == TDX_GET_QUOTE_VERSION).then_some(words)
    }
    /// A refused call clears the header, and a short buffer stays unchanged.
    fn encode_model(raw: &[u8]) -> Words {
        const FILL: [u8; 8] = [170; 8];
        let (size, n) = (u32_at(raw, 0), usize::from(raw[4]));
        let mut words = [0; WORDS];
        words[1..5].fill(u64::from_le_bytes(FILL));
        if n >= TDX_GET_QUOTE_HDR_SIZE {
            words[1..4].fill(0);
            let report = TDREPORT_SIZE..=MAX_INPUT - TDX_GET_QUOTE_HDR_SIZE;
            if report.contains(&(size as usize)) {
                (words[0], words[1]) = (1, TDX_GET_QUOTE_VERSION);
                words[3] = u64::from(size);
            }
        }
        words
    }
    fn model((_, op, raw): &Case) -> Words {
        match *op {
            TABLE => table_model(raw).unwrap_or_default(),
            HEADER => header_model(raw).unwrap_or_default(),
            _ => encode_model(raw),
        }
    }
    fn check(
        dir: &std::path::Path,
        probe: &str,
        mode: &'static str,
        cases: &[Case],
    ) -> Result<(), MutantFail> {
        let got = results(&dir.join(probe), cases);
        for (case, got) in cases.iter().zip(got) {
            if got != model(case) {
                let name = case.0.clone();
                return Err(match case.1 {
                    TABLE => MutantFail::Table { mode, case: name },
                    _ => MutantFail::Header { mode, case: name },
                });
            }
        }
        Ok(())
    }

    /// The GUID with its first three fields in the Microsoft byte order.
    fn mixed(mut id: [u8; 16]) -> [u8; 16] {
        id[..4].reverse();
        id[4..6].reverse();
        id[6..8].reverse();
        id
    }
    fn put(raw: &mut [u8], i: usize, (id, offset, len): Entry) {
        let e = &mut raw[i * SNP_CERT_TABLE_ENTRY_SIZE..][..SNP_CERT_TABLE_ENTRY_SIZE];
        e[..16].copy_from_slice(&id);
        e[16..20].copy_from_slice(&offset.to_le_bytes());
        e[20..].copy_from_slice(&len.to_le_bytes());
    }
    /// A directory and `data` bytes after it. No check touches the entries.
    fn table(entries: &[Entry], data: usize) -> Vec<u8> {
        let mut raw = vec![0; (entries.len() + 1) * SNP_CERT_TABLE_ENTRY_SIZE + data];
        for (i, e) in entries.iter().enumerate() {
            put(&mut raw, i, *e);
        }
        raw
    }
    /// `sizes` as adjacent blobs, in this order.
    fn packed(ids: &[[u8; 16]], sizes: &[u32]) -> (Vec<Entry>, usize) {
        let mut at = u32::try_from((ids.len() + 1) * SNP_CERT_TABLE_ENTRY_SIZE).unwrap();
        let mut entries = vec![];
        for (id, len) in ids.iter().zip(sizes) {
            entries.push((*id, at, *len));
            at += len;
        }
        (entries, sizes.iter().sum::<u32>() as usize)
    }
    fn header(version: u64, status: u64, in_len: u32, out_len: u32, len: usize) -> Vec<u8> {
        let mut raw = version.to_le_bytes().to_vec();
        raw.extend(status.to_le_bytes());
        raw.extend(in_len.to_le_bytes());
        raw.extend(out_len.to_le_bytes());
        raw.resize(len, 0);
        raw
    }
    fn case(name: &str, op: u32, raw: Vec<u8>) -> Case {
        (name.into(), op, raw)
    }

    const CONTROL: &str = "valid";
    /// Each attack on the directory has its own name.
    fn table_cases(seed: &mut Seed) -> Vec<Case> {
        let unknown = seed.bytes::<16>();
        let ids = [SNP_GUID_VLEK, SNP_GUID_ASK, unknown];
        let (good, data) = packed(&ids, &[40, 30, 20]);
        let base = table(&good, data);
        let with = |i: usize, e: Entry| {
            let mut raw = base.clone();
            put(&mut raw, i, e);
            raw
        };
        let (id0, at0, _) = good[0];
        let (id1, at1, len1) = good[1];
        let (id2, at2, len2) = good[2];
        let end = u32::try_from(base.len()).unwrap();
        let sixteen: Vec<_> = (1..=16).map(|b| [b; 16]).collect();
        let slots = |n: usize| {
            let (entries, data) = packed(&sixteen[..n], &[1; 16][..n]);
            table(&entries, data)
        };
        let mut tail = base.clone();
        tail[3 * SNP_CERT_TABLE_ENTRY_SIZE + 16] = 1;
        let mut swapped = table(&packed(&[mixed(SNP_GUID_VLEK)], &[40]).0, 40);
        swapped.truncate(88);
        let cut = |n: usize| base[..n].to_vec();
        let mut cases = vec![(CONTROL.into(), TABLE, base.clone())];
        for (name, raw) in [
            ("empty table", vec![0; 24]),
            ("short table", vec![0; 23]),
            ("no terminator", cut(72)),
            ("cut terminator", cut(95)),
            ("terminator with an offset or a size", tail),
            ("mixed-endian GUID", swapped),
            ("duplicate known GUID", with(1, (id0, at1, len1))),
            ("duplicate unknown GUID", with(1, (id2, at1, len1))),
            ("first inside second", with(0, (id0, at1 + 1, 2))),
            ("second inside first", with(1, (id1, at0 + 1, 2))),
            ("one common byte", with(0, (id0, at0, 41))),
            ("same range", with(2, (id2, at1, len1))),
            ("inside the directory", with(0, (id0, at0 - 1, 1))),
            ("at offset zero", with(0, (id0, 0, 1))),
            ("empty blob", with(0, (id0, at0, 0))),
            ("last byte outside", with(2, (id2, at2 + 1, len2))),
            ("start at the end", with(2, (id2, end, 1))),
            ("start after the end", with(2, (id2, end + 1, 1))),
            ("sum wraps", with(2, (id2, at2, u32::MAX - at2 + 2))),
            ("largest size", with(2, (id2, at2, u32::MAX))),
            ("15 entries", slots(15)),
            ("16 entries", slots(16)),
        ] {
            cases.push(case(name, TABLE, raw));
        }
        cases
    }
    fn header_cases() -> Vec<Case> {
        const OK: u64 = TDX_GET_QUOTE_STATUS_SUCCESS;
        const V: u64 = TDX_GET_QUOTE_VERSION;
        let mut cases = vec![case(CONTROL, HEADER, header(V, OK, 1_024, 9, 40))];
        for (name, raw) in [
            ("full payload", header(V, OK, 1_024, 16, 40)),
            ("one byte too long", header(V, OK, 1_024, 17, 40)),
            ("empty payload", header(V, OK, 1_024, 0, 40)),
            ("payload wraps", header(V, OK, 1_024, u32::MAX, 40)),
            ("header only", header(V, OK, 1_024, 1, 24)),
            ("short header", header(V, OK, 1_024, 1, 23)),
            ("version 0", header(0, OK, 1_024, 9, 40)),
            ("version 2", header(2, OK, 1_024, 9, 40)),
            ("version high half", header(V | 1 << 32, OK, 1_024, 9, 40)),
            (
                "in flight",
                header(V, TDX_GET_QUOTE_STATUS_IN_FLIGHT, 1_024, 9, 40),
            ),
            (
                "in flight, header only",
                header(V, TDX_GET_QUOTE_STATUS_IN_FLIGHT, 1_024, u32::MAX, 24),
            ),
            ("error", header(V, TDX_GET_QUOTE_STATUS_ERROR, 1_024, 9, 40)),
            (
                "unavailable",
                header(V, TDX_GET_QUOTE_STATUS_SERVICE_UNAVAILABLE, 0, 9, 40),
            ),
            ("unknown status", header(V, 77, 1_024, 9, 40)),
        ] {
            cases.push(case(name, HEADER, raw));
        }
        for size in [0, 1_023, 1_024, 2_097_128, 2_097_129, u32::MAX] {
            for n in [0, 23, 24, 32] {
                let raw = [&size.to_le_bytes()[..], &[n]].concat();
                cases.push(case(&format!("encode {size} in {n}"), ENCODE, raw));
            }
        }
        cases
    }
    /// The last accepted length and the first refused length of both parsers.
    fn boundary_cases() -> Vec<Case> {
        let full = u32::try_from(MAX_INPUT - 48).unwrap();
        let payload = u32::try_from(MAX_INPUT - TDX_GET_QUOTE_HDR_SIZE).unwrap();
        let blob = |extra: usize| table(&[(SNP_GUID_CRL, 48, full)], full as usize + extra);
        let quote = |extra: usize| header(1, 0, 1_024, payload, MAX_INPUT + extra);
        vec![
            case("table of 2,097,152 bytes", TABLE, blob(0)),
            case("table of 2,097,153 bytes", TABLE, blob(1)),
            case("reply of 2,097,152 bytes", HEADER, quote(0)),
            case("reply of 2,097,153 bytes", HEADER, quote(1)),
        ]
    }

    fn seeded_table(seed: &mut Seed) -> Case {
        let n = seed.index(16);
        let mut ids: Vec<[u8; 16]> = vec![];
        while ids.len() < n {
            let known = seed.pick(&KNOWN);
            let other = seed.bytes();
            let id = seed.pick(&[known, mixed(known), other]);
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        let sizes: Vec<u32> = ids
            .iter()
            .map(|_| 1 + u32::from(seed.byte() % 40))
            .collect();
        let (mut entries, data) = packed(&ids, &sizes);
        // The directory order does not have to be the data order.
        for i in (1..n).rev() {
            let j = seed.index(i + 1);
            let (a, b) = (entries[i], entries[j]);
            (entries[i].1, entries[i].2, entries[j].1, entries[j].2) = (b.1, b.2, a.1, a.2);
        }
        let mut raw = table(&entries, data);
        let mut name = "intact";
        if n > 0 && seed.below(4) != 0 {
            let (i, j) = (seed.index(n), seed.index(n));
            let (id, at, len) = entries[i];
            let any = u32::from_le_bytes(seed.bytes());
            let end = u32::try_from(raw.len()).unwrap();
            (name, raw) = match seed.below(7) {
                0 => {
                    let at = seed.pick(&[any, any % end, 0, at + 1, at - 1]);
                    put(&mut raw, i, (id, at, len));
                    ("offset", raw)
                }
                1 => {
                    let len = seed.pick(&[any, any % end, 0, len + 1, u32::MAX]);
                    put(&mut raw, i, (id, at, len));
                    ("size", raw)
                }
                2 => {
                    put(&mut raw, i, (entries[j].0, at, len));
                    ("GUID copy", raw)
                }
                3 => {
                    put(&mut raw, i, (id, entries[j].1, entries[j].2));
                    ("range copy", raw)
                }
                4 => {
                    let at = seed.index((n + 1) * SNP_CERT_TABLE_ENTRY_SIZE);
                    raw[at] ^= 1 << seed.below(8);
                    ("bit flip", raw)
                }
                5 => {
                    raw.truncate(seed.index(raw.len()));
                    ("cut", raw)
                }
                _ => {
                    put(&mut raw, i, ([0; 16], seed.pick(&[0, 1]), 0));
                    ("early terminator", raw)
                }
            };
        }
        (name.into(), TABLE, raw)
    }
    fn seeded_header(seed: &mut Seed) -> Case {
        let len = TDX_GET_QUOTE_HDR_SIZE + seed.index(200);
        let room = u32::try_from(len - TDX_GET_QUOTE_HDR_SIZE).unwrap();
        let any = seed.next();
        let status = seed.pick(&[
            TDX_GET_QUOTE_STATUS_SUCCESS,
            TDX_GET_QUOTE_STATUS_SUCCESS,
            TDX_GET_QUOTE_STATUS_SUCCESS,
            TDX_GET_QUOTE_STATUS_IN_FLIGHT,
            TDX_GET_QUOTE_STATUS_ERROR,
            any,
        ]);
        let size = u32::from_le_bytes(seed.bytes());
        let out = seed.pick(&[size % (room + 1), room, room + 1, size]);
        let version = seed.pick(&[1, 1, 1, 1, 1, 0, 2, any]);
        let mut raw = header(version, status, size, out, len);
        if seed.below(8) == 0 {
            raw.truncate(seed.index(TDX_GET_QUOTE_HDR_SIZE));
        }
        case("header", HEADER, raw)
    }

    fn build(mutants: &[Mutant]) -> wasi::Temp {
        let d = wasi::temp();
        build_library_mutants(&d.0, PROGRAM, DRIVER, mutants);
        d
    }

    #[test]
    fn seeded_parsers_and_2mib_boundary() {
        let mut seed = Seed::new();
        let d = build(&[]);
        let boundary = boundary_cases();
        let accepted: Vec<_> = boundary.iter().map(|c| model(c)[0]).collect();
        assert_eq!(accepted, [1, 0, 1, 0]);
        let mut cases = table_cases(&mut seed);
        cases.extend(header_cases());
        cases.extend(boundary);
        let fixed = cases.len();
        for _ in 0..2_000 {
            cases.push(seeded_table(&mut seed));
            cases.push(seeded_header(&mut seed));
        }
        for op in [TABLE, HEADER] {
            let all: Vec<_> = cases[fixed..].iter().filter(|c| c.1 == op).collect();
            let ok = all.iter().filter(|c| model(c)[0] == 1).count();
            eprintln!("operation {op}: {ok} of {} accepted", all.len());
            assert!(ok >= 300 && all.len() - ok >= 300, "{op} {ok}");
        }
        for mode in MODES {
            assert_eq!(check(&d.0, &format!("control{mode}"), mode, &cases), Ok(()));
        }
    }

    /// Kill each mutant with the first case that shows its defect.
    fn kill(prefix: &str, cases: &[Case], op: u32, mutants: &[(&str, &str, &str, &str)]) {
        let names: Vec<_> = (0..mutants.len()).map(|i| format!("m{i}")).collect();
        let list: Vec<Mutant> = names
            .iter()
            .zip(mutants)
            .map(|(name, (_, from, to, _))| {
                (name.as_str(), vec![("core.tee", swap(CORE_TEE, from, to))])
            })
            .collect();
        let d = build(&list);
        for mode in MODES {
            for (file, (what, _, _, expected)) in names.iter().zip(mutants) {
                let case = (*expected).to_owned();
                let expected = match op {
                    TABLE => MutantFail::Table { mode, case },
                    _ => MutantFail::Header { mode, case },
                };
                killed(
                    &format!("{prefix} {what}, {mode}"),
                    &format!("control{mode}"),
                    &format!("{file}{mode}"),
                    |probe| check(&d.0, probe, mode, cases),
                    &expected,
                );
            }
        }
    }
    #[test]
    fn m147_07_guid_order_duplicates_and_overlaps() {
        let mut seed = Seed::new();
        let mut cases = table_cases(&mut seed);
        cases.extend(boundary_cases());
        // The mixed-endian halves of the VLEK GUID.
        let halves = mixed(SNP_GUID_VLEK);
        let hi = u64::from_be_bytes(halves[..8].try_into().unwrap());
        let hi = format!("hi == {hi:#018x}u64");
        let duplicate = "            if hi == from_be_bytes_u64(block[8](raw, prev)) && lo ==";
        kill(
            "M147-07",
            &cases,
            TABLE,
            &[
                (
                    "mixed-endian VLEK GUID",
                    "hi == 0xa8074bc2a25a483eu64",
                    &hi,
                    CONTROL,
                ),
                (
                    "duplicates of known GUIDs only",
                    duplicate,
                    &duplicate.replace(
                        "if ",
                        "if (hi == 0x63da758de6644564u64 || hi == 0xa8074bc2a25a483eu64 || hi == 0x4ab7b379bbac4fe4u64 || hi == 0xc0b406a4a8034952u64 || hi == 0x92f81bc358114d3du64) && ",
                    ),
                    "duplicate unknown GUID",
                ),
                (
                    "no duplicate check",
                    duplicate,
                    &duplicate.replace("if ", "if count > 16usize && "),
                    "duplicate known GUID",
                ),
                (
                    "overlap with an earlier end only",
                    "span.offset < other.offset + other.len && other.offset <",
                    "span.offset < other.offset && other.offset <",
                    "second inside first",
                ),
                (
                    "overlap with an earlier start only",
                    "other.offset < span.offset + span.len",
                    "other.offset < span.offset",
                    "first inside second",
                ),
                (
                    "2 MiB and one byte",
                    "raw.len < 24usize || raw.len > 2097152usize",
                    "raw.len < 24usize || raw.len > 2097153usize",
                    "table of 2,097,153 bytes",
                ),
                (
                    "2 MiB refused",
                    "raw.len < 24usize || raw.len > 2097152usize",
                    "raw.len < 24usize || raw.len >= 2097152usize",
                    "table of 2,097,152 bytes",
                ),
                (
                    "no terminator after 16 entries",
                    "if count == 16usize {",
                    "if count == 17usize {",
                    "16 entries",
                ),
                (
                    "terminator tail ignored",
                    "if from_be_bytes_u64(block[8](raw, pos + 16)) != 0u64 {",
                    "if from_be_bytes_u64(block[8](raw, pos + 16)) == 1u64 {",
                    "terminator with an offset or a size",
                ),
                (
                    "blob inside the directory",
                    "span.offset < table_end || ",
                    "",
                    "inside the directory",
                ),
            ],
        );
    }
    #[test]
    fn m147_14_quote_header_lengths() {
        let _seed = Seed::new();
        let mut cases = header_cases();
        cases.extend(boundary_cases());
        let zero = "    var out_len = 0u32;";
        kill(
            "M147-14",
            &cases,
            HEADER,
            &[
                (
                    "out_len not bounded",
                    "out_len == 0u32 || (out_len as usize) > buf.len - 24usize",
                    "out_len == 0u32",
                    "one byte too long",
                ),
                (
                    "out_len bounded by the whole buffer",
                    "(out_len as usize) > buf.len - 24usize",
                    "(out_len as usize) > buf.len",
                    "one byte too long",
                ),
                ("empty success", "out_len == 0u32 || ", "", "empty payload"),
                (
                    "out_len of a pending request",
                    zero,
                    "    var out_len = from_le_bytes_u32(block[4](buf, 20));",
                    "in flight",
                ),
                (
                    "any version",
                    " || from_le_bytes_u64(block[8](buf, 0)) != TDX_GET_QUOTE_VERSION",
                    "",
                    "version 0",
                ),
                (
                    "reply longer than 2 MiB",
                    "buf.len < 24usize || buf.len > 2097152usize",
                    "buf.len < 24usize || buf.len > 2097153usize",
                    "reply of 2,097,153 bytes",
                ),
                (
                    "request without a full report",
                    "in_len < 1024u32",
                    "in_len < 1023u32",
                    "encode 1023 in 24",
                ),
            ],
        );
    }
}

/// `pending_key_sel` in the guest channel, and the VLEK certificate policy of
/// `std.tee` (M145). OpenSSL 3 signs and encrypts all the synthetic input.
#[allow(dead_code)]
mod evidence {
    use super::{
        Mutant, STD_TEE, STD_X509, Seed, build_library_mutants, build_mutants, killed, swap,
        tee_abi_ref,
    };
    include!("common/tdx_quote.rs");
    include!("common/snp_vlek.rs");

    /// One variant for each assertion that can kill a mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// The channel sealed a request with a key selector that has no name.
        SelectorSealed { mode: &'static str, select: u8 },
        /// The sealed request names another key than the caller.
        SelectorSent {
            mode: &'static str,
            select: u8,
            sent: u8,
        },
        /// The channel accepted a report that names another signing key.
        Confused {
            mode: &'static str,
            select: u8,
            signing: u8,
        },
        /// The channel refused the report for its own request.
        Refused { mode: &'static str, select: u8 },
        /// The verifier returned an identity for this evidence.
        Accepted {
            mode: &'static str,
            case: &'static str,
        },
    }

    const VCEK: u8 = 1;
    const VLEK: u8 = 2;
    const CHANNEL: &str = r#"module m
import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_drop,snp_channel_is_retired,snp_channel_has_pending,snp_channel_seal_report_request_ex,snp_channel_open_report_response}
export "C" fn probe(let d:cap Declassify,copy select:u8,let resp:Slice[u8],inout out:MutSlice[u8])->u32{
 var ch:SnpGuestChannel@enclave=snp_channel();
 var key:[u8;32]@enclave=[7u8;32];
 let data=[8u8;64];
 var flags=0u32;
 if snp_channel_init(inout ch,inout key[..],2u8,1u32,d){flags=flags|1u32;}
 if snp_channel_seal_report_request_ex(inout ch,data[..],0u32,select,inout out[..4096],d){flags=flags|2u32;}
 if snp_channel_has_pending(ch,d){flags=flags|4u32;}
 if (flags&4u32)!=0u32 && snp_channel_open_report_response(inout ch,resp,inout out[4096..],d){flags=flags|8u32;}
 if snp_channel_is_retired(ch,d){flags=flags|16u32;}
 snp_channel_drop(sink ch);
 flags
}"#;
    const CHANNEL_DRIVER: &str = r"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern uint32_t probe(uint8_t,const uint8_t*,size_t,uint8_t*,size_t);
int main(int argc,char **argv){
 static uint8_t in[4096],out[5280];
 if(argc!=2 || fread(in,1,sizeof in,stdin)!=sizeof in)return 1;
 memset(out,99,sizeof out);
 uint32_t flags=probe((uint8_t)atoi(argv[1]),in,sizeof in,out,sizeof out);
 return fwrite(out,1,sizeof out,stdout)==sizeof out?(int)(32+flags):1;
}";
    /// The flags of one request and response, then the two output buffers.
    fn exchange(f: &Fixture, probe: &str, select: u8, resp: &[u8]) -> (i32, Bytes) {
        let mut cmd = Command::new(f.0.join(probe));
        cmd.arg(select.to_string());
        let out = run(cmd, resp);
        let code = out.status.code().unwrap();
        assert!(code >= 32 && out.stdout.len() == 5_280, "{probe} {code}");
        (code - 32, out.stdout)
    }
    /// Every selector with every `SIGNING_KEY` value, and then the selectors
    /// that have no name.
    struct Channel {
        f: Fixture,
        /// The page that OpenSSL sealed for each valid selector.
        requests: [[u8; 4096]; 2],
        /// The sealed response, the report and its three `SIGNING_KEY` bits.
        responses: Vec<([u8; 4096], Bytes, u8)>,
        invalid: Vec<u8>,
    }
    impl Channel {
        fn new(seed: &mut Seed) -> Self {
            let f = fixture();
            let requests = [VCEK, VLEK].map(|select| {
                let mut page = message(1, None);
                page[SNP_GUEST_MSG_HDR_SIZE + SNP_MSG_REPORT_REQ_OFF_KEY_SEL] = select;
                crypt(&f, &page, true)
            });
            let responses = (0..8)
                .map(|signing| {
                    let mut raw = seed.bytes::<1184>().to_vec();
                    raw[80..144].fill(8);
                    raw[48..52].fill(0);
                    let other = seed.byte() & !SNP_REPORT_FLAGS_SIGNING_KEY_MASK;
                    raw[SNP_REPORT_OFF_FLAGS] = signing << 2 | other;
                    (crypt(&f, &message(2, Some(&raw)), true), raw, signing)
                })
                .collect();
            let mut invalid = vec![0, 3, 255];
            invalid.extend((0..5).map(|_| 3 + seed.byte() % 253));
            Self {
                f,
                requests,
                responses,
                invalid,
            }
        }
        fn contract(&self, probe: &str, mode: &'static str) -> Result<(), MutantFail> {
            for (select, request) in [VCEK, VLEK].into_iter().zip(&self.requests) {
                for (resp, raw, signing) in &self.responses {
                    let (flags, out) = exchange(&self.f, probe, select, resp);
                    assert_eq!(flags & 7, 7);
                    if out[..4096] != request[..] {
                        // The tag is valid, or `crypt` fails the test.
                        let plain = crypt(&self.f, &out[..4096], false);
                        let at = SNP_GUEST_MSG_HDR_SIZE + SNP_MSG_REPORT_REQ_OFF_KEY_SEL;
                        let sent = plain[at];
                        return Err(MutantFail::SelectorSent { mode, select, sent });
                    }
                    let signing = *signing;
                    match (flags >> 3, signing == select - 1) {
                        (1, true) => assert_eq!(out[4096..], raw[..]),
                        (2, false) => assert_eq!(out[4096..], [0; 1184]),
                        (1, false) => {
                            return Err(MutantFail::Confused {
                                mode,
                                select,
                                signing,
                            });
                        }
                        (2, true) => return Err(MutantFail::Refused { mode, select }),
                        other => panic!("{other:?}"),
                    }
                }
            }
            for &select in &self.invalid {
                let (flags, out) = exchange(&self.f, probe, select, &self.responses[0].0);
                if flags != 1 {
                    return Err(MutantFail::SelectorSealed { mode, select });
                }
                assert_eq!(out[..4096], [0; 4096]);
            }
            Ok(())
        }
    }
    #[test]
    fn m147_08_key_selector_and_signing_key() {
        let mut seed = Seed::new();
        let c = Channel::new(&mut seed);
        let bind = "ok = bound && ";
        let vcek = "selected == SNP_KEY_SEL_VCEK && signing == 0u8";
        let store = "    ch.pending_key_sel[0] = key_sel;\n";
        let unset = swap(STD_TEE, store, "");
        let open = swap(
            &unset,
            vcek,
            "selected != SNP_KEY_SEL_VLEK && signing == 0u8",
        );
        let with = |from: &str, to: &str| swap(STD_TEE, from, to);
        let mutants = [
            ("ignored", with(bind, "ok = ")),
            ("either", with(vcek, "signing == 0u8")),
            (
                "reserved",
                with(
                    "selected == SNP_KEY_SEL_VLEK && signing == 4u8",
                    "selected == SNP_KEY_SEL_VLEK && signing >= 4u8",
                ),
            ),
            (
                "invalid",
                with(
                    "if key_sel != SNP_KEY_SEL_VCEK && key_sel != SNP_KEY_SEL_VLEK {",
                    "if key_sel == 254u8 && vmpl == 9u32 {",
                ),
            ),
            (
                "sent",
                with("plain[68] = key_sel;", "plain[68] = SNP_KEY_SEL_VCEK;"),
            ),
            ("unset", unset),
            ("open", open),
        ];
        build_mutants(&c.f.0, CHANNEL, CHANNEL_DRIVER, &mutants);
        for mode in MODES {
            let good = format!("control{mode}");
            // The full selector range, with no named value left out.
            for select in (0..=255).filter(|s| ![VCEK, VLEK].contains(s)) {
                let (flags, _) = exchange(&c.f, &good, select, &c.responses[0].0);
                assert_eq!(flags, 1, "{select}");
            }
            for (what, file, expected) in [
                (
                    "SIGNING_KEY ignored",
                    "ignored",
                    MutantFail::Confused {
                        mode,
                        select: VCEK,
                        signing: 1,
                    },
                ),
                (
                    "VCEK report for a VLEK request",
                    "either",
                    MutantFail::Confused {
                        mode,
                        select: VLEK,
                        signing: 0,
                    },
                ),
                (
                    "reserved SIGNING_KEY for a VLEK request",
                    "reserved",
                    MutantFail::Confused {
                        mode,
                        select: VLEK,
                        signing: 2,
                    },
                ),
                (
                    "selector not checked",
                    "invalid",
                    MutantFail::SelectorSealed { mode, select: 0 },
                ),
                (
                    "selector not sent",
                    "sent",
                    MutantFail::SelectorSent {
                        mode,
                        select: VLEK,
                        sent: VCEK,
                    },
                ),
                (
                    "selector not stored",
                    "unset",
                    MutantFail::Refused { mode, select: VCEK },
                ),
            ] {
                killed(
                    &format!("M147-08 {what}, {mode}"),
                    &good,
                    &format!("{file}{mode}"),
                    |probe| c.contract(probe, mode),
                    &expected,
                );
            }
            // A selector of zero never reaches `open` in a correct library. If
            // it does, the exact comparisons still refuse each SIGNING_KEY.
            let closed = |probe: &String| {
                for (resp, _, signing) in &c.responses {
                    for select in [VCEK, VLEK] {
                        let (flags, _) = exchange(&c.f, probe, select, resp);
                        if flags >> 3 != 2 {
                            return Err(MutantFail::Confused {
                                mode,
                                select,
                                signing: *signing,
                            });
                        }
                    }
                }
                Ok(())
            };
            killed(
                &format!("M147-08 unset selector counts as VCEK, {mode}"),
                &format!("unset{mode}"),
                &format!("open{mode}"),
                closed,
                &MutantFail::Confused {
                    mode,
                    select: VCEK,
                    signing: 0,
                },
            );
        }
    }

    const LEGACY: u8 = 4;
    const MISSING_CRL: u8 = 2;
    /// One complete set of inputs for the `VERIFY` probe.
    #[derive(Clone)]
    struct Inputs {
        op: u8,
        report: Bytes,
        root: Bytes,
        leaf: Bytes,
        ca: Bytes,
        crl: Bytes,
        csp: Bytes,
        data: Bytes,
        measurement: Bytes,
    }
    impl Inputs {
        /// 0 is a refusal, 1 is the expected identity, and 2 is an identity with
        /// other fields.
        fn verdict(&self, f: &Fixture, probe: &str) -> i32 {
            let certs = table(&[
                (SNP_GUID_VLEK, &self.leaf),
                (SNP_GUID_ASK, &self.ca),
                (SNP_GUID_CRL, &self.crl),
            ]);
            let parts = [
                &self.report,
                &self.root,
                &certs,
                &self.csp,
                &self.data,
                &self.measurement,
            ];
            let mut cmd = Command::new(f.0.join(probe));
            cmd.arg(self.op.to_string())
                .args(parts.map(|p| p.len().to_string()))
                .args(["0", "0"]);
            let out = run(cmd, &parts.map(Vec::as_slice).concat());
            match out.status.code() {
                Some(code @ 0..=2) => code,
                other => panic!("{probe} op={} {other:?}", self.op),
            }
        }
    }
    /// The certificates and reports that the tests combine.
    struct Lane {
        f: Fixture,
        vlek: Inputs,
        vcek: Inputs,
        /// A chain below another root with the same name.
        attacker: Inputs,
        other_root: Bytes,
        revoked: Bytes,
        expired: Bytes,
        no_csp: Bytes,
        both_ids: Bytes,
        other_csp: Bytes,
        confused: Bytes,
    }
    /// The common AMD extensions for the reported TCB of `signed_report`.
    fn field(suffix: &[u8], v: &[u8]) -> Bytes {
        let id = [&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat();
        ext(&id, false, v)
    }
    fn issue(f: &Fixture, key: &str, extra: &[&Bytes]) -> Bytes {
        let mut list = vec![field(&[1], &int(0))];
        for (id, n) in [(1, 1), (2, 2), (3, 3), (8, 129)] {
            list.push(field(&[3, id], &int(n)));
        }
        list.extend(extra.iter().map(|e| (*e).clone()));
        certificate(f, "asvk", key, 0, &list)
    }
    /// A name, the replaced library modules, and the evidence.
    type Case = (&'static str, Vec<(&'static str, String)>, Inputs);
    impl Lane {
        fn new() -> Self {
            let csp = field(&[5], &der(22, b"Acme"));
            let chip = field(&[4], &[6; 64]);
            let chain = |f: &Fixture, key: &str, flags: u8, id: &Bytes| Inputs {
                op: if key == "vlek" { 0 } else { LEGACY },
                root: certificate(f, "ark", "ark", 1, &ca_ext(1)),
                ca: certificate(f, "ark", "asvk", 2, &ca_ext(0)),
                leaf: issue(f, key, &[id]),
                report: signed_report(f, key, flags),
                crl: crl(f, 9),
                csp: b"Acme".to_vec(),
                data: vec![8; 64],
                measurement: vec![9; 48],
            };
            // The name of a fixture directory contains its thread.
            let attacker = std::thread::spawn({
                let csp = csp.clone();
                move || chain(&Fixture::new(), "vlek", SNP_SIGNING_KEY_VLEK, &csp)
            });
            let f = Fixture::new();
            let vlek = chain(&f, "vlek", SNP_SIGNING_KEY_VLEK, &csp);
            let mut chip_bound = chain(&f, "vcek", SNP_SIGNING_KEY_VCEK, &chip);
            chip_bound.ca.clone_from(&vlek.ca);
            Self {
                attacker: attacker.join().unwrap(),
                other_root: certificate(&f, "other", "other", 1, &ca_ext(1)),
                revoked: crl(&f, 2),
                expired: crl_until(&f, 9, b"260901000000Z"),
                no_csp: issue(&f, "vlek", &[]),
                both_ids: issue(&f, "vlek", &[&csp, &chip]),
                other_csp: issue(&f, "vlek", &[&field(&[5], &der(22, b"Acma"))]),
                confused: issue(&f, "vcek", &[&chip, &csp]),
                f,
                vlek,
                vcek: chip_bound,
            }
        }
        /// The evidence of the attacker, with the pinned root and a real CRL.
        fn forged_chain(&self) -> Inputs {
            Inputs {
                root: self.vlek.root.clone(),
                crl: self.vlek.crl.clone(),
                ..self.attacker.clone()
            }
        }
        fn report(&self, flags: u8, family: u8) -> Inputs {
            Inputs {
                report: signed_report_custom(&self.f, "vlek", flags, family, 0),
                ..self.vlek.clone()
            }
        }
        /// The valid chains work, and `bad` does not.
        fn refuses(
            &self,
            probe: &str,
            mode: &'static str,
            case: &'static str,
            bad: &Inputs,
        ) -> Result<(), MutantFail> {
            assert_eq!(self.vlek.verdict(&self.f, probe), 1, "{probe}");
            assert_eq!(self.vcek.verdict(&self.f, probe), 1, "{probe}");
            if bad.verdict(&self.f, probe) != 0 {
                return Err(MutantFail::Accepted { mode, case });
            }
            Ok(())
        }
        /// Each mutant is a name, its library modules and the evidence that it
        /// must accept.
        fn kill(&self, prefix: &str, mutants: Vec<Case>) {
            let mut list: Vec<Mutant> = vec![];
            let mut cases = vec![];
            let names: Vec<_> = (0..mutants.len()).map(|i| format!("m{i}")).collect();
            for (file, (case, modules, bad)) in names.iter().zip(mutants) {
                list.push((file, modules));
                cases.push((file, case, bad));
            }
            build_library_mutants(&self.f.0, VERIFY, DRIVER, &list);
            for mode in MODES {
                for (file, case, bad) in &cases {
                    killed(
                        &format!("{prefix} {case}, {mode}"),
                        &format!("control{mode}"),
                        &format!("{file}{mode}"),
                        |probe| self.refuses(probe, mode, case, bad),
                        &MutantFail::Accepted { mode, case },
                    );
                }
            }
        }
    }
    fn tee(from: &str, to: &str) -> (&'static str, String) {
        ("std.tee", swap(STD_TEE, from, to))
    }
    fn x509(from: &str, to: &str) -> (&'static str, String) {
        ("std.crypto.x509", swap(STD_X509, from, to))
    }
    /// Change one function that shares its text with other functions.
    fn x509_in(function: &str, from: &str, to: &str) -> (&'static str, String) {
        let start = STD_X509.find(function).unwrap();
        let len = STD_X509[start..].find("\n}\n").unwrap();
        let body = &STD_X509[start..start + len];
        x509(body, &swap(body, from, to))
    }

    fn flip(seed: &mut Seed, bytes: &mut [u8]) {
        bytes[seed.index(bytes.len())] ^= 1 << seed.below(8);
    }
    /// Every fault category of `seeded_chain_policy` and its number of variants
    /// for a VLEK and for a VCEK. A VCEK request has no CSP or VLEK arguments.
    const FAULTS: [(&str, usize, usize); 14] = [
        ("another root", 1, 1),
        ("the root of the attacker", 1, 1),
        ("the ASVK of the attacker", 1, 1),
        ("a revoked ASVK", 1, 1),
        ("an expired CRL", 1, 1),
        ("the CRL of the attacker", 1, 1),
        ("other report data", 1, 1),
        ("another measurement", 1, 1),
        ("a changed report", 1, 1),
        ("another leaf identity", 3, 1),
        ("another signing key", 5, 1),
        ("another CSP", 1, 0),
        ("another operation", 3, 0),
        ("a Turin family", 1, 0),
    ];
    /// Each named fault alone, and then up to three seeded faults together. One
    /// fault is enough to refuse.
    #[test]
    fn seeded_chain_policy() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        build_library_mutants(&lane.f.0, VERIFY, DRIVER, &[]);
        let reports: Vec<_> = [0, 2, 3, 7]
            .iter()
            .map(|signing| lane.report(signing << 2, 25).report)
            .collect();
        let family = lane.report(SNP_SIGNING_KEY_VLEK, 26).report;
        let apply = |seed: &mut Seed, e: &mut Inputs, vcek: bool, fault: usize, variant: usize| {
            match fault {
                0 => e.root.clone_from(&lane.other_root),
                1 => e.root.clone_from(&lane.attacker.root),
                2 => e.ca.clone_from(&lane.attacker.ca),
                3 => e.crl.clone_from(&lane.revoked),
                4 => e.crl.clone_from(&lane.expired),
                5 => e.crl.clone_from(&lane.attacker.crl),
                6 => flip(seed, &mut e.data),
                7 => flip(seed, &mut e.measurement),
                // The signature covers the first 672 bytes.
                8 => flip(seed, &mut e.report[..672]),
                9 if vcek => e.leaf.clone_from(&lane.confused),
                9 => {
                    let leaves = [&lane.no_csp, &lane.both_ids, &lane.other_csp];
                    e.leaf.clone_from(leaves[variant]);
                }
                10 if vcek => e.report.clone_from(&lane.vlek.report),
                10 => {
                    let report = reports.get(variant).unwrap_or(&lane.vcek.report);
                    e.report.clone_from(report);
                }
                11 => flip(seed, &mut e.csp),
                12 => e.op = [1, MISSING_CRL, 6][variant],
                13 => e.report.clone_from(&family),
                _ => unreachable!(),
            }
        };
        let good = |vcek: bool| if vcek { &lane.vcek } else { &lane.vlek };
        let check = |e: &Inputs, clean: bool, name: &str| {
            for mode in MODES {
                let got = e.verdict(&lane.f, &format!("control{mode}"));
                assert_eq!(got, i32::from(clean), "{name} {mode}");
            }
        };
        let acma = Inputs {
            leaf: lane.other_csp.clone(),
            csp: b"Acma".to_vec(),
            ..lane.vlek.clone()
        };
        check(&acma, true, "matching other_csp Acma");
        for vcek in [false, true] {
            check(good(vcek), true, &format!("no fault, vcek={vcek}"));
            for (fault, (name, variants, chip_variants)) in FAULTS.into_iter().enumerate() {
                for variant in 0..if vcek { chip_variants } else { variants } {
                    let mut e = good(vcek).clone();
                    apply(&mut seed, &mut e, vcek, fault, variant);
                    check(&e, false, &format!("{name} {variant}, vcek={vcek}"));
                }
            }
        }
        for trial in 0..96 {
            let vcek = seed.below(4) == 0;
            let mut e = good(vcek).clone();
            let count = if trial % 4 == 0 { 0 } else { 1 + seed.below(3) };
            let mut applied = vec![];
            for _ in 0..count {
                let fault = seed.index(FAULTS.len());
                let (name, variants, chip_variants) = FAULTS[fault];
                let variants = if vcek { chip_variants } else { variants };
                if variants == 0 {
                    continue;
                }
                let variant = seed.index(variants);
                apply(&mut seed, &mut e, vcek, fault, variant);
                applied.push(name);
            }
            // Two flips can restore the same bit, or leaf + CSP mutations can both land on Acma.
            let clean = [&lane.vlek, &lane.vcek, &acma].iter().any(|good| {
                good.op == e.op
                    && [
                        (&good.root, &e.root),
                        (&good.ca, &e.ca),
                        (&good.crl, &e.crl),
                        (&good.data, &e.data),
                        (&good.measurement, &e.measurement),
                        (&good.report, &e.report),
                        (&good.leaf, &e.leaf),
                        (&good.csp, &e.csp),
                    ]
                    .iter()
                    .all(|(a, b)| a == b)
            });
            assert!(!applied.is_empty() || clean);
            check(&e, clean, &format!("trial {trial} vcek={vcek} {applied:?}"));
        }
    }

    #[test]
    fn m147_09_untrusted_ark() {
        let _seed = Seed::new();
        let lane = Lane::new();
        let good = &lane.vlek;
        build_library_mutants(&lane.f.0, VERIFY, DRIVER, &[]);
        // The chain of the attacker is valid below the root of the attacker.
        assert_eq!(lane.attacker.verdict(&lane.f, "control--dev"), 1);
        for root in [&lane.other_root, &lane.attacker.root] {
            let e = Inputs {
                root: root.clone(),
                ..good.clone()
            };
            for mode in MODES {
                assert_eq!(e.verdict(&lane.f, &format!("control{mode}")), 0);
            }
        }
        let link = |line: &str| x509_in("fn attest_chain_profile(", line, "");
        lane.kill(
            "M147-09",
            vec![
                (
                    "ASVK of an untrusted ARK",
                    vec![link(
                        "    let _ = x509_attest_verify_sig(intermediate, ca, root, r)?;\n",
                    )],
                    lane.forged_chain(),
                ),
                (
                    "VLEK of an untrusted ASVK",
                    vec![link(
                        "    let _ = x509_attest_verify_sig(leaf, c, intermediate, ca)?;\n",
                    )],
                    Inputs {
                        ca: good.ca.clone(),
                        ..lane.forged_chain()
                    },
                ),
            ],
        );
    }

    #[test]
    fn m147_10_missing_revoked_or_expired_crl() {
        let _seed = Seed::new();
        let lane = Lane::new();
        let with = |op: u8, crl: &Bytes| Inputs {
            op,
            crl: crl.clone(),
            ..lane.vlek.clone()
        };
        let status = |from: &str, to: &str| x509_in("fn x509_attest_verify_crl(", from, to);
        lane.kill(
            "M147-10",
            vec![
                (
                    "missing CRL",
                    vec![
                        tee("asvk_crl_der.len == 0usize || ", ""),
                        x509_in(
                            "pub fn x509_attest_amd_vlek_chain(",
                            "crl.len == 0usize || ",
                            "",
                        ),
                    ],
                    with(MISSING_CRL, &lane.vlek.crl),
                ),
                (
                    "revoked ASVK",
                    vec![status(
                        "X509RevocationStatus::Revoked => Result::Err(X509Error::Untrusted)",
                        "X509RevocationStatus::Revoked => Result::Ok(true)",
                    )],
                    with(0, &lane.revoked),
                ),
                (
                    "expired CRL",
                    // This clock is before the `nextUpdate` of the expired CRL.
                    vec![status("now + 62135596800u64", "now + 62115596800u64")],
                    with(0, &lane.expired),
                ),
            ],
        );
    }

    #[test]
    fn m147_11_csp_id_and_hardware_id() {
        let _seed = Seed::new();
        let lane = Lane::new();
        let leaf = |good: &Inputs, leaf: &Bytes| Inputs {
            leaf: leaf.clone(),
            ..good.clone()
        };
        let refuse = "                    return Result::Err(X509Error::Identity);\n";
        let skip = |guard: &str| {
            let from = format!("                if {guard} {{\n{refuse}");
            let to = format!("                if {guard} {{\n                    continue;\n");
            x509_in("fn attest_extensions(", &from, &to)
        };
        lane.kill(
            "M147-11",
            vec![
                (
                    "csp_id on a VCEK",
                    vec![skip("!vlek")],
                    leaf(&lane.vcek, &lane.confused),
                ),
                (
                    "hwID on a VLEK",
                    vec![skip("vlek")],
                    leaf(&lane.vlek, &lane.both_ids),
                ),
                (
                    "another csp_id",
                    vec![x509(
                        "ct_eq_bytes(b[id.off..id.end], csp) != 1u8",
                        "ct_eq_bytes(b[id.off..id.end], csp) > 1u8",
                    )],
                    leaf(&lane.vlek, &lane.other_csp),
                ),
                (
                    "no csp_id",
                    vec![x509(
                        "if !amd || found != required {",
                        "if !amd || (found != required && !(vlek && found == 61u8)) {",
                    )],
                    leaf(&lane.vlek, &lane.no_csp),
                ),
            ],
        );
    }

    #[test]
    fn m147_12_generation_signing_key_and_expected_values() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        let good = &lane.vlek;
        let (mut data, mut measurement) = (good.clone(), good.clone());
        flip(&mut seed, &mut data.data);
        flip(&mut seed, &mut measurement.measurement);
        let turin = Inputs {
            op: 1,
            ..good.clone()
        };
        let both = "if (data_ok & measurement_ok) != 1u8 {\n                return Option::None;\n            }\n            Option::Some(VerifiedSevSnpVlekIdentity {";
        let only = |name: &str| tee(both, &both.replace("(data_ok & measurement_ok)", name));
        lane.kill(
            "M147-12",
            vec![
                (
                    "Turin generation",
                    vec![tee(
                        "expected_generation != SEV_SNP_GEN_MILAN_GENOA || asvk_crl_der",
                        "asvk_crl_der",
                    )],
                    turin,
                ),
                (
                    "Turin report family",
                    vec![tee(
                        "p.version != 2u32 && (raw_report[392] != 25u8 || (model > 31u8",
                        "p.version != 2u32 && ((raw_report[392] != 25u8 && raw_report[392] != 26u8) || (model > 31u8",
                    )],
                    lane.report(SNP_SIGNING_KEY_VLEK, 26),
                ),
                (
                    "other report data",
                    vec![only("measurement_ok")],
                    data,
                ),
                ("other measurement", vec![only("data_ok")], measurement),
                (
                    "SIGNING_KEY of a VCEK",
                    vec![tee("(raw_report[72] & 28u8) != 4u8 || ", "")],
                    lane.report(SNP_SIGNING_KEY_VCEK, 25),
                ),
            ],
        );
    }

    #[test]
    fn verifier_stack_budgets() {
        let _seed = Seed::new();
        // v4 stays within 81,472 bytes and v5 within 98,304 bytes.
        check_stack();
        let f = Fixture::new();
        for mode in MODES {
            for (name, args, limit) in [
                (
                    "verify_tdx_quote_v5_with_pcs_ex",
                    "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0],true",
                    98_304,
                ),
                (
                    "verify_sev_snp_report_with_vlek_chain",
                    "b[..],b[..],b[..],b[..],b[..],1800000000u64,0u8,b[..],b[..],b[..48],0u64",
                    48_128,
                ),
            ] {
                eprintln!("{name}");
                f.build(
                    mode,
                    &format!("module m
import std.tee {{{name}}}
fn main(sink root:RootCap)->i32{{let b=[0u8;64]; match {name}({args}){{Option::None=>0i32,Option::Some(id)=>1i32}}}}"),
                    limit,
                );
            }
        }
    }
}

/// Lane 3: the frozen images, sizes and stack budgets of earlier releases.
#[allow(dead_code)]
mod images {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");
    pub fn frozen() {
        // PVH and one vCPU of each IGVM type, then the shared windows.
        check_private_images();
        check_baseline();
    }
}
mod baselines {
    use super::machine::snp::{Guest, Stop};
    use super::tee_abi_ref::*;
    use super::{PAGE, Seed, image, images, sha256, vp, wasi};
    use std::{fs, path::PathBuf, process::Command};
    include!("common/release_sizes.rs");
    include!("common/boot_stub.rs");

    #[test]
    fn frozen_digests() {
        let _seed = Seed::new();
        images::frozen();
        for (tee, n, len, hash) in [
            (
                "sev-snp",
                2,
                M134_BASELINE_SNP_V2_LEN,
                M134_BASELINE_SNP_V2_SHA256,
            ),
            (
                "sev-snp",
                64,
                M134_BASELINE_SNP_V64_LEN,
                M134_BASELINE_SNP_V64_SHA256,
            ),
            (
                "tdx",
                2,
                M134_BASELINE_TDX_V2_LEN,
                M134_BASELINE_TDX_V2_SHA256,
            ),
            (
                "tdx",
                64,
                M134_BASELINE_TDX_V64_LEN,
                M134_BASELINE_TDX_V64_SHA256,
            ),
        ] {
            let (tee, count) = (format!("--boot-tee={tee}"), format!("--boot-vcpus={n}"));
            let flags = ["--boot-format=igvm", &tee, &count];
            let bytes = image(M134_BASELINE_SOURCE, &flags);
            assert_eq!(bytes.len(), len, "{tee} {n}");
            assert_eq!(sha256::digest(bytes), hash, "{tee} {n}");
        }
    }

    #[test]
    fn release_sizes() {
        let _seed = Seed::new();
        check_release_sizes();
    }

    /// The three intrinsics keep the limits of a 64-vCPU image.
    #[test]
    fn boot_budgets() {
        const BASE: u64 = 0x10_0000;
        let _seed = Seed::new();
        let snp = "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
let u=cap_unsafe(root);let r=mmio_region(0x8000000000u64,4096u64,ReadWrite,u32);var w=[0u64;64];
var key:[u8;32]@enclave=[0u8;32];
if !tee_snp_take_vmpck(0u8,inout key[..]) {trap();}
tee_snp_mmio_read_u32(r,0usize,inout w[..]);
let s=tee_snp_extended_guest_request(inout dma,0usize,4096usize,8192usize,8usize,inout w[..]);}";
        let tdx = "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
let u=cap_unsafe(root);let d=[7u8;64];var o=[0u8;1024];var w=[0u64;1];
let s=tee_tdx_get_report(d[..],inout o[..]);
let q=tee_tdx_get_quote(inout dma,0usize,131072usize,inout w[..]);}";
        // Eight windows in separate 512 GiB slots need the most page tables.
        let windows: Vec<_> = (1u64..=8)
            .map(|i| format!("--boot-mmio={:#x}:262144", i << 39))
            .collect();
        for (tee, src) in [("sev-snp", snp), ("tdx", tdx)] {
            let tee = format!("--boot-tee={tee}");
            let mut flags = vec!["--boot-format=igvm", &tee, "--boot-vcpus=64"];
            flags.push("--boot-dma-shared=2097152");
            if src == snp {
                flags.extend(windows.iter().map(String::as_str));
            }
            let bytes = image(src, &flags);
            let code = page_offset(&bytes, BASE);
            let stub = stub_len(&bytes[code..code + 4_096]);
            let mut g = Guest::vp(&bytes, vp(64, 0));
            assert_eq!(g.run(), Stop::Main);
            let root = g.cr3 & !(1 << SEV_SNP_CBIT_POS);
            let tables = (g.idtr - root) / PAGE;
            let end = g.idtr + 3 * PAGE;
            let code = &bytes[code..code + stub];
            let used = code.iter().rposition(|&b| b != 0).unwrap() + 1;
            let ram = end - BASE;
            eprintln!("{tee}: region={stub} code={used} tables={tables} RAM={ram}");
            assert!(stub_fits(stub), "{tee} {stub}");
            assert!(tables > 0 && tables <= 64, "{tee} {tables}");
            assert!(end < 16 * 1_024 * 1_024, "{tee} {end:#x}");
        }
    }

    #[test]
    fn channel_stack_budget() {
        const LIMIT: usize = 16_384;
        let _seed = Seed::new();
        let d = wasi::temp();
        d.grant("\"Declassify\"");
        for (name, call) in [
            (
                "snp_channel_seal_report_request",
                "inout ch,data[..],0u32,inout page[..],d",
            ),
            (
                "snp_channel_seal_report_request_ex",
                "inout ch,data[..],0u32,2u8,inout page[..],d",
            ),
            (
                "snp_channel_open_report_response",
                "inout ch,page[..],inout report[..],d",
            ),
        ] {
            d.source(&format!(
                "import std.tee {{SnpGuestChannel,snp_channel,snp_channel_drop,{name}}}
fn main(sink root:RootCap)->i32{{let d=cap_declassify(root);var ch:SnpGuestChannel@enclave=snp_channel();
var page=[0u8;4096];let data=[0u8;64];var report=[0u8;1184];let ok={name}({call});
snp_channel_drop(sink ch);if ok{{1i32}}else{{0i32}}}}"
            ));
            for mode in super::MODES {
                let limit = format!("--max-stack-bytes={LIMIT}");
                let args = ["build", "m.sx", mode, "--no-cache", "--emit=exe", &limit];
                let text = d.run(&args, "", None);
                let (_, size) = text.split_once("\"max_call_chain_bytes\":").unwrap();
                let size: usize = size.split([',', '}']).next().unwrap().parse().unwrap();
                eprintln!("{name} {mode}: {size} bytes");
                assert!((1..=LIMIT).contains(&size));
            }
        }
    }

    /// No new dependency, unsafe Rust or diagnostic code, and one version.
    #[test]
    fn inventory() {
        let _seed = Seed::new();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
        let mut internal = 0;
        let mut external = vec![];
        for package in lock.split("[[package]]\n").skip(1) {
            let field = |name: &str| {
                let prefix = format!("{name} = \"");
                let line = package.lines().find_map(|l| l.strip_prefix(&prefix));
                line.map(|l| l.trim_end_matches('"').to_owned())
            };
            if field("source").is_some() {
                external.push(["name", "version", "source", "checksum"].map(|k| field(k).unwrap()));
            } else {
                assert_eq!(field("version").as_deref(), Some("2.21.0"));
                internal += 1;
            }
        }
        assert_eq!((external.len(), internal), (44, 10));
        external.sort_unstable();
        let rows: String = external.iter().map(|r| r.join("\t") + "\n").collect();
        let digest = include_str!("fixtures/cargo_lock_external.sha256").trim();
        assert_eq!(sha256::digest(rows.into_bytes()), digest);
        let mut crates = 0;
        for dir in fs::read_dir(root.join("crates")).unwrap() {
            let src = dir.unwrap().path().join("src");
            for name in ["lib.rs", "main.rs"] {
                if let Ok(text) = fs::read_to_string(src.join(name)) {
                    let forbid = text.lines().any(|l| l == "#![forbid(unsafe_code)]");
                    assert!(forbid, "{}", src.join(name).display());
                    crates += 1;
                }
            }
        }
        assert_eq!(crates, 10);
        let codes: Vec<_> = silex_diag::ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        let count = |prefix| codes.iter().filter(|c| c.starts_with(prefix)).count();
        assert_eq!((count("E"), count("W"), codes.len()), (109, 2, 111));
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .arg("--version")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "silexc 2.21.0\n");
    }
}
