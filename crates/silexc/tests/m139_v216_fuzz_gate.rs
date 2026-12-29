#![forbid(unsafe_code)]
//! Replay any lane with `SILEX_SIM_SEED` (decimal or hexadecimal).
//! The suite includes fixed M136, M137 and M138 checks and seeded trials.
//! The tests are independent and run in no fixed order.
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

struct Seed(u64);
impl Seed {
    /// Cargo shows this line for every failed test.
    fn new() -> Self {
        let seed = std::env::var("SILEX_SIM_SEED").map_or(0x511e_7216, |v| {
            let s = v.replace('_', "");
            s.strip_prefix("0x")
                .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
                .expect("SILEX_SIM_SEED must be a decimal or hexadecimal u64")
        });
        eprintln!("SILEX_SIM_SEED={seed:#x}");
        Self(seed)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn index(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap()
    }
}

/// The control must pass, and the mutant must return exactly `expected`. Nothing
/// catches a panic here, so an unrelated assertion fails the gate.
fn killed<T: PartialEq, E: std::fmt::Debug + PartialEq>(
    name: &str,
    control: &T,
    mutant: &T,
    check: impl Fn(&T) -> Result<(), E>,
    expected: &E,
) {
    assert!(control != mutant, "mutation did not reach {name}");
    assert_eq!(check(control), Ok(()), "control: {name}");
    assert_eq!(check(mutant).as_ref(), Err(expected), "mutant: {name}");
    eprintln!("killed: {name}");
}
fn find(bytes: &[u8], pattern: &[u8]) -> Vec<usize> {
    bytes
        .windows(pattern.len())
        .enumerate()
        .filter_map(|(i, w)| (w == pattern).then_some(i))
        .collect()
}
fn only(bytes: &[u8], pattern: &[u8]) -> usize {
    let [at] = find(bytes, pattern)[..] else {
        panic!("pattern {pattern:x?} is not unique")
    };
    at
}
/// Replace text that must occur exactly once.
fn swap(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to)
}
/// Return the file offset of the page that is loaded at `gpa`.
fn page_offset(image: &[u8], gpa: u64) -> usize {
    let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let page = |at: usize| u64::from_le_bytes(image[at + 8..at + 16].try_into().unwrap());
    let mut at = 72;
    while word(at) != tee_abi_ref::IGVM_VHT_PAGE_DATA || page(at) != gpa {
        at += tee_abi_ref::igvm_vht_aligned_size(word(at + 4) as usize);
    }
    word(at + 20) as usize
}
fn vp(count: u32, index: u32) -> machine::snp::VpInfo {
    machine::snp::VpInfo {
        count,
        index,
        status: 0,
        rcx: 48,
        rdx: 1 << 28,
    }
}
/// Disassemble an object into one line for each instruction, without addresses.
fn disassemble(path: &std::path::Path) -> Vec<String> {
    let out = std::process::Command::new("objdump")
        .arg("-d")
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let mut lines: Vec<String> = vec![];
    for line in text.lines() {
        let Some((_, code)) = line.trim().split_once(":\t").or(line.split_once(": ")) else {
            continue;
        };
        let words: Vec<_> = code
            .split_whitespace()
            .skip_while(|w| w.len() == 2 && w.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect();
        match lines.last_mut() {
            // LLVM prints the LOCK prefix on a line of its own.
            Some(last) if last == "lock" => *last = format!("lock {}", words.join(" ")),
            _ => lines.push(words.join(" ")),
        }
    }
    lines
}

mod smp {
    use super::machine::snp::{Guest, Stop};
    use super::tee_abi_ref::*;
    use super::{Seed, killed, only, page_offset, sha256, swap, vp, wasi};
    use std::fs;
    const X86: &str = "x86_64-unknown-none-elf";
    const EPOCH: u64 = SMP_STATE_OFF_EPOCH as u64;
    const TEES: [&str; 2] = ["sev-snp", "tdx"];

    /// One variant for each assertion that can kill a dispatch mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// A vCPU with a nonzero ID took the dispatch claim.
        NonBspClaim { id: u64, flags: u64 },
        /// A dispatch started while bit 1 was already set.
        ReentrantEpoch { epoch: u64 },
        Ordering {
            emitter: &'static str,
            site: &'static str,
            found: Vec<String>,
        },
        /// A worker did not get the offset and length that belong to its ID.
        Partition {
            id: u64,
            expected: [u64; 2],
            found: [u64; 2],
        },
        /// The number of workers that processed one output byte.
        Coverage { index: u64, applied: u64 },
        /// A fault published the normal shutdown value.
        ShutdownOnFault { epoch: u64 },
    }

    // `transform` triples each byte modulo 256. The source stores the lengths
    // multiplied by the inverse, 171, so only one application decodes them.
    // Each application of `count` advances a byte by one table step. The byte
    // then holds the exact number of workers that processed it.
    const WORKERS: &str = "
fn transform(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){
 for i in 0..chunk.len() {let old=chunk[i];chunk[i]=(((old as u32)*3u32)&255u32) as u8;}}
fn count(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){
 for i in 0..chunk.len() {let old=chunk[i];chunk[i]=input[old as usize];}}
fn empty(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){
 if chunk.len()!=0usize {chunk[0usize]=99u8;}}
";
    const BUFFER: usize = 4_224;
    const LENGTHS: usize = 4;
    /// The transform epoch, the seeded counter epochs and the empty epoch.
    const EPOCHS: u64 = LENGTHS as u64 + 2;

    fn epochs_source(lens: [u64; LENGTHS]) -> String {
        let digits: Vec<_> = lens
            .iter()
            .flat_map(|n| [n % 256, n / 256])
            .map(|n| format!("{}u8", n * 171 % 256))
            .collect();
        format!(
            "{WORKERS} fn main(sink root:RootCap){{let u=cap_unsafe(root);
var cfg=[{}];let c:MutSlice[u8]=cfg[..];
let table=[1u8,2u8,3u8,4u8,5u8,6u8,7u8,0u8];let input:Slice[u8]=table[..];
var b=[0u8;{BUFFER}];let out:MutSlice[u8]=b[..];
tee_smp_run(u,input,inout c,transform);
for k in 0..{LENGTHS} {{
 let size=(c[k*2usize] as usize)+(c[k*2usize+1usize] as usize)*256usize;
 tee_smp_run(u,input,inout out[8usize..8usize+size],count);
}}
tee_smp_run(u,input[0..0],inout out[0..0],empty);}}",
            digits.join(",")
        )
    }
    fn image(src: &str, tee: &str, n: u32) -> Vec<u8> {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(src);
        d.run(
            &[
                "build",
                "m.sx",
                "--freestanding",
                "--release",
                "--emit=exe",
                "--boot-format=igvm",
                &format!("--boot-tee={tee}"),
                &format!("--boot-vcpus={n}"),
                "--no-cache",
            ],
            X86,
            None,
        );
        fs::read(d.0.join("m")).unwrap()
    }

    /// Give each index in `0..len` to one vCPU by counting, not by division.
    fn partition(len: u64, n: u64) -> Vec<[u64; 2]> {
        let mut sizes = vec![0; usize::try_from(n).unwrap()];
        for i in 0..len {
            sizes[usize::try_from(i % n).unwrap()] += 1;
        }
        let mut start = 0;
        sizes
            .into_iter()
            .map(|size| {
                let slice = [start, size];
                start += size;
                slice
            })
            .collect()
    }

    /// Several vCPUs that share one physical memory and one RMP.
    struct Cpus {
        vps: Vec<Guest>,
        owner: usize,
    }
    impl Cpus {
        fn boot(image: &[u8], n: u32) -> Self {
            let mut vps: Vec<_> = (0..n).map(|i| Guest::vp(image, vp(n, i))).collect();
            assert_eq!(vps[0].run(), Stop::Main);
            Self { vps, owner: 0 }
        }
        fn on(&mut self, i: usize) -> &mut Guest {
            if i != self.owner {
                let [old, new] = self.vps.get_disjoint_mut([self.owner, i]).unwrap();
                new.share_memory(old);
                self.owner = i;
            }
            &mut self.vps[i]
        }
        fn step(&mut self, i: usize) -> Option<Stop> {
            self.on(i).step()
        }
        fn load(&self, a: u64) -> u64 {
            self.vps[self.owner].load(a, 8)
        }
    }
    fn state_of(g: &Guest) -> u64 {
        g.claims[0].target
    }

    /// How one epoch treats one selected AP.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Policy {
        Free,
        /// Hold the AP outside the worker until all other vCPUs are done.
        Late,
        /// Hold the AP between its worker return and its completion store.
        DelayedCompletion,
    }

    /// Run every epoch on one image under a seeded schedule.
    fn schedule(image: &[u8], n: u32, lens: [u64; LENGTHS], seed: &mut Seed) {
        let mut cpus = Cpus::boot(image, n);
        let state = state_of(&cpus.vps[0]);
        let count = u64::from(n);
        let done = |i: u64| state + SMP_STATE_OFF_DONE_EPOCH as u64 + 8 * i;
        let mut epoch = 0;
        let (mut policy, mut held, mut resume) = (Policy::Free, 0, None);
        let mut expected = (0, vec![], [0; 2]);
        let mut before: Vec<u8> = vec![];
        let mut steps = 0u64;
        loop {
            steps += 1;
            assert!(steps < 4_000_000, "epoch {epoch} {policy:?} did not finish");
            let i = if n == 1 || seed.below(3) == 0 {
                0
            } else {
                1 + seed.index(n as usize - 1)
            };
            if i != 0 && i == held {
                let others = (1..count).filter(|&j| j != held as u64);
                let waiting = epoch != 0 && {
                    let all = others.map(|j| cpus.load(done(j))).all(|e| e == epoch);
                    all && cpus.load(done(held as u64)) == epoch - 1
                };
                match (policy, resume) {
                    (Policy::DelayedCompletion, None) => {
                        // The return address is on the stack at worker entry.
                        let calls = cpus.vps[i].worker_calls.len() as u64;
                        assert_eq!(cpus.step(i), None);
                        if cpus.vps[i].worker_calls.len() as u64 > calls {
                            assert_eq!(calls + 1, epoch);
                            resume = Some(cpus.vps[i].load(cpus.vps[i].r[4], 8));
                        }
                        continue;
                    }
                    (Policy::DelayedCompletion, Some(ip)) if cpus.vps[i].ip != ip => {
                        assert_eq!(cpus.step(i), None);
                        continue;
                    }
                    _ if !waiting => continue,
                    _ => {
                        // Only this AP is missing. The BSP must keep waiting.
                        for _ in 0..200 + seed.below(400) {
                            assert_eq!(cpus.step(0), None);
                        }
                        // The BSP may still run its own large chunk. Neither
                        // case may release the dispatch.
                        assert_eq!(cpus.load(state), 3, "epoch {epoch} {policy:?}");
                        assert_eq!(cpus.load(state + EPOCH), epoch);
                        held = 0;
                    }
                }
            }
            let flags = if i == 0 { cpus.load(state) } else { 0 };
            let stop = cpus.step(i);
            if i != 0 {
                assert_eq!(stop, None, "vCPU {i}");
                continue;
            }
            if let Some(stop) = stop {
                assert_eq!(stop, Stop::Returned);
                break;
            }
            if cpus.load(state + EPOCH) != epoch {
                epoch += 1;
                assert_eq!((cpus.load(state + EPOCH), cpus.load(state)), (epoch, 3));
                let field = [
                    SMP_STATE_OFF_IN_PTR,
                    SMP_STATE_OFF_IN_LEN,
                    SMP_STATE_OFF_OUT_PTR,
                    SMP_STATE_OFF_OUT_LEN,
                ]
                .map(|off| cpus.load(state + off as u64));
                let len = match epoch {
                    1 => 2 * LENGTHS as u64,
                    EPOCHS => 0,
                    e => lens[usize::try_from(e - 2).unwrap()],
                };
                assert_eq!(
                    (field[1], field[3]),
                    (if epoch == EPOCHS { 0 } else { 8 }, len)
                );
                if epoch == EPOCHS {
                    assert_eq!(field[0], 1, "empty slices use a nonnull dummy pointer");
                }
                expected = (field[2], partition(len, count), [field[0], field[1]]);
                before = (0..len + 16)
                    .filter(|_| len != 0)
                    .map(|j| u8::try_from(cpus.vps[0].load(field[2] - 8 + j, 1)).unwrap())
                    .collect();
                policy = [Policy::Free, Policy::Late, Policy::DelayedCompletion][seed.index(3)];
                if epoch == 1 {
                    policy = Policy::Late;
                }
                held = if policy == Policy::Free {
                    0
                } else {
                    1 + seed.index(n as usize - 1)
                };
                resume = None;
            }
            if flags == 3 && cpus.load(state) == 1 && n > 1 {
                // The BSP released the dispatch. Every AP ran exactly once and
                // the join saw every completion.
                let (out, slices, [src, src_len]) = &expected;
                assert_eq!(held, 0, "epoch {epoch} finished without vCPU {held}");
                for (id, &[start, size]) in slices.iter().enumerate().skip(1) {
                    assert_eq!(cpus.load(done(id as u64)), epoch, "vCPU {id}");
                    let calls = &cpus.vps[id].worker_calls;
                    assert_eq!(calls.len() as u64, epoch, "vCPU {id}");
                    let ptr = if size == 0 { 1 } else { out + start };
                    assert_eq!(
                        calls.last().unwrap(),
                        &[id as u64, count, *src, *src_len, ptr, size]
                    );
                }
                for (j, &old) in before.iter().enumerate() {
                    let inside = (8..before.len() - 8).contains(&j);
                    let want = match (inside, epoch) {
                        (false, _) => old,
                        (true, 1) => old.wrapping_mul(3),
                        (true, _) => (old + 1) % 8,
                    };
                    let found = cpus.vps[0].load(out - 8 + j as u64, 1);
                    assert_eq!(found, u64::from(want), "epoch {epoch} byte {j}");
                }
            }
        }
        assert_eq!(epoch, if n == 1 { 0 } else { EPOCHS });
        assert_eq!(cpus.vps[0].claims.len() as u64, 1 + EPOCHS);
        if n == 1 {
            single(&cpus.vps[0], lens);
        }
        finish(&mut cpus, image, n, epoch);
    }
    /// One vCPU publishes no epoch. Check its byte stores against the lengths.
    fn single(g: &Guest, lens: [u64; LENGTHS]) {
        let state = state_of(g);
        let mut bytes = std::collections::BTreeMap::new();
        let mut claims = 0;
        let mut epochs = vec![vec![]; usize::try_from(EPOCHS).unwrap() + 1];
        for &(a, size, v) in &g.writes {
            assert!(a == state || !(state..state + 4096).contains(&a), "{a:x}");
            // The boot claim and both edges of each dispatch store the flags.
            if a == state {
                claims += 1;
            } else if size == 1 && claims > 1 {
                assert_eq!(claims % 2, 0, "a store outside a dispatch");
                epochs[claims / 2].push((a, v));
            }
        }
        for (e, &len) in lens.iter().enumerate() {
            let stores = &epochs[e + 2];
            assert_eq!(stores.len() as u64, len);
            for (j, &(a, v)) in stores.iter().enumerate() {
                assert_eq!(a, stores[0].0 + j as u64);
                let old = bytes.insert(a, v).unwrap_or(0);
                assert_eq!(v, old + 1);
            }
        }
        assert_eq!(epochs[1].len(), 2 * LENGTHS);
        assert!(epochs.last().unwrap().is_empty());
    }
    /// After shutdown, waiting APs and APs that start late all park.
    fn finish(cpus: &mut Cpus, image: &[u8], n: u32, epoch: u64) {
        let state = state_of(&cpus.vps[0]);
        assert_eq!(cpus.load(state), 1);
        assert_eq!(cpus.on(0).run(), Stop::Park);
        assert_eq!(cpus.load(state + EPOCH), if n == 1 { 0 } else { u64::MAX });
        for i in 1..n as usize {
            assert_eq!(cpus.on(i).run(), Stop::Park);
            assert_eq!(cpus.vps[i].worker_calls.len() as u64, epoch);
            let mut late = Guest::vp(image, vp(n, u32::try_from(i).unwrap()));
            late.share_memory(cpus.on(i));
            assert_eq!(late.run(), Stop::Park);
            assert!(late.worker_calls.is_empty());
            late.share_memory(cpus.on(i));
        }
    }

    #[test]
    fn seeded_schedules() {
        let mut seed = Seed::new();
        for tee in TEES {
            for n in [1u32, 2, 4, 8, 64] {
                let count = u64::from(n);
                // Empty, shorter than N, not divisible by N, and large.
                let mut lens = [
                    0,
                    if n == 1 { 1 } else { 1 + seed.below(count - 1) },
                    count * (1 + seed.below(3))
                        + if n == 1 { 0 } else { 1 + seed.below(count - 1) },
                    4_096 + seed.below(100),
                ];
                for i in (1..lens.len()).rev() {
                    lens.swap(i, seed.index(i + 1));
                }
                eprintln!("{tee} N={n} {lens:?}");
                let bytes = image(&epochs_source(lens), tee, n);
                for _ in 0..if n == 64 { 1 } else { 3 } {
                    schedule(&bytes, n, lens, &mut seed);
                }
            }
        }
    }
    #[test]
    fn shutdown_before_first_dispatch() {
        Seed::new();
        // The branch is never taken, so main returns before any publication.
        let src = format!(
            "{WORKERS} fn main(sink root:RootCap){{let u=cap_unsafe(root);var b=[0u8;9];
let out:MutSlice[u8]=b[..];let a=[1u8;2];let input:Slice[u8]=a[..];
var skip=[0u8;8];let s:MutSlice[u8]=skip[..];
if s[0]!=0u8 {{tee_smp_run(u,input,inout out,count);}}}}"
        );
        for tee in TEES {
            let bytes = image(&src, tee, 4);
            let mut cpus = Cpus::boot(&bytes, 4);
            // One AP already spins in its loop. The others have not started.
            for _ in 0..3_000 {
                assert_eq!(cpus.step(2), None);
            }
            assert_eq!(cpus.on(0).run(), Stop::Returned);
            finish(&mut cpus, &bytes, 4, 0);
        }
    }

    const SINGLE_LEN: u64 = 11;
    /// One dispatch over 11 bytes, which neither 2 nor 4 divides.
    fn single_source() -> String {
        format!(
            "{WORKERS} fn main(sink root:RootCap){{let u=cap_unsafe(root);
let table=[1u8,2u8,3u8,4u8,5u8,6u8,7u8,0u8];let input:Slice[u8]=table[..];
var b=[0u8;{SINGLE_LEN}];let out:MutSlice[u8]=b[..];tee_smp_run(u,input,inout out,count);}}"
        )
    }
    fn lower(src: &str) -> (silex_typeck::TypedProgram, silex_ir::IrProgram) {
        let mut d = silex_diag::DiagBag::new();
        let module =
            silex_parser::parse_module(silex_diag::FileId(0), &format!("module m {src}"), &mut d)
                .unwrap();
        let mut policy = silex_typeck::BuildPolicy::default();
        policy.capabilities.insert(silex_ast::CapKind::Unsafe);
        let layout = silex_ast::TargetLayout::from_triple(Some(X86)).unwrap();
        let mut p = silex_typeck::check_package_with_core(
            &[("m.sx".into(), module)],
            &[],
            policy,
            false,
            layout,
            &mut d,
        )
        .unwrap()
        .remove(0);
        p.executable = true;
        let ir = silex_ir::lower_program(&p, &mut d).unwrap();
        (p, ir)
    }
    fn llvm_ir() -> String {
        let (_, ir) = lower(&single_source());
        silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, Some(X86), true).unwrap()
    }
    /// Compile LLVM IR and link it with the production image builder.
    fn link(ll: &str, tee: &str, n: u8) -> Vec<u8> {
        use silex_codegen_mlir::boot_image::{Format, Windows, build_with_windows};
        let d = wasi::temp();
        fs::write(d.0.join("m.ll"), ll).unwrap();
        let out = std::process::Command::new("clang")
            .current_dir(&d.0)
            .args([
                "-target",
                X86,
                "-O2",
                "-ffreestanding",
                "-c",
                "m.ll",
                "-o",
                "m.o",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let format = if tee == "tdx" {
            Format::IgvmTdx
        } else {
            Format::IgvmSevSnp
        };
        let mut windows = Windows::default();
        windows.set_vcpus(n).unwrap();
        let obj = fs::read(d.0.join("m.o")).unwrap();
        build_with_windows(&[("m".into(), obj)], format, 16_384, windows).unwrap()
    }
    /// Find the SSA name that `smp_dispatch` gives to `suffix`.
    fn value(ll: &str, suffix: &str) -> String {
        let names: std::collections::BTreeSet<_> = ll
            .split_whitespace()
            .filter(|w| {
                w.strip_suffix(suffix)
                    .and_then(|key| key.strip_prefix("%smp"))
                    .is_some_and(|key| key.ends_with(|c: char| c.is_ascii_digit()))
            })
            .collect();
        assert_eq!(names.len(), 1, "{suffix} {names:?}");
        (*names.first().unwrap()).to_owned()
    }

    fn bsp_only(image: &[u8]) -> Result<(), MutantFail> {
        let mut g = Guest::vp(image, vp(2, 0));
        assert_eq!(g.run(), Stop::Main);
        g.gs += DESCRIPTORS_VCPU_STRIDE as u64;
        let id = g.load(g.gs + VCPU_DESC_OFF_VCPU_ID as u64, 8);
        assert_eq!(id, 1);
        let state = state_of(&g);
        for _ in 0..1_000 {
            if let Some(stop) = g.step() {
                assert_eq!((stop, g.claims.len()), (Stop::Trap, 1));
                assert_eq!((g.load(state, 8), g.load(state + EPOCH, 8)), (1, 0));
                return Ok(());
            }
            if g.claims.len() == 2 {
                let flags = g.load(state, 8);
                return Err(MutantFail::NonBspClaim { id, flags });
            }
        }
        panic!("neither a claim nor a trap")
    }
    #[test]
    fn m136_m1_missing_bsp_check() {
        Seed::new();
        let ll = llvm_ir();
        let id = value(&ll, "id");
        let bad = swap(&ll, &format!("icmp eq i64 {id}, 0"), "icmp eq i64 0, 0");
        for tee in TEES {
            killed(
                &format!("M136-M1 removed gs:[16] check, {tee}"),
                &link(&ll, tee, 2),
                &link(&bad, tee, 2),
                |i| bsp_only(i),
                &MutantFail::NonBspClaim { id: 1, flags: 3 },
            );
        }
    }

    fn not_reentrant(image: &[u8]) -> Result<(), MutantFail> {
        let mut g = Guest::vp(image, vp(2, 0));
        assert_eq!(g.run(), Stop::Main);
        let state = state_of(&g);
        g.store(state, 8, SMP_FLAG_BSP_CLAIMED | SMP_FLAG_DISPATCH_ACTIVE);
        for _ in 0..1_000 {
            if let Some(stop) = g.step() {
                assert_eq!((stop, g.claims.len()), (Stop::Trap, 2));
                assert!(g.claims[1].has_lock_prefix && g.claims[1].previous);
                assert_eq!((g.load(state, 8), g.load(state + EPOCH, 8)), (3, 0));
                return Ok(());
            }
            let epoch = g.load(state + EPOCH, 8);
            if epoch != 0 {
                return Err(MutantFail::ReentrantEpoch { epoch });
            }
        }
        panic!("neither a publication nor a trap")
    }
    #[test]
    fn m136_m2_missing_dispatch_claim() {
        Seed::new();
        let ll = llvm_ir();
        let prev = value(&ll, "prev");
        let ignored = swap(
            &ll,
            &format!("and i64 {prev}, 2"),
            &format!("and i64 {prev}, 0"),
        );
        // Remove the read-modify-write itself. The flags stay as they were.
        let claim = format!("{prev} = atomicrmw or ptr @__silex_smp_state, i64 2 acquire, align 8");
        let removed = swap(&ll, &claim, &format!("{prev} = add i64 0, 0"));
        for tee in TEES {
            for bad in [&ignored, &removed] {
                killed(
                    &format!("M136-M2 bypassed DISPATCH_ACTIVE claim, {tee}"),
                    &link(&ll, tee, 2),
                    &link(bad, tee, 2),
                    |i| not_reentrant(i),
                    &MutantFail::ReentrantEpoch { epoch: 1 },
                );
            }
        }
    }

    /// The operation, the address operand and the ordering, in program order.
    const LLVM_SITES: [(&str, [&str; 4]); 5] = [
        (
            "claim",
            ["atomicrmw or", "@__silex_smp_state", "i64 2", "acquire"],
        ),
        ("epoch", ["load atomic i64", "epoch", "", "monotonic"]),
        ("publication", ["store atomic i64", "epoch", "", "release"]),
        ("completion", ["load atomic i64", "done", "", "acquire"]),
        (
            "release",
            ["atomicrmw and", "@__silex_smp_state", "i64 -3", "release"],
        ),
    ];
    const MLIR_SITES: [(&str, [&str; 4]); 5] = [
        ("claim", ["llvm.atomicrmw _or", "state", "two", "acquire"]),
        ("epoch", ["llvm.load", "epoch", "", "monotonic"]),
        ("publication", ["llvm.store", "epoch", "", "release"]),
        ("completion", ["llvm.load", "done", "", "acquire"]),
        (
            "release",
            ["llvm.atomicrmw _and", "state", "mask", "release"],
        ),
    ];
    fn orderings((llvm, mlir): &(String, String)) -> Result<(), MutantFail> {
        for (emitter, text, sites) in [("LLVM", llvm, LLVM_SITES), ("MLIR", mlir, MLIR_SITES)] {
            let atomics: Vec<_> = text.lines().filter(|l| l.contains("atomic")).collect();
            assert_eq!(atomics.len(), sites.len(), "{emitter} {atomics:#?}");
            for (line, (site, [op, address, operand, ordering])) in atomics.into_iter().zip(sites) {
                assert!(
                    line.contains(op) && line.contains(address) && line.contains(operand),
                    "{emitter} {site}: {line}"
                );
                let found: Vec<_> = line
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|w| {
                        [
                            "unordered",
                            "monotonic",
                            "acquire",
                            "release",
                            "acq_rel",
                            "seq_cst",
                        ]
                        .contains(w)
                    })
                    .map(str::to_owned)
                    .collect();
                if found != [ordering] {
                    return Err(MutantFail::Ordering {
                        emitter,
                        site,
                        found,
                    });
                }
            }
        }
        Ok(())
    }
    #[test]
    fn m136_m3_weak_completion_load() {
        Seed::new();
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(&single_source());
        d.run(
            &[
                "build",
                "m.sx",
                "--freestanding",
                "--release",
                "--emit=obj,llvm-ir,mlir",
                "--no-cache",
            ],
            X86,
            None,
        );
        let read = |name: &str| fs::read_to_string(d.0.join(name)).unwrap();
        let good = (read("m.ll"), read("m.mlir"));
        let weaken = |text: &str, op: &str| {
            let line = text
                .lines()
                .find(|l| l.contains("done") && l.contains("acquire"))
                .unwrap();
            assert!(line.contains(op), "{line}");
            swap(text, line, &line.replace("acquire", "monotonic"))
        };
        let expected = |emitter| MutantFail::Ordering {
            emitter,
            site: "completion",
            found: vec!["monotonic".into()],
        };
        killed(
            "M136-M3 weak completion load, LLVM IR",
            &good,
            &(weaken(&good.0, "load atomic"), good.1.clone()),
            orderings,
            &expected("LLVM"),
        );
        killed(
            "M136-M3 weak completion load, MLIR",
            &good,
            &(good.0.clone(), weaken(&good.1, "llvm.load")),
            orderings,
            &expected("MLIR"),
        );
        // Execution cannot kill this mutant. An x86 MOV serves both orderings.
        for tee in TEES {
            assert_eq!(
                covers(&link(&weaken(&llvm_ir(), "load atomic"), tee, 2), 2),
                Ok(())
            );
        }

        // The optimized object keeps the locked operations and descriptor loads.
        let asm = super::disassemble(&d.0.join("m.o"));
        let count = |f: &dyn Fn(&str) -> bool| asm.iter().filter(|l| f(l)).count();
        let locked = |names: [&str; 2]| {
            count(&|l| {
                l.strip_prefix("lock ")
                    .is_some_and(|l| names.iter().any(|n| l.starts_with(n)))
            })
        };
        assert_eq!(
            (locked(["bts", "or"]), locked(["and", "btr"])),
            (1, 1),
            "{asm:#?}"
        );
        for off in [VCPU_DESC_OFF_VCPU_ID, VCPU_DESC_OFF_VCPU_COUNT] {
            let load = |l: &str| {
                l.split_once("%gs:").is_some_and(|(_, rest)| {
                    let disp = rest.split([',', ' ']).next().unwrap();
                    disp == off.to_string() || disp == format!("{off:#x}")
                })
            };
            assert_eq!(count(&load), 1, "gs:[{off}] {asm:#?}");
        }
        assert_eq!(count(&|l| l == "pause"), 1);
    }

    /// Run one dispatch in order and check every slice and output byte.
    fn covers(image: &[u8], n: u32) -> Result<(), MutantFail> {
        let mut cpus = Cpus::boot(image, n);
        let state = state_of(&cpus.vps[0]);
        for _ in 0..2_000 {
            assert_eq!(cpus.step(0), None);
        }
        assert_eq!((cpus.load(state), cpus.load(state + EPOCH)), (3, 1));
        let out = cpus.load(state + SMP_STATE_OFF_OUT_PTR as u64);
        let slices = partition(SINGLE_LEN, n.into());
        for i in 1..u64::from(n) {
            let at = usize::try_from(i).unwrap();
            for _ in 0..2_000 {
                assert_eq!(cpus.step(at), None);
            }
            assert_eq!(
                cpus.load(state + SMP_STATE_OFF_DONE_EPOCH as u64 + 8 * i),
                1
            );
            let [call] = cpus.vps[at].worker_calls[..] else {
                panic!("vCPU {i} ran {} workers", cpus.vps[at].worker_calls.len())
            };
            let expected = slices[at];
            let found = [call[4] - out, call[5]];
            if expected != found {
                return Err(MutantFail::Partition {
                    id: i,
                    expected,
                    found,
                });
            }
        }
        assert_eq!(cpus.on(0).run(), Stop::Returned);
        for index in 0..SINGLE_LEN {
            let applied = cpus.vps[0].load(out + index, 1);
            if applied != 1 {
                return Err(MutantFail::Coverage { index, applied });
            }
        }
        Ok(())
    }

    #[test]
    fn m136_m4_wrong_partition() {
        Seed::new();
        let ll = llvm_ir();
        // The BSP drops its share of the remainder.
        let extra = value(&ll, "extra");
        let short = swap(&ll, &format!("zext i1 {extra} to i64"), "add i64 0, 0");
        for tee in TEES {
            // The lengths are 6 and 5. The mutant BSP leaves byte 5 alone.
            killed(
                &format!("M136-M4 BSP without a remainder byte, {tee}"),
                &link(&ll, tee, 2),
                &link(&short, tee, 2),
                |i| covers(i, 2),
                &MutantFail::Coverage {
                    index: 5,
                    applied: 0,
                },
            );
            // Remove CMOVB RDX, R12 from the AP loop, which computes
            // min(id, remainder). The lengths are 3, 3, 3 and 2, and the
            // mutant offsets vCPU 1 by the whole remainder.
            let good = link(&ll, tee, 4);
            let code = page_offset(&good, 0x10_0000);
            let at = code + only(&good[code..code + 1024], &[0x49, 0x0f, 0x42, 0xd4]);
            let mut bad = good.clone();
            bad[at..at + 4].fill(0x90);
            killed(
                &format!("M136-M4 AP start without min(id, remainder), {tee}"),
                &good,
                &bad,
                |i| covers(i, 4),
                &MutantFail::Partition {
                    id: 1,
                    expected: [3, 3],
                    found: [5, 3],
                },
            );
        }
    }

    fn fault_stays_silent(image: &[u8]) -> Result<(), MutantFail> {
        let mut g = Guest::vp(image, vp(2, 0));
        assert_eq!(g.run(), Stop::Main);
        let state = state_of(&g);
        // Enter the handler of the gate for vector 13 (#GP) with a clear state.
        let gate = g.idtr + 16 * 13;
        g.ip = g.load(gate, 2) | g.load(gate + 6, 2) << 16 | g.load(gate + 8, 4) << 32;
        assert_eq!(g.run(), Stop::Park);
        assert_eq!(g.load(state, 8), 1);
        match g.load(state + EPOCH, 8) {
            0 => Ok(()),
            epoch => Err(MutantFail::ShutdownOnFault { epoch }),
        }
    }
    #[test]
    fn m136_m5_shutdown_at_fatal_handler() {
        Seed::new();
        let ll = llvm_ir();
        for tee in TEES {
            let good = link(&ll, tee, 2);
            let mut g = Guest::vp(&good, vp(2, 0));
            assert_eq!(g.run(), Stop::Main);
            let ret = g.load(g.r[4], 8);
            // The normal return stores u64::MAX. The gates point past the store.
            assert_eq!(
                (g.load(ret, 3), g.load(ret + 7, 4)),
                (0x05_c748, 0xffff_ffff)
            );
            let mut bad = good.clone();
            let idt = page_offset(&good, g.idtr);
            for vector in 0..32 {
                let gate = idt + 16 * vector;
                assert_eq!(bad[gate..gate + 2], (ret + 11).to_le_bytes()[..2]);
                bad[gate..gate + 2].copy_from_slice(&ret.to_le_bytes()[..2]);
            }
            killed(
                &format!("M136-M5 shutdown store at the fault handler, {tee}"),
                &good,
                &bad,
                |i| fault_stays_silent(i),
                &MutantFail::ShutdownOnFault { epoch: u64::MAX },
            );
        }
    }

    const BUILD: &[&str] = &[
        "build",
        "m.sx",
        "--freestanding",
        "--release",
        "--emit=obj",
        "--no-cache",
        "--max-stack-bytes=1048576",
    ];
    fn reject(src: &str, code: &str) {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(src);
        d.run(BUILD, X86, Some(code));
    }
    #[test]
    fn rejections() {
        use silex_codegen_mlir::boot_image::{Format, build};
        Seed::new();
        let src = single_source();
        let body = |params: &str, call: &str| {
            format!("{WORKERS} fn f(let u:cap Unsafe,{params}){{{call}}}")
        };
        let call = "tee_smp_run(u,input,inout out,count);";
        reject(
            &body("let input:Slice[u8]@enclave,inout out:MutSlice[u8]", call),
            "E0401_SPACE_MISMATCH",
        );
        // DMA data stays tainted through the input, the worker and the output.
        reject(
            &format!(
                "{WORKERS} fn f(let u:cap Unsafe,let dma:Slice[u8]@dma_shared)->u8@enclave{{
let a=[(dma_read_u32(dma,0usize)&7u32) as u8;8];var b=[0u8;2];tee_smp_run(u,a[..],inout b[..],count);b[0]}}"
            ),
            "E0401_SPACE_MISMATCH",
        );
        reject(
            &body(
                "let input:Slice[u8],inout out:MutSlice[u8],copy secret:bool@enclave",
                &format!("if secret {{{call}}}"),
            ),
            "E0412_SPACE_LEAK",
        );
        let nested = swap(
            &src,
            "if chunk.len()!=0usize",
            "tee_smp_run(u,input,inout chunk,count);if chunk.len()!=0usize",
        )
        .replace("inout out,count", "inout out,empty");
        reject(&nested, "E0604_UNSUPPORTED_TARGET");
        reject(&src.replace("count", "__silex_smp_state"), "E0607");
        let large = |bytes| {
            swap(
                &src,
                "\n if chunk",
                &format!("var large=[0u8;{bytes}];large[0]=1u8;if chunk"),
            )
            .replace("inout out,count", "inout out,empty")
        };
        // The explicit 1 MiB budget does not raise the limit for AP workers.
        reject(&large(12_304), "E0606_STACK_BUDGET_EXCEEDED");
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(&large(12_000));
        d.run(BUILD, X86, None);

        // Only the freestanding release backend and IGVM images can dispatch.
        d.source(&src);
        for (args, target) in [
            (
                &["build", "m.sx", "--dev", "--freestanding", "--emit=obj"][..],
                X86,
            ),
            (
                &["build", "m.sx", "--release", "--emit=llvm-ir"],
                "x86_64-unknown-linux-gnu",
            ),
            (
                &[
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--emit=exe",
                    "--boot-format=pvh",
                ],
                X86,
            ),
            (
                &[
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--emit=exe",
                    "--boot-format=multiboot2",
                ],
                X86,
            ),
            (&["test", "m.sx", "--gpu=sim"], ""),
        ] {
            d.run(args, target, Some("E0604_UNSUPPORTED_TARGET"));
        }
        // A worker that needs a GHCB cannot link into a TDX image.
        d.source(
            &swap(
                &src,
                "\n if chunk",
                "let r=mmio_region(0xfeb00000u64,4096u64,ReadOnly,u32);var w=[0u64;2];
let dst:MutSlice[u64]=w[..];tee_snp_mmio_read_u32(r,0usize,inout dst);if chunk",
            )
            .replace("inout out,count", "inout out,empty"),
        );
        let message = d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                "--emit=exe",
                "--boot-format=igvm",
                "--boot-tee=tdx",
                "--boot-vcpus=2",
                "--no-cache",
            ],
            X86,
            Some("E0609_BOOT_IMAGE_LINK_FAILED"),
        );
        assert!(message.contains("__silex_snp_ghcb"), "{message}");
        d.source(&src);
        d.run(BUILD, X86, None);
        let obj = fs::read(d.0.join("m.o")).unwrap();
        for format in [Format::Pvh, Format::Multiboot2] {
            let error = build(&[("m".into(), obj.clone())], format, 16_384).unwrap_err();
            assert!(
                error.contains("__silex_smp_state: undefined external symbol"),
                "{error}"
            );
        }
        d.grant("");
        d.run(BUILD, X86, Some("E0503_MANIFEST_CAP_DENIED"));

        let mut d = silex_diag::DiagBag::new();
        let mut parse = |id, src: &str| {
            silex_parser::parse_module(silex_diag::FileId(id), src, &mut d).unwrap()
        };
        let core = parse(0, "module core.extra fn f(){tee_smp_run();}");
        let user = parse(1, "module user fn f(){}");
        silex_typeck::check_package_with_core(
            &[("user.sx".into(), user)],
            &[core],
            silex_typeck::BuildPolicy::default(),
            false,
            silex_ast::TargetLayout::from_triple(Some(X86)).unwrap(),
            &mut d,
        );
        assert!(
            d.items()
                .iter()
                .any(|e| e.code == silex_diag::ErrorCode::E0503_MANIFEST_CAP_DENIED)
        );
    }

    #[test]
    fn ap_stack_boundary() {
        use silex_diag::{DiagBag, ErrorCode};
        Seed::new();
        let src = single_source()
            .replace("fn count", "fn helper(){} fn count")
            .replace(
                "for i in 0..chunk.len() {let old=chunk[i];chunk[i]=input",
                "helper();for i in 0..chunk.len() {let old=chunk[i];chunk[i]=input",
            );
        let (p, ir) = lower(&src);
        let name = |source: &str| {
            let f = ir.functions.iter().find(|f| f.source_name == source);
            f.unwrap().name.clone()
        };
        let (worker, helper) = (name("count"), name("helper"));
        // Measured frames sum along the call chain, at any --max-stack-bytes.
        for budget in [16_384, 1 << 20] {
            for (frames, total) in [
                ([12_188, 100], 12_288),
                ([12_189, 100], 12_289),
                ([1_000, 11_288], 12_288),
                ([1_000, 11_289], 12_289),
            ] {
                let mut d = DiagBag::new();
                let measured = [(worker.clone(), frames[0]), (helper.clone(), frames[1])].into();
                let ok =
                    silex_ir::verify_measured_stack_budget(&ir, Some(budget), &measured, &mut d);
                assert_eq!(ok.is_some(), total == 12_288, "{frames:?} {:?}", d.items());
                if total != 12_288 {
                    let [error] = d.items() else {
                        panic!("{:?}", d.items())
                    };
                    assert_eq!(error.code, ErrorCode::E0606_STACK_BUDGET_EXCEEDED);
                    assert!(
                        error
                            .message
                            .contains("AP call chain requires 12289 bytes, exceeding 12288 bytes"),
                        "{}",
                        error.message
                    );
                }
            }
        }

        // Emit real `.stack_sizes` sections at the boundary, then drop a record.
        let options = silex_codegen_mlir::ReleaseCodegenOptions {
            target_triple: Some(X86.into()),
            freestanding: true,
            max_stack_bytes: Some(1 << 20),
            ..Default::default()
        };
        let object = |frames: [(&str, Option<u64>); 2]| {
            use std::fmt::Write;
            let mut asm = String::from(".text\n");
            for (name, size) in frames {
                writeln!(
                    asm,
                    ".globl {name}\n.type {name},@function\n{name}: ret\n.size {name},1"
                )
                .unwrap();
                if let Some(size) = size {
                    writeln!(asm, ".pushsection .stack_sizes,\"o\",@progbits,.text\n.quad {name}\n.uleb128 {size}\n.popsection").unwrap();
                }
            }
            let d = wasi::temp();
            fs::write(d.0.join("m.s"), asm).unwrap();
            let out = std::process::Command::new("clang")
                .current_dir(&d.0)
                .args(["-target", X86, "-c", "m.s", "-o", "m.o"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            fs::read(d.0.join("m.o")).unwrap()
        };
        for (label, frames, error) in [
            ("12,288 bytes", [Some(12_188), Some(100)], None),
            (
                "12,289 bytes",
                [Some(12_189), Some(100)],
                Some("AP call chain requires 12289 bytes"),
            ),
            (
                "no helper record",
                [Some(8), None],
                Some("missing function stack measurements"),
            ),
            (
                "no worker record",
                [None, Some(8)],
                Some("missing function stack measurements"),
            ),
        ] {
            let mut d = DiagBag::new();
            let obj = object([(&worker, frames[0]), (&helper, frames[1])]);
            let result = silex_codegen_mlir::emit_release_with_cache(
                &p,
                &options,
                &mut d,
                None,
                None,
                |_, _| Ok(obj),
            );
            assert_eq!(result.is_some(), error.is_none(), "{label} {:?}", d.items());
            if let Some(text) = error {
                let [found] = d.items() else {
                    panic!("{label} {:?}", d.items())
                };
                assert_eq!(
                    found.code,
                    ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
                    "{label}"
                );
                assert!(found.message.contains(text), "{label} {}", found.message);
            }
        }
    }

    #[test]
    fn frozen_images() {
        Seed::new();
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
            let bytes = image(M134_BASELINE_SOURCE, tee, n);
            assert_eq!(bytes.len(), len);
            assert_eq!(sha256::digest(bytes), hash);
        }
    }
}

#[allow(dead_code)]
mod snp_fixture {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");

    /// A worker that runs all eight MMIO operations.
    pub fn worker_source(dma: bool) -> String {
        use std::fmt::Write;
        let mut ops = String::new();
        for bits in [8, 16, 32, 64] {
            write!(
                ops,
                "let r{bits}=mmio_region(0xfeb00000u64,4096u64,ReadWrite,u{bits});
tee_snp_mmio_read_u{bits}(r{bits},0usize,inout dst);
tee_snp_mmio_write_u{bits}(r{bits},0usize,171u{bits},inout dst);"
            )
            .unwrap();
        }
        let args = if dma {
            ",inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64"
        } else {
            ""
        };
        format!(
            "fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){{
var words=[0u64;2];let dst:MutSlice[u64]=words[..];{ops}}}
fn main(sink root:RootCap{args}){{let u=cap_unsafe(root);let a=[1u8;2];var b=[0u8;64];
let input:Slice[u8]=a[..];let out:MutSlice[u8]=b[..];tee_smp_run(u,input,inout out,worker);}}"
        )
    }
    pub fn launch(n: u32, dma: bool) -> Vec<u8> {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(&worker_source(dma));
        let count = format!("--boot-vcpus={n}");
        // Eight windows in separate 512 GiB slots need the most page tables.
        let windows: Vec<_> = (1u64..=8)
            .map(|i| format!("--boot-mmio={:#x}:262144", i << 39))
            .collect();
        let mut flags = if dma { SNP[..2].to_vec() } else { SNP.to_vec() };
        flags.push(&count);
        if dma {
            flags.push("--boot-dma-shared=2097152");
            flags.extend(windows.iter().map(String::as_str));
        }
        image(&d, &flags)
    }
    pub fn probe_vps(bits: u32, write: bool, n: u8, mutate: impl Fn(String) -> String) -> Vec<u8> {
        probe_image(bits, write, mutate, n)
    }
    pub fn deterministic() {
        check_all_widths();
        check_negotiation_fails_closed();
        check_guards();
        check_reject_hosted_ir();
        check_authority_and_targets();
        check_fail_closed_links();
    }
    pub fn baselines() {
        check_private_images();
        check_baseline();
    }
}

mod ghcb {
    use super::machine::snp::{GhcbReject, Guest, Rmp, Stop};
    use super::snp_fixture::{self, launch, probe_vps};
    use super::tee_abi_ref::*;
    use super::{Seed, disassemble, killed, only, page_offset, swap, vp, wasi};
    const P: u64 = 4096;
    const DEVICE: u64 = 0xfeb0_0000;
    const X86: &str = "x86_64-unknown-none-elf";

    /// One variant for each assertion that can kill a GHCB mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// `GS.base` is absent from its VMSA field.
        VmsaBinding {
            index: usize,
            gs_base: u64,
            ldtr_base: u64,
        },
        /// The `REG_GPA` request names a page other than the vCPU's own GHCB.
        RegisteredPage {
            index: u32,
            expected: u64,
            found: u64,
        },
        /// An AP registered the page of another vCPU.
        GhcbCollision {
            index: u32,
            page: u64,
        },
        Ghcb(GhcbReject),
        /// The operation wrote its result into the GHCB envelope.
        AliasedOutput {
            ptr: u64,
        },
        /// The operation sent an address inside the GHCB envelope to the host.
        AliasedAddress {
            addr: u64,
        },
    }

    #[test]
    fn single_vcpu_without_dispatch() {
        Seed::new();
        snp_fixture::deterministic();
    }
    #[test]
    fn baseline_digests() {
        Seed::new();
        snp_fixture::baselines();
    }

    /// Check the measured VMSA pages, which are the last pages of the file.
    fn vmsa_binding(image: &[u8], n: usize, table: u64) -> Result<(), MutantFail> {
        for index in 0..n {
            let v = &image[image.len() - (n - index) * 4096..];
            let word = |off: usize| u64::from_le_bytes(v[off..off + 8].try_into().unwrap());
            let gs_base = word(VMSA_OFF_GS_BASE);
            let bound = gs_base == table + (index * DESCRIPTORS_VCPU_STRIDE) as u64;
            if !bound || v[VMSA_OFF_LDTR..VMSA_OFF_LDTR_END] != [0; 16] {
                return Err(MutantFail::VmsaBinding {
                    index,
                    gs_base,
                    ldtr_base: word(VMSA_OFF_LDTR_BASE),
                });
            }
        }
        Ok(())
    }
    /// Every store that one MMIO operation makes in its GHCB, in order.
    fn ghcb_stores(page: u64, width: u64, value: Option<u64>) -> Vec<(u64, usize, u64)> {
        let at = |off: usize| page + off as u64;
        let buffer = at(GHCB_OFF_SHARED_BUFFER);
        let scrub = [
            (buffer, 8, 0),
            (at(GHCB_OFF_VALID_BITMAP), 8, 0),
            (at(GHCB_OFF_VALID_BITMAP + 8), 8, 0),
        ];
        let mut stores = scrub.to_vec();
        stores.push((
            at(GHCB_OFF_PROTOCOL_VERSION),
            2,
            GHCB_PROTOCOL_VERSION_2.into(),
        ));
        stores.push((at(GHCB_OFF_USAGE), 4, GHCB_USAGE_STANDARD.into()));
        stores.extend(value.map(|v| (buffer, 8, v)));
        let code = if value.is_some() {
            SVM_VMGEXIT_MMIO_WRITE
        } else {
            SVM_VMGEXIT_MMIO_READ
        };
        stores.extend([
            (at(GHCB_OFF_SW_EXIT_CODE), 8, code),
            (at(GHCB_OFF_SW_EXIT_INFO_1), 8, DEVICE),
            (at(GHCB_OFF_SW_EXIT_INFO_2), 8, width),
            (at(GHCB_OFF_SW_SCRATCH), 8, buffer),
            (
                at(GHCB_OFF_VALID_BITMAP_BYTE14),
                1,
                GHCB_VALID_BITMAP_MMIO_BYTE14.into(),
            ),
        ]);
        stores.extend(scrub);
        stores
    }
    fn reply(seed: &mut Seed) -> [u64; 3] {
        let status = if seed.below(2) == 0 {
            0
        } else {
            seed.next() | 1
        };
        [status, seed.next(), seed.next()]
    }
    /// Check one vCPU after its eight operations.
    fn inspect(cpu: &Guest, index: u64, n: u64, base: u64, replies: &[[u64; 3]]) {
        let page = base + 2 * index * P;
        assert_eq!(cpu.registered, Some(page), "vCPU {index}");
        assert!(cpu.pvalidates.is_empty());
        let mut requests = vec![
            GHCB_MSR_SEV_INFO_REQ,
            GHCB_MSR_HV_FT_REQ,
            2 << 52 | page | GHCB_MSR_PSC_REQ,
            page | GHCB_MSR_REG_GPA_REQ,
        ];
        requests.extend([page; 8]);
        assert_eq!(cpu.requests, requests);
        requests.push(page);
        assert_eq!(cpu.msr_writes, requests);
        assert_eq!(cpu.calls.len(), 8);
        // The first 512 stores clear the page. All others belong to operations.
        let envelope = base - P..base + 2 * n * P;
        let stores: Vec<_> = cpu
            .writes
            .iter()
            .filter(|(a, _, _)| envelope.contains(a))
            .copied()
            .collect();
        let mut expected: Vec<_> = (0..512).map(|j| (page + 8 * j, 8, 0)).collect();
        let mut results = vec![];
        for (j, call) in cpu.calls.iter().enumerate() {
            let width = 1 << (j / 2);
            let value = (j % 2 == 1).then_some(171);
            let store = ghcb_stores(page, width, value);
            let code = if value.is_some() {
                SVM_VMGEXIT_MMIO_WRITE
            } else {
                SVM_VMGEXIT_MMIO_READ
            };
            let buffer = page + GHCB_OFF_SHARED_BUFFER as u64;
            assert_eq!(*call, [code, DEVICE, width, buffer, value.unwrap_or(0)]);
            expected.extend(store);
            let [status, info, raw] = replies[j];
            results.push(match (status, value) {
                (0, Some(_)) => [0, 0],
                (0, None) => [0, raw & (u64::MAX >> (64 - 8 * width))],
                _ => [status, info],
            });
        }
        assert_eq!(stores, expected, "vCPU {index}");
        // Both result words follow the last scrub store of each operation.
        let bitmap = page + GHCB_OFF_VALID_BITMAP as u64 + 8;
        let published: Vec<_> = cpu
            .writes
            .windows(3)
            .filter(|w| w[0].0 == bitmap && !envelope.contains(&w[1].0))
            .map(|w| {
                assert_eq!((w[1].1, w[2].0, w[2].1), (8, w[1].0 + 8, 8));
                [w[1].2, w[2].2]
            })
            .collect();
        assert_eq!(published, results, "vCPU {index}");
    }

    #[test]
    fn seeded_dispatch() {
        let mut seed = Seed::new();
        for n in [1u32, 2, 4, 64] {
            let bytes = launch(n, false);
            let count = u64::from(n);
            for _ in 0..if n == 64 { 1 } else { 4 } {
                let mut cpus: Vec<_> = (0..n).map(|i| Guest::vp(&bytes, vp(n, i))).collect();
                assert_eq!(cpus[0].run(), Stop::Main);
                let base = cpus[0].registered.unwrap();
                let state = cpus[0].claims[0].target;
                let table = cpus[0].idtr + DESCRIPTORS_VCPU_TABLE_OFF as u64;
                assert_eq!(vmsa_binding(&bytes, n as usize, table), Ok(()));
                let fresh = Guest::vp(&bytes, vp(n, 0));
                for i in 0..count {
                    let page = base + 2 * i * P;
                    let desc = table + i * DESCRIPTORS_VCPU_STRIDE as u64;
                    assert_eq!(cpus[usize::try_from(i).unwrap()].gs, desc);
                    assert_eq!(
                        [0, 8, 16, 24].map(|off| cpus[0].load(desc + off, 8)),
                        [2 * i * P, (2 * count - 1) * P, i, count]
                    );
                    assert_eq!(cpus[0].leaves[&page], page | 3 | 1 << 63);
                    assert!(!cpus[0].leaves.contains_key(&(page - P)));
                    assert!(!cpus[0].leaves.contains_key(&(page + P)));
                    assert_eq!(fresh.rmp[&page], Rmp::UnvalidatedPrivate);
                    let booted = if i == 0 {
                        Rmp::Shared
                    } else {
                        Rmp::UnvalidatedPrivate
                    };
                    assert_eq!(cpus[0].rmp[&page], booted);
                }
                // One AP starts only after all the others have completed.
                let late = if n == 1 {
                    0
                } else {
                    1 + seed.index(n as usize - 1)
                };
                let done = |g: &Guest, i: usize| g.load(state + 512 + 8 * i as u64, 8);
                let mut replies = vec![vec![]; n as usize];
                let mut owner = 0;
                for step in 0.. {
                    assert!(step < 1_000_000, "N={n} did not finish");
                    let i = if n == 1 || seed.below(4) == 0 {
                        0
                    } else {
                        1 + seed.index(n as usize - 1)
                    };
                    let others = (1..n as usize).filter(|&j| j != late);
                    if i != 0 && i == late {
                        let g = &cpus[owner];
                        if g.load(state + 8, 8) != 1 || !others.clone().all(|j| done(g, j) == 1) {
                            continue;
                        }
                    }
                    if i != owner {
                        let [old, new] = cpus.get_disjoint_mut([owner, i]).unwrap();
                        new.share_memory(old);
                        owner = i;
                    }
                    let cpu = &mut cpus[i];
                    if cpu.calls.len() == replies[i].len() {
                        cpu.response = reply(&mut seed);
                        replies[i].push(cpu.response);
                    }
                    let stop = cpu.step();
                    if i == 0 && stop == Some(Stop::Returned) {
                        break;
                    }
                    assert_eq!(stop, None, "vCPU {i}");
                }
                assert_eq!(owner, 0);
                assert_eq!(cpus[0].load(state, 8), 1);
                assert_eq!(cpus[0].load(state + 8, 8), u64::from(n > 1));
                for (i, cpu) in cpus.iter().enumerate() {
                    inspect(cpu, i as u64, count, base, &replies[i]);
                    let page = base + 2 * i as u64 * P;
                    assert_eq!(cpus[0].rmp[&page], Rmp::Shared);
                    for off in [0x3f0, 0x3f8, 0x800] {
                        assert_eq!(cpus[0].load(page + off, 8), 0);
                    }
                    if i != 0 {
                        assert_eq!((cpu.worker_calls.len(), done(&cpus[0], i)), (1, 1));
                    }
                }
                assert_eq!(cpus[0].run(), Stop::Park);
            }
        }
    }

    #[test]
    fn failed_ap_never_completes() {
        let mut seed = Seed::new();
        for n in [2u32, 4, 64] {
            let bytes = launch(n, false);
            let mut bsp = Guest::vp(&bytes, vp(n, 0));
            assert_eq!(bsp.run(), Stop::Main);
            let state = bsp.claims[0].target;
            for _ in 0..2_000 {
                assert_eq!(bsp.step(), None);
            }
            assert_eq!(bsp.calls.len(), 8);
            let victim = 1 + u32::try_from(seed.below(u64::from(n) - 1)).unwrap();
            for i in (1..n).filter(|&i| i != victim) {
                let mut ap = Guest::vp(&bytes, vp(n, i));
                ap.share_memory(&mut bsp);
                for _ in 0..2_000 {
                    assert_eq!(ap.step(), None);
                }
                assert_eq!(ap.load(state + 512 + 8 * u64::from(i), 8), 1);
                ap.share_memory(&mut bsp);
            }
            for fault in 0..5 {
                let mut host = bsp.clone();
                let mut ap = Guest::vp(&bytes, vp(n, victim));
                ap.share_memory(&mut host);
                match fault {
                    0 => ap.info ^= 1 << (24 + seed.below(8)), // C-bit position
                    1 => ap.info &= !(0xffff << 48),           // maximum version
                    2 => ap.features &= !GHCB_HV_FT_SNP_BIT,
                    3 => ap
                        .psc_replies
                        .push_back(GHCB_MSR_PSC_RESP | (1 + seed.below(1 << 20)) << 32),
                    _ => ap.echo_xor = 1 << (12 + seed.below(39)),
                }
                assert_eq!(ap.run(), Stop::Park);
                assert_eq!(ap.msr, GHCB_TERM_BOOT_NEG);
                let ip = ap.ip;
                for _ in 0..16 {
                    assert_eq!(ap.step(), Some(Stop::Park));
                    assert_eq!(ap.ip, ip);
                }
                assert!(ap.worker_calls.is_empty() && ap.calls.is_empty());
                let page = state..state + P;
                assert!(ap.writes.iter().all(|(a, _, _)| !page.contains(a)));
                ap.share_memory(&mut host);
                for _ in 0..1_000 {
                    assert_eq!(host.step(), None);
                }
                assert_eq!(host.load(state + 512 + 8 * u64::from(victim), 8), 0);
                assert_eq!((host.load(state, 8), host.load(state + 8, 8)), (3, 1));
            }
        }
    }

    /// A linked single operation whose operands the test supplies.
    struct Probe {
        entry: Guest,
        write: bool,
        width: u64,
        /// The page of vCPU 0 and the bounds of the reserved envelope.
        g: u64,
        lo: u64,
        hi: u64,
        out: u64,
    }
    struct Outcome {
        result: u64,
        exits: Vec<u64>,
        stores: Vec<(u64, usize, u64)>,
        sent: Option<u64>,
    }
    impl Probe {
        fn new(image: &[u8], bits: u32, write: bool, n: u8) -> Self {
            let mut entry = Guest::vp(image, vp(n.into(), 0));
            assert_eq!(entry.run(), Stop::Main);
            // Move the return address down. The page below the envelope can
            // then hold an output that ends at its first guard.
            let ret = entry.load(entry.r[4], 8);
            entry.r[4] -= 2048;
            entry.store(entry.r[4], 8, ret);
            let g = entry.registered.unwrap();
            let span = entry.load(entry.gs + VCPU_DESC_OFF_GHCB_REGION_SPAN as u64, 8);
            let hi = g + (2 * u64::from(n) - 1) * P + P;
            assert!(span <= hi - P - g);
            // With one vCPU, read-only page tables follow the envelope. Make
            // the first one writable so that it can hold an output.
            if n == 1 {
                assert_eq!(entry.translate(hi, true, false), None);
                let leaf = hi | 1 << SEV_SNP_CBIT_POS | 1 << 63 | 3;
                entry.leaves.insert(hi, leaf);
            }
            entry.writes.clear();
            entry.requests.clear();
            entry.msr_writes.clear();
            Self {
                write,
                width: u64::from(bits / 8),
                g,
                lo: g - P,
                hi,
                out: entry.r[4] - 512,
                entry,
            }
        }
        fn run(&self, out: [u64; 2], addr: u64, value: u64, response: [u64; 3]) -> Outcome {
            let mut m = self.entry.clone();
            let region = self.out - 128;
            for (j, v) in [addr, P, 3, 15].into_iter().enumerate() {
                m.store(region + 8 * j as u64, 8, v);
            }
            m.writes.clear();
            m.r[7] = region;
            m.r[6] = 0;
            let regs = if self.write { [1, 8] } else { [2, 1] };
            if self.write {
                m.r[2] = value;
            }
            for (reg, v) in regs.into_iter().zip(out) {
                m.r[reg] = v;
            }
            m.response = response;
            assert_eq!(m.run(), Stop::Returned);
            let frame = self.entry.r[4] - 64..self.entry.r[4];
            m.writes.retain(|(a, _, _)| !frame.contains(a));
            Outcome {
                result: m.r[0],
                exits: m.requests,
                stores: m.writes,
                sent: m.calls.first().map(|c| c[1]),
            }
        }
        /// No store and no exit for an output that touches the envelope.
        fn rejects_output(&self, ptr: u64, len: u64) -> Result<(), MutantFail> {
            let o = self.run([ptr, len], DEVICE, 1, [0, 7, 9]);
            if o.stores.iter().any(|s| s.0 == ptr) {
                return Err(MutantFail::AliasedOutput { ptr });
            }
            assert_eq!(o.result, u64::MAX, "{ptr:x} {len}");
            assert!(o.stores.is_empty() && o.exits.is_empty(), "{ptr:x} {len}");
            Ok(())
        }
        /// Two zero result words and no exit for a device address in the envelope.
        fn rejects_address(&self, addr: u64) -> Result<(), MutantFail> {
            let o = self.run([self.out, 2], addr, 1, [0, 7, 9]);
            if let Some(addr) = o.sent {
                return Err(MutantFail::AliasedAddress { addr });
            }
            assert_eq!(o.result, u64::MAX, "{addr:x}");
            assert_eq!(
                o.stores,
                [(self.out, 8, 0), (self.out + 8, 8, 0)],
                "{addr:x}"
            );
            assert!(o.exits.is_empty());
            Ok(())
        }
        fn accepts(&self, ptr: u64, addr: u64, value: u64, response: [u64; 3]) {
            let o = self.run([ptr, 2], addr, value, response);
            let label = format!("out={ptr:x} addr={addr:x}");
            assert_eq!((o.result, o.sent), (0, Some(addr)), "{label}");
            assert_eq!(o.exits, [self.g], "{label}");
            let mask = u64::MAX >> (64 - 8 * self.width);
            let data = match (response[0], self.write) {
                (0, true) => 0,
                (0, false) => response[2] & mask,
                _ => response[1],
            };
            let last = &o.stores[o.stores.len() - 2..];
            assert_eq!(last, [(ptr, 8, response[0]), (ptr + 8, 8, data)], "{label}");
            // Nothing else outside the GHCB of this vCPU changes.
            let own = self.g..self.g + P;
            assert_eq!(o.stores.iter().filter(|s| !own.contains(&s.0)).count(), 2);
        }
    }

    #[test]
    fn seeded_envelope() {
        let mut seed = Seed::new();
        for bits in [8u32, 16, 32, 64] {
            for write in [false, true] {
                for n in [1, 2 + u8::try_from(seed.below(62)).unwrap(), 64] {
                    let p = Probe::new(&probe_vps(bits, write, n, |ir| ir), bits, write, n);
                    let (lo, hi) = (p.lo, p.hi);
                    // Only the second output word reaches the guard at `lo - 8`.
                    let mut outputs = vec![lo - 8, lo, p.g - 8, p.g, hi - P, hi - 16, hi - 8];
                    for _ in 0..24 {
                        outputs.push(lo - 8 + 8 * seed.below((hi - lo) / 8 + 1));
                    }
                    for ptr in outputs {
                        for len in [1, 2, 2 + seed.below(64)] {
                            p.rejects_output(ptr, len).unwrap();
                        }
                    }
                    let mut addresses = vec![lo, p.g, hi - P, hi - p.width];
                    for _ in 0..24 {
                        addresses.push(lo + p.width * seed.below((hi - lo) / p.width));
                    }
                    for addr in addresses {
                        p.rejects_address(addr).unwrap();
                    }
                    // The nearest valid operands on both sides still work.
                    for (ptr, addr) in [
                        (lo - 16, DEVICE),
                        (hi, DEVICE),
                        (p.out, lo - p.width),
                        (p.out, hi),
                    ] {
                        p.accepts(ptr, addr, seed.next(), reply(&mut seed));
                    }
                }
            }
        }
    }

    /// Measure the boot stub in the first code page of an image.
    ///
    /// The linked text follows the stub in the same page and starts with the
    /// `memset` helper. The helper gives the end of the stub area, so the scan
    /// does not assume the 1,024-byte limit that the gate checks.
    fn stub_len(page: &[u8]) -> usize {
        const MEMSET: [u8; 14] = [
            0x49, 0x89, 0xf8, 0x89, 0xf0, 0x48, 0x89, 0xd1, 0xf3, 0xaa, 0x4c, 0x89, 0xc0, 0xc3,
        ];
        let text = only(page, &MEMSET);
        page[..text].iter().rposition(|&b| b != 0).unwrap() + 1
    }

    #[test]
    fn combined_budgets() {
        const BASE: u64 = 0x10_0000;
        Seed::new();
        let bytes = launch(64, true);
        let mut bsp = Guest::vp(&bytes, vp(64, 0));
        let tables = (bsp.idtr - (bsp.cr3 & !(1 << SEV_SNP_CBIT_POS))) / P;
        let end = bsp.idtr + 3 * P;
        let code = page_offset(&bytes, BASE);
        let page = &bytes[code..code + 4096];
        let stub = stub_len(page);
        eprintln!(
            "64 vCPUs: stub={stub} tables={tables} end={end:#x} RAM={}",
            end - BASE
        );
        assert!(stub > 0 && stub <= 1024 && tables <= 64 && end < 16 * 1024 * 1024);
        // A stub of 1,025 bytes before later text must measure above the limit.
        let mut long = page.to_vec();
        long.copy_within(1024..3072, 2048);
        long[stub..2048].fill(0);
        long[1024] = 0x90;
        assert_eq!(stub_len(&long), 1025);
        assert_eq!(bsp.run(), Stop::Main);
        let g = bsp.registered.unwrap();
        // 127 pages from GHCB[0] to GHCB[63], one guard, and one DMA guard.
        assert_eq!((bsp.r[7], bsp.r[6]), (g + 129 * P, 512 * P));
        assert_eq!(bsp.requests.len(), 4 + 512);
    }

    /// The program that CI passes to `mlir-opt`.
    fn smoke_source() -> &'static str {
        let ci = include_str!("../../../.github/workflows/ci.yml");
        let (_, rest) = ci.split_once("/smp_snp_smoke.sx\" <<'EOF'\n").unwrap();
        rest.split_once("EOF\n").unwrap().0
    }
    #[test]
    fn optimized_descriptor_loads_and_mlir() {
        Seed::new();
        let src = smoke_source();
        let (header, body) = src.trim_start().split_once('\n').unwrap();
        assert!(header.starts_with("module "));
        assert!(body.contains("tee_smp_run(") && body.contains("tee_snp_mmio_read_u32("));
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(body);
        d.run(
            &[
                "build",
                "m.sx",
                "--freestanding",
                "--release",
                "--emit=obj,mlir",
                "--no-cache",
            ],
            X86,
            None,
        );
        let asm = disassemble(&d.0.join("m.o"));
        for off in [VCPU_DESC_OFF_GHCB_OFFSET, VCPU_DESC_OFF_GHCB_REGION_SPAN] {
            let load = |l: &String| {
                let Some((op, rest)) = l.split_once(" %gs:") else {
                    return false;
                };
                let (disp, reg) = rest.split_once(',').unwrap_or((rest, ""));
                let reg = reg.trim();
                matches!(op, "mov" | "movq")
                    && (disp == off.to_string() || disp == format!("{off:#x}"))
                    && reg.starts_with("%r")
                    && !reg.ends_with(['d', 'w', 'b'])
            };
            assert!(asm.iter().any(load), "gs:[{off}] {asm:#?}");
        }
        let path = d.0.join("m.mlir");
        let mlir = std::fs::read_to_string(&path).unwrap();
        for symbol in ["@__silex_smp_state", "@__silex_snp_ghcb"] {
            assert!(
                mlir.contains(&format!("llvm.mlir.global external {symbol}")),
                "{symbol}"
            );
        }
        // CI requires the verifier. A local run uses it when it is installed.
        for tool in [
            "mlir-opt",
            "mlir-opt-18",
            "/opt/homebrew/opt/llvm/bin/mlir-opt",
        ] {
            let mut cmd = std::process::Command::new(tool);
            match cmd.arg("--verify-diagnostics").arg(&path).output() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("{tool}: {e}"),
                Ok(out) => {
                    let error = String::from_utf8_lossy(&out.stderr);
                    assert!(out.status.success(), "{tool}: {error}");
                    return;
                }
            }
        }
        eprintln!("mlir-opt is not installed, so MLIR verification did not run");
    }

    #[test]
    fn m137_m1_gs_base_in_ldtr() {
        let mut seed = Seed::new();
        let good = launch(4, false);
        let table = Guest::vp(&good, vp(4, 0)).idtr + DESCRIPTORS_VCPU_TABLE_OFF as u64;
        let index = seed.index(4);
        let page = good.len() - (4 - index) * 4096;
        let mut bad = good.clone();
        bad.copy_within(
            page + VMSA_OFF_GS_BASE..page + VMSA_OFF_GS_BASE + 8,
            page + VMSA_OFF_LDTR_BASE,
        );
        bad[page + VMSA_OFF_GS_BASE..][..8].fill(0);
        killed(
            "M137-M1 GS.base written to LDTR.base",
            &good,
            &bad,
            |i| vmsa_binding(i, 4, table),
            &MutantFail::VmsaBinding {
                index,
                gs_base: 0,
                ldtr_base: table + (index * DESCRIPTORS_VCPU_STRIDE) as u64,
            },
        );
        // The vCPU then starts without a descriptor.
        assert_eq!(Guest::vp(&bad, vp(4, u32::try_from(index).unwrap())).gs, 0);
    }

    #[test]
    fn m137_m2_registers_next_page() {
        Seed::new();
        let good = launch(4, false);
        let mut bsp = Guest::vp(&good, vp(4, 0));
        assert_eq!(bsp.run(), Stop::Main);
        let base = bsp.registered.unwrap();
        // MOV EAX, EBX (page) becomes MOV EAX, EDI. REP STOSQ leaves EDI one
        // page above the GHCB.
        let code = page_offset(&good, 0x10_0000);
        let at = code + only(&good[code..code + 1024], &[0x89, 0xd8, 0x83, 0xc8, 0x12]);
        let mut bad = good.clone();
        bad[at + 1] = 0xf8;
        for index in 0..4 {
            let page = base + 2 * u64::from(index) * P;
            let registers = |image: &Vec<u8>| {
                let mut g = Guest::vp(image, vp(4, index));
                // Stop at the fourth WRMSR, before the host sees the request.
                while g.msr_writes.len() < 4 {
                    assert_eq!(g.step(), None);
                }
                assert_eq!(g.msr & (P - 1), GHCB_MSR_REG_GPA_REQ);
                let found = g.msr & !(P - 1);
                if found != page {
                    return Err(MutantFail::RegisteredPage {
                        index,
                        expected: page,
                        found,
                    });
                }
                assert_eq!(g.step(), None);
                assert_eq!(g.registered, Some(page));
                Ok(())
            };
            killed(
                &format!("M137-M2 registered the page after the GHCB, vCPU {index}"),
                &good,
                &bad,
                registers,
                &MutantFail::RegisteredPage {
                    index,
                    expected: page,
                    found: page + P,
                },
            );
        }
    }

    #[test]
    fn m137_m3_ap_shares_bsp_page() {
        let mut seed = Seed::new();
        let good = launch(4, false);
        let bsp = Guest::vp(&good, vp(4, 0));
        let index = 1 + u32::try_from(seed.below(3)).unwrap();
        let desc = page_offset(&good, bsp.idtr)
            + DESCRIPTORS_VCPU_TABLE_OFF
            + index as usize * DESCRIPTORS_VCPU_STRIDE;
        assert_eq!(
            good[desc..desc + 8],
            (2 * u64::from(index) * P).to_le_bytes()
        );
        let mut bad = good.clone();
        bad[desc..desc + 8].fill(0);
        let mut bsp = bsp;
        assert_eq!(bsp.run(), Stop::Main);
        let base = bsp.registered.unwrap();
        let distinct = |image: &Vec<u8>| {
            let mut pages = std::collections::BTreeSet::new();
            for i in 0..4 {
                let mut g = Guest::vp(image, vp(4, i));
                while g.registered.is_none() {
                    assert!(matches!(g.step(), None | Some(Stop::Main)));
                }
                let page = g.registered.unwrap();
                if !pages.insert(page) {
                    return Err(MutantFail::GhcbCollision { index: i, page });
                }
            }
            Ok(())
        };
        killed(
            "M137-M3 descriptor offset forced to zero",
            &good,
            &bad,
            distinct,
            &MutantFail::GhcbCollision { index, page: base },
        );

        // The operation itself must load gs:[0]. The host refuses the BSP page
        // on a vCPU that registered another one.
        let ignore = |ir: String| {
            let load = "load i64, ptr addrspace(256) null, align 8";
            let load = if ir.contains(load) {
                load.to_owned()
            } else {
                load.replace("load", "load volatile")
            };
            swap(&ir, &load, "add i64 0, 0")
        };
        for write in [false, true] {
            let uses = |image: &Vec<u8>| {
                let p = Probe::new(image, 32, write, 2);
                let mut m = p.entry.clone();
                let page = p.g + 2 * P;
                m.gs += DESCRIPTORS_VCPU_STRIDE as u64;
                m.registered = Some(page);
                m.rmp.insert(page, Rmp::Shared);
                m.msr = page;
                let region = p.out - 128;
                for (j, v) in [DEVICE, P, 3, 15].into_iter().enumerate() {
                    m.store(region + 8 * j as u64, 8, v);
                }
                (m.r[7], m.r[6]) = (region, 0);
                if write {
                    (m.r[2], m.r[1], m.r[8]) = (5, p.out, 2);
                } else {
                    (m.r[2], m.r[1]) = (p.out, 2);
                }
                let stop = m.try_run().map_err(MutantFail::Ghcb)?;
                assert_eq!((stop, m.r[0]), (Stop::Returned, 0));
                assert_eq!(m.requests, [page]);
                Ok(())
            };
            let good = probe_vps(32, write, 2, |ir| ir);
            let g = Probe::new(&good, 32, write, 2).g;
            killed(
                &format!("M137-M3 operation ignores gs:[0], write={write}"),
                &good,
                &probe_vps(32, write, 2, ignore),
                uses,
                &MutantFail::Ghcb(GhcbReject::UnregisteredPage {
                    registered: Some(g + 2 * P),
                    used: g,
                }),
            );
        }
    }

    #[test]
    fn m137_m4_short_envelope() {
        let mut seed = Seed::new();
        for write in [false, true] {
            let good = probe_vps(32, write, 4, |ir| ir);
            let g = Guest::vp(&good, vp(4, 0));
            // vCPU 0 has a span of one GHCB, as on a single-vCPU guest.
            let at = page_offset(&good, g.idtr)
                + DESCRIPTORS_VCPU_TABLE_OFF
                + VCPU_DESC_OFF_GHCB_REGION_SPAN;
            assert_eq!(good[at..at + 8], (7 * P).to_le_bytes());
            let mut bad = good.clone();
            bad[at..at + 8].copy_from_slice(&P.to_le_bytes());
            let probe = |image: &Vec<u8>| {
                let mut p = Probe::new(image, 32, write, 4);
                // Running APs have shared their pages with the host.
                for i in 1..4 {
                    p.entry.rmp.insert(p.g + 2 * i * P, Rmp::Shared);
                }
                p
            };
            let base = probe(&good).g;
            let own = |p: &Probe| {
                // The short envelope still protects the page of this vCPU.
                p.rejects_output(p.g + 8, 2)?;
                p.rejects_address(p.g)
            };
            assert_eq!(own(&probe(&bad)), Ok(()));
            let ptr = base + 2 * (1 + seed.below(3)) * P + 8 * seed.below(511);
            killed(
                &format!("M137-M4 output in an AP GHCB, write={write}"),
                &good,
                &bad,
                |i| probe(i).rejects_output(ptr, 2),
                &MutantFail::AliasedOutput { ptr },
            );
            for (place, addr) in [
                (
                    "AP GHCB",
                    base + 2 * (1 + seed.below(3)) * P + 4 * seed.below(1024),
                ),
                ("outer guard", base + 7 * P + 4 * seed.below(1024)),
            ] {
                killed(
                    &format!("M137-M4 device address in {place}, write={write}"),
                    &good,
                    &bad,
                    |i| probe(i).rejects_address(addr),
                    &MutantFail::AliasedAddress { addr },
                );
            }
        }
    }
}

#[allow(dead_code)]
mod quote {
    use super::{Seed, killed, swap, tee_abi_ref};
    include!("common/tdx_quote.rs");

    /// One variant for each assertion that can kill a quote mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// A valid update between two module versions was refused.
        CrossModuleRefused {
            mode: &'static str,
            launch: u8,
            current: u8,
        },
        /// A signed module version downgrade was accepted.
        DowngradeAccepted {
            mode: &'static str,
            launch: u8,
            current: u8,
        },
        /// `TDX_00` replaced a `tdxModule` policy that rejects the quote.
        BaseOverridden { mode: &'static str },
        /// An `OutOfDate` launch module was accepted (`TD_RELAUNCH_ADVISED`).
        RelaunchAccepted { mode: &'static str },
    }

    /// One signed fixture set. Every quote and body gets a valid signature, so
    /// a rejection comes from the policy and not from the cryptography.
    struct Lane {
        f: Fixture,
        e: Evidence,
        qe: String,
        td15: Bytes,
    }
    /// The exact bytes of one signed quote and its signed collateral.
    struct Signed {
        lens: [String; 8],
        bytes: Bytes,
    }
    impl Lane {
        fn new() -> Self {
            let f = Fixture::new();
            let e = evidence(&f);
            let qe = f.envelope("enclaveIdentity", &e.qe_body);
            let td15 = f.quote(&e.key, &e.certs, true, 0);
            Self { f, e, qe, td15 }
        }
        fn update(&self, launch: (u8, u8), current: (u8, u8)) -> Bytes {
            self.f.update(&self.td15, launch, current)
        }
        fn parts<'a>(&'a self, q: &'a [u8], tcb: &'a str, pin: &'a [u8]) -> [&'a [u8]; 8] {
            let e = &self.e;
            [
                q,
                &e.root,
                &e.pck_crl,
                &e.signing,
                &e.crl,
                tcb.as_bytes(),
                self.qe.as_bytes(),
                pin,
            ]
        }
        /// Run the CLI-built probes of both backends.
        fn verify(&self, label: &str, op: u8, q: &[u8], body: &str, pin: &[u8], ok: bool) {
            let tcb = self.f.envelope("tcbInfo", body);
            self.f.check(label, op, self.parts(q, &tcb, pin), ok);
        }
        fn check(&self, label: &str, q: &[u8], body: &str, ok: bool) {
            self.verify(label, 1, q, body, &[], ok);
        }
        /// Sign the collateral once and freeze the complete probe input. ECDSA
        /// signatures differ on every call, so a control and its mutant must
        /// share one `Signed` value.
        fn signed(&self, q: &[u8], body: &str) -> Signed {
            let tcb = self.f.envelope("tcbInfo", body);
            let parts = self.parts(q, &tcb, &[]);
            Signed {
                lens: parts.map(|p| p.len().to_string()),
                bytes: parts.concat(),
            }
        }
        /// Run one probe that was built in this process.
        fn verdict(&self, probe: &str, input: &Signed) -> bool {
            let mut cmd = Command::new(self.f.0.join(probe));
            cmd.arg("1").args(&input.lens);
            let o = run(cmd, &input.bytes);
            // 2 means wrong accessor results, and a trap has no exit status.
            match o.status.code() {
                Some(0) => false,
                Some(1) => true,
                _ => panic!("{probe}: {o:?}"),
            }
        }

        /// Compile the probe against `source` as the text of `std.tee`.
        fn build_mutant(&self, name: &str, source: &str) -> [Vec<Bytes>; 2] {
            let mut d = silex_diag::DiagBag::new();
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let user = silex_parser::parse_module(silex_diag::FileId(0), PROBE, &mut d).unwrap();
            let imports = |m: &silex_ast::Module| -> Vec<String> {
                m.imports
                    .iter()
                    .map(|i| {
                        i.path
                            .iter()
                            .map(|p| p.name.as_str())
                            .collect::<Vec<_>>()
                            .join(".")
                    })
                    .collect()
            };
            let mut pending = imports(&user);
            let mut loaded = std::collections::BTreeSet::new();
            let mut library = vec![];
            while let Some(path) = pending.pop() {
                if !loaded.insert(path.clone()) {
                    continue;
                }
                let text = if path == "std.tee" {
                    source.to_owned()
                } else {
                    fs::read_to_string(dir.join(path.replace('.', "/")).with_extension("sx"))
                        .unwrap()
                };
                let id = silex_diag::FileId(u32::try_from(loaded.len()).unwrap());
                let m = silex_parser::parse_module(id, &text, &mut d).unwrap();
                pending.extend(imports(&m));
                library.push(m);
            }
            let programs = silex_typeck::check_package_with_core(
                &[("m.sx".into(), user)],
                &library,
                silex_typeck::BuildPolicy::default(),
                false,
                silex_ast::TargetLayout::from_triple(None).unwrap(),
                &mut d,
            )
            .unwrap_or_else(|| panic!("{name}: {:?}", d.items()));
            MODES.map(|mode| {
                let objects: Vec<Bytes> = programs
                    .iter()
                    .map(|p| {
                        if mode == "--dev" {
                            let o = silex_codegen_cranelift::CodegenOptions::default();
                            silex_codegen_cranelift::emit_all(p, &o, &mut d)
                                .unwrap()
                                .object
                        } else {
                            let o = silex_codegen_mlir::ReleaseCodegenOptions::default();
                            silex_codegen_mlir::emit_all_release(p, &o, &mut d)
                                .unwrap()
                                .object
                        }
                    })
                    .collect();
                let mut cc = Command::new("cc");
                cc.current_dir(&self.f.0).arg("driver.c");
                for (i, object) in objects.iter().enumerate() {
                    let file = format!("{name}{mode}{i}.o");
                    fs::write(self.f.0.join(&file), object).unwrap();
                    cc.arg(file);
                }
                let out = cc.args(["-o", &format!("{name}{mode}")]).output().unwrap();
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                objects
            })
        }
    }
    const STD_TEE: &str = include_str!("../std/tee.sx");

    fn with_status(identity: &str, status: &str) -> String {
        swap(identity, "UpToDate", status)
    }

    #[test]
    fn stack_pins() {
        Seed::new();
        check_stack();
        check_pcs_identity_is_sealed();
        check_freestanding();
    }

    #[test]
    fn seeded_updates() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        lane.f.probes();
        for trial in 0..3 {
            let mut byte =
                |low: u8, high: u8| low + u8::try_from(seed.below((high - low).into())).unwrap();
            // The first trial uses the versions that the milestone names.
            let (a, b) = if trial == 0 {
                (1, 2)
            } else {
                let a = byte(1, 200);
                (a, byte(a + 1, 255))
            };
            let (need_a, need_b) = (byte(1, 100), byte(1, 100));
            let launch = module_identity(a, &levels(need_a));
            let current = module_identity(b, &levels(need_b));
            let both = format!("{launch},{current}");
            let info = tcb_body(1, &both);
            let (svn_a, svn_b) = (byte(need_a + 1, 250), byte(need_b, 250));
            let label = |what: &str| format!("{what} TDX_{a:02X}->TDX_{b:02X}");

            // A selector must not depend on the order of the identities.
            let cross = lane.update((a, svn_a), (b, svn_b));
            lane.check(&label("cross-module"), &cross, &info, true);
            let reversed = tcb_body(1, &format!("{current},{launch}"));
            lane.check(&label("reversed identities"), &cross, &reversed, true);
            // The current module restarts at SVN 0, as in (1, 5) -> (2, 0).
            let zero = module_identity(b, &levels(0));
            let reset_info = tcb_body(1, &format!("{launch},{zero}"));
            let start = if trial == 0 { (1, 5) } else { (a, svn_a) };
            let reset_info = if trial == 0 {
                tcb_body(1, &format!("{},{zero}", module_identity(1, &levels(5))))
            } else {
                reset_info
            };
            lane.check(
                &label("SVN reset"),
                &lane.update(start, (b, 0)),
                &reset_info,
                true,
            );

            let same = lane.update((a, svn_a), (a, svn_a));
            let one = tcb_body(1, &launch);
            // Bytes 2 to 15 differ here, and `tdx_module_updated` stays false.
            assert_ne!(same[56..70], same[640..654]);
            lane.check(&label("same module"), &same, &one, true);
            let newer = lane.update((a, svn_a), (a, svn_a + 1));
            lane.check(&label("same-module SVN update"), &newer, &one, true);
            let duplicate = tcb_body(1, &format!("{launch},{launch}"));
            lane.check(
                &label("same module, duplicate identity"),
                &same,
                &duplicate,
                false,
            );
            let older = lane.update((a, svn_a), (a, svn_a - 1));
            assert!(svn_a > need_a);
            lane.check(&label("same-module SVN downgrade"), &older, &one, false);
            // Both modules are UpToDate, so only the version order rejects it.
            let down = lane.update((b, svn_b), (a, svn_a));
            lane.check(&label("module downgrade"), &down, &info, false);

            for (what, identities) in [
                (
                    "TD_RELAUNCH_ADVISED",
                    format!("{},{current}", with_status(&launch, "OutOfDate")),
                ),
                (
                    "current OutOfDate",
                    format!("{launch},{}", with_status(&current, "OutOfDate")),
                ),
                (
                    "current Revoked",
                    format!("{launch},{}", with_status(&current, "Revoked")),
                ),
                ("missing launch identity", current.clone()),
                ("missing current identity", launch.clone()),
                ("duplicate launch identity", format!("{launch},{both}")),
                ("duplicate current identity", format!("{both},{current}")),
            ] {
                lane.check(&label(what), &cross, &tcb_body(1, &identities), false);
            }
            // Change one signer byte or one required attribute bit, by module.
            for side in [&launch, &current] {
                let mut signer = [12u8; 48];
                signer[usize::from(byte(0, 48))] ^= 1 << byte(0, 8);
                let mut attributes = [0u8; 8];
                attributes[usize::from(byte(0, 8))] = 1 << byte(0, 8);
                let which = if std::ptr::eq(side, &raw const launch) {
                    "launch"
                } else {
                    "current"
                };
                for (field, bad) in [
                    ("mrsigner", swap(side, &"0c".repeat(48), &hex(&signer))),
                    ("attributes", swap(side, &"00".repeat(8), &hex(&attributes))),
                ] {
                    let identities = both.replace(side.as_str(), &bad);
                    assert_ne!(identities, both);
                    lane.check(
                        &label(&format!("{which} {field}")),
                        &cross,
                        &tcb_body(1, &identities),
                        false,
                    );
                }
            }

            // The base module has version 0 and uses `tdxModule` alone.
            let base = lane.update((0, 3), (b, svn_b));
            let permissive = module_identity(0, &levels(0));
            lane.check(&label("base module"), &base, &tcb_body(0, &current), true);
            let ignored = tcb_body(0, &format!("{permissive},{current}"));
            lane.check(&label("ignored TDX_00"), &base, &ignored, true);
            lane.check(
                &label("permissive TDX_00"),
                &base,
                &rejecting_base(&ignored),
                false,
            );
        }
    }
    /// Change the signer in `tdxModule`, which precedes the identities.
    fn rejecting_base(body: &str) -> String {
        assert!(body.find("\"tdxModule\":") < body.find("\"tdxModuleIdentities\":"));
        let bad = body.replacen("0c0c", "ffff", 1);
        assert_ne!(bad, body);
        bad
    }

    #[test]
    fn formats_and_policy() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        lane.f.probes();
        let one = module_identity(1, &levels(3));
        let info = tcb_body(1, &one);

        // TD10 carries one SVN. Byte 639 belongs to the signature data.
        let td10 = lane.f.quote(&lane.e.key, &lane.e.certs, false, 0);
        assert_ne!(
            td10[TDX_QUOTE_V5_OFF_MODULE_VER],
            td10[TDX_QUOTE_V5_OFF_MODULE_VER_2]
        );
        lane.verify("TD10 selectors", 0, &td10, &info, &[], true);
        lane.verify("TD10 with require_td15", 1, &td10, &info, &[], false);
        lane.verify("TD10 with a service pin", 0, &td10, &info, &[0; 48], false);

        // Version 4 has no body descriptor, so its selector is byte 49.
        let end = TDX_QUOTE_V5_TD10_SIGNED_LEN - 6;
        let mut v4 = [&td10[..48], &td10[54..]].concat();
        v4[0] = 4;
        lane.f.resign(&mut v4, end);
        assert_ne!(
            v4[TDX_QUOTE_V4_OFF_MODULE_VER],
            v4[TDX_QUOTE_V5_OFF_MODULE_VER]
        );
        lane.verify("v4 selector", 3, &v4, &info, &[], true);
        let mut cuts = vec![
            0,
            1,
            48,
            49,
            50,
            55,
            56,
            TDX_QUOTE_V4_MIN_LEN - 1,
            v4.len() - 1,
        ];
        for _ in 0..8 {
            cuts.push(seed.index(v4.len()));
        }
        for cut in cuts {
            // Exit status 0 is `None`. A bounds trap has no exit status.
            lane.verify(
                &format!("v4 cut at {cut}"),
                3,
                &v4[..cut],
                &info,
                &[],
                false,
            );
        }

        let two = module_identity(2, &levels(0));
        let both = tcb_body(1, &format!("{one},{two}"));
        let cross = lane.update((1, 5), (2, 0));
        lane.check("TD15 control", &cross, &both, true);
        let mut migratable = cross.clone();
        migratable[TDX_QUOTE_V5_OFF_TDATTRIBUTES + 3] = 0x20;
        lane.f.resign(&mut migratable, TDX_QUOTE_V5_TD15_SIGNED_LEN);
        lane.check("MIGRATABLE", &migratable, &both, false);

        // A complete body type 4 quote: the descriptor, the 885-byte body, the
        // signature length and the signature all agree. Only the type is wrong.
        let (body, signature) = cross.split_at(TDX_QUOTE_V5_TD15_SIGNED_LEN);
        let end = TDX_QUOTE_V5_BODY_OFF + 885;
        assert_eq!(end, 939);
        let mut ex = body.to_vec();
        ex.resize(end, 0);
        ex.extend(signature);
        ex[TDX_QUOTE_V5_DESC_OFF..TDX_QUOTE_V5_BODY_OFF].copy_from_slice(&[4, 0, 0x75, 3, 0, 0]);
        lane.f.resign(&mut ex, end);
        let sig_len = u32::from_le_bytes(ex[end..end + 4].try_into().unwrap());
        assert_eq!(sig_len as usize, ex.len() - end - 4);
        // Operation 0 does not require TD 1.5, and operation 2 only parses.
        for op in 0..3 {
            lane.verify("body type 4, size 885", op, &ex, &both, &[], false);
        }
        let service = 1 + u8::try_from(seed.below(255)).unwrap();
        let bound = lane.f.quote(&lane.e.key, &lane.e.certs, true, service);
        let bound = lane.f.update(&bound, (1, 5), (2, 0));
        let mut wrong = [service; 48];
        wrong[seed.index(48)] ^= 1 << seed.below(8);
        for (pin, ok) in [
            (&[service; 48][..], true),
            (&wrong, false),
            (&[], false),
            (&[service; 47], false),
        ] {
            lane.verify("MRSERVICETD pin", 1, &bound, &both, pin, ok);
        }
    }

    #[test]
    fn m138_mutants() {
        Seed::new();
        let lane = Lane::new();
        fs::write(lane.f.0.join("driver.c"), DRIVER).unwrap();
        let selector = "TDX_QUOTE_BODY_TD15 {\n        raw_quote[639]\n";
        let m1 = swap(STD_TEE, selector, &selector.replace("639", "55"));
        let m2 = swap(STD_TEE, "svn2[1] < p.tee_tcb_svn[1] || ", "");
        // Match `TDX_00`, and appraise version 0 against the matched entry.
        let base = "!ct_eq(quote.mrsignerseam[..], policy.base.signer[..]) || !pcs_mask(attrs[..], policy.base.mask[..], policy.base.attributes[..])";
        let m3 = swap(STD_TEE, "version != 0u8 && ct_eq(token", "ct_eq(token");
        let m3 = swap(&m3, base, &base.replace("policy.base", "identity"));
        let launch = "let launch_status = pcs_platform(policy, policy.launch, pck, p);";
        let m4 = swap(
            STD_TEE,
            launch,
            "let launch_status = if p.tee_tcb_svn[1] == policy.current_ver { pcs_platform(policy, policy.launch, pck, p) } else { TCB_STATUS_UP_TO_DATE };",
        );
        let control = lane.build_mutant("control", STD_TEE);
        for (name, source) in [("m1", &m1), ("m2", &m2), ("m3", &m3), ("m4", &m4)] {
            let objects = lane.build_mutant(name, source);
            for (good, bad) in control.iter().zip(&objects) {
                assert!(good != bad, "{name} did not reach the object");
            }
        }

        let one = module_identity(1, &levels(3));
        let two = module_identity(2, &levels(0));
        let both = tcb_body(1, &format!("{one},{two}"));
        let same = lane.update((1, 5), (1, 5));
        let cross = lane.update((1, 5), (2, 0));
        let down = lane.update((2, 0), (1, 5));
        let base = lane.update((0, 3), (1, 3));
        let zero = module_identity(0, &levels(0));
        let ignored = tcb_body(0, &format!("{zero},{one}"));
        let strict = rejecting_base(&ignored);
        let relaunch = tcb_body(1, &format!("{},{two}", with_status(&one, "OutOfDate")));
        // Sign each input once, before any probe runs. The control and the
        // mutant in both modes then read identical bytes.
        let same = lane.signed(&same, &both);
        let relaunch = lane.signed(&cross, &relaunch);
        let cross = lane.signed(&cross, &both);
        let down = lane.signed(&down, &both);
        let strict = lane.signed(&base, &strict);
        let base = lane.signed(&base, &ignored);
        for mode in MODES {
            let good = format!("control{mode}");
            // Every mutant still accepts an ordinary same-module quote, so
            // it compiled correctly and its signature checks still pass.
            let ordinary = |probe: &String| {
                assert!(lane.verdict(probe, &same), "{probe}: same module");
            };
            killed(
                &format!("M138-M1 raw[55] for both selectors, {mode}"),
                &good,
                &format!("m1{mode}"),
                |probe| {
                    ordinary(probe);
                    if lane.verdict(probe, &cross) {
                        return Ok(());
                    }
                    Err(MutantFail::CrossModuleRefused {
                        mode,
                        launch: 1,
                        current: 2,
                    })
                },
                &MutantFail::CrossModuleRefused {
                    mode,
                    launch: 1,
                    current: 2,
                },
            );
            killed(
                &format!("M138-M2 no version downgrade check, {mode}"),
                &good,
                &format!("m2{mode}"),
                |probe| {
                    ordinary(probe);
                    assert!(lane.verdict(probe, &cross));
                    if lane.verdict(probe, &down) {
                        return Err(MutantFail::DowngradeAccepted {
                            mode,
                            launch: 2,
                            current: 1,
                        });
                    }
                    Ok(())
                },
                &MutantFail::DowngradeAccepted {
                    mode,
                    launch: 2,
                    current: 1,
                },
            );
            killed(
                &format!("M138-M3 TDX_00 overrides tdxModule, {mode}"),
                &good,
                &format!("m3{mode}"),
                |probe| {
                    ordinary(probe);
                    assert!(lane.verdict(probe, &base));
                    if lane.verdict(probe, &strict) {
                        return Err(MutantFail::BaseOverridden { mode });
                    }
                    Ok(())
                },
                &MutantFail::BaseOverridden { mode },
            );
            killed(
                &format!("M138-M4 no launch appraisal on an update, {mode}"),
                &good,
                &format!("m4{mode}"),
                |probe| {
                    ordinary(probe);
                    assert!(lane.verdict(probe, &cross));
                    if lane.verdict(probe, &relaunch) {
                        return Err(MutantFail::RelaunchAccepted { mode });
                    }
                    Ok(())
                },
                &MutantFail::RelaunchAccepted { mode },
            );
        }
    }
}

mod baselines {
    use super::{Seed, wasi};
    use std::{fs, path::PathBuf, process::Command};
    include!("common/release_sizes.rs");

    #[test]
    fn release_sizes() {
        Seed::new();
        check_release_sizes();
    }
}
