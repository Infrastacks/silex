#![forbid(unsafe_code)]
//! Replay any lane with `SILEX_SIM_SEED` (decimal or hexadecimal).
//! The suite includes fixed M140, M141 and M142 checks and seeded trials.
//! The tests are independent and run in no fixed order.
//!
//! Guest code runs on the x86-64 interpreter in `boot_image/igvm/machine.rs`.
//! No test uses AMD SEV-SNP or Intel TDX hardware.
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

struct Seed {
    start: u64,
    state: u64,
}
impl Seed {
    fn new() -> Self {
        let start = std::env::var("SILEX_SIM_SEED").map_or(0x511e_7217, |v| {
            let s = v.replace('_', "");
            s.strip_prefix("0x")
                .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
                .expect("SILEX_SIM_SEED must be a decimal or hexadecimal u64")
        });
        eprintln!("SILEX_SIM_SEED={start:#x}");
        Self {
            start,
            state: start,
        }
    }
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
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
    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.byte())
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.index(items.len())]
    }
}
impl Drop for Seed {
    /// Every failed test ends with the command that repeats it.
    fn drop(&mut self) {
        if std::thread::panicking() {
            let thread = std::thread::current();
            // The name is `main` with one test thread.
            let test = thread.name().filter(|n| n.contains("::")).unwrap_or("");
            eprintln!(
                "replay: SILEX_CACHE_DIR=\"\" SILEX_SIM_SEED={:#x} cargo test --offline --locked -p silexc --test m143_v217_fuzz_gate {test}",
                self.start
            );
        }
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
/// Replace text that must occur exactly once.
fn swap(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to)
}
/// Change exactly `count` lines. `None` removes a line.
fn edit(
    text: &str,
    count: usize,
    select: impl Fn(&str) -> bool,
    change: impl Fn(&str) -> Option<String>,
) -> String {
    let mut found = 0;
    let mut out = String::new();
    for line in text.lines() {
        let new = if select(line) {
            found += 1;
            let new = change(line);
            assert_ne!(new.as_deref(), Some(line));
            new
        } else {
            Some(line.to_owned())
        };
        if let Some(new) = new {
            out.push_str(&new);
            out.push('\n');
        }
    }
    assert_eq!(found, count, "selected lines");
    out
}
fn remove(text: &str, count: usize, select: impl Fn(&str) -> bool) -> String {
    edit(text, count, select, |_| None)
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
fn guest(src: &str) -> wasi::Temp {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(src);
    d
}
fn image(src: &str, flags: &[&str]) -> Vec<u8> {
    let d = guest(src);
    let mut args = vec![
        "build",
        "m.sx",
        "--freestanding",
        "--release",
        "--emit=exe",
        "--no-cache",
    ];
    args.extend(flags);
    d.run(&args, X86, None);
    fs::read(d.0.join("m")).unwrap()
}
/// Lower a program and give its first function the name of the boot entry. The
/// tests can then call an intrinsic with operands that Silex source cannot form.
fn lower(src: &str) -> silex_ir::IrProgram {
    let mut d = silex_diag::DiagBag::new();
    let module =
        silex_parser::parse_module(silex_diag::FileId(0), &format!("module m {src}"), &mut d)
            .unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let p = silex_typeck::check_package_with_core(
        &[("m.sx".into(), module)],
        &[],
        policy,
        false,
        silex_ast::TargetLayout::from_triple(Some(X86)).unwrap(),
        &mut d,
    )
    .unwrap_or_else(|| panic!("{:?}", d.items()))
    .remove(0);
    let mut ir = silex_ir::lower_program(&p, &mut d).unwrap();
    ir.functions[0].linkage = silex_ir::Linkage::ExportC;
    ir.functions[0].name = "silex_main".into();
    ir
}
/// The LLVM IR and the MLIR of one program.
fn emit(ir: &silex_ir::IrProgram) -> (String, String) {
    (
        silex_codegen_mlir::emit_llvm_ir_with_mode(ir, Some(X86), true).unwrap(),
        silex_codegen_mlir::emit_mlir_with_mode(ir, true),
    )
}
/// Lower MLIR to LLVM IR. `None` means that a tool is not in `PATH`. A tool that
/// is present and fails also fails the test.
fn lower_mlir(ml: &str) -> Option<String> {
    for tool in ["mlir-opt", "mlir-translate"] {
        match Command::new(tool).arg("--version").output() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipping the lowered MLIR because {tool} is missing");
                return None;
            }
            out => assert!(out.unwrap().status.success(), "{tool}"),
        }
    }
    let d = wasi::temp();
    fs::write(d.0.join("m.mlir"), ml).unwrap();
    let run = |tool: &str, args: &[&str]| {
        let mut cmd = Command::new(tool);
        let out = cmd.current_dir(&d.0).args(args).output().unwrap();
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{tool}: {error}");
    };
    run(
        "mlir-opt",
        &[
            "--convert-scf-to-cf",
            "--convert-cf-to-llvm",
            "--convert-arith-to-llvm",
            "--convert-func-to-llvm",
            "--reconcile-unrealized-casts",
            "m.mlir",
            "-o",
            "low.mlir",
        ],
    );
    run(
        "mlir-translate",
        &["--mlir-to-llvmir", "low.mlir", "-o", "m.ll"],
    );
    Some(fs::read_to_string(d.0.join("m.ll")).unwrap())
}
/// The SSA def-use edges of one emitted MLIR function. Nothing here depends on
/// the spelling of a value name.
mod ssa {
    use std::{collections::BTreeMap, fmt::Write};

    pub struct Op<'a> {
        pub name: &'a str,
        /// The text after the operation name.
        pub rest: &'a str,
        /// The SSA operands in order.
        pub args: Vec<&'a str>,
    }
    impl Op<'_> {
        pub fn volatile_store(&self) -> bool {
            self.name == "llvm.store" && self.rest.starts_with("volatile ")
        }
    }
    pub struct Graph<'a> {
        pub ops: Vec<Op<'a>>,
        defs: BTreeMap<&'a str, usize>,
        constants: BTreeMap<&'a str, (i64, &'a str)>,
    }
    fn name_len(text: &str) -> usize {
        text.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.' | '-' | '$'))
            .unwrap_or(text.len())
    }
    /// Every `%name` outside a string literal. Assembly text also uses `%`.
    fn values(text: &str) -> impl Iterator<Item = &str> {
        text.split('"')
            .step_by(2)
            .flat_map(|part| part.split('%').skip(1))
            .map(|v| &v[..name_len(v)])
    }
    impl<'a> Graph<'a> {
        pub fn new(ml: &'a str) -> Self {
            let mut g = Self {
                ops: vec![],
                defs: BTreeMap::new(),
                constants: BTreeMap::new(),
            };
            for line in ml.lines().map(str::trim) {
                let (result, op) = match line.strip_prefix('%').and_then(|l| l.split_once(" = ")) {
                    Some((result, op)) => (Some(result), op),
                    None => (None, line),
                };
                let (name, rest) = op.split_once(' ').unwrap_or((op, ""));
                if let Some(result) = result {
                    let old = g.defs.insert(result, g.ops.len());
                    assert!(old.is_none(), "two definitions of %{result}");
                    if name == "arith.constant" {
                        let (value, ty) = rest.split_once(" : ").unwrap();
                        g.constants.insert(result, (value.parse().unwrap(), ty));
                    }
                }
                let args = values(rest).collect();
                g.ops.push(Op { name, rest, args });
            }
            g
        }
        pub fn def(&self, value: &str) -> Option<&Op<'a>> {
            self.defs.get(value).map(|&i| &self.ops[i])
        }
        /// The operation `name` that defines `value`.
        pub fn def_by(&self, value: &str, name: &str) -> Option<&Op<'a>> {
            self.def(value).filter(|op| op.name == name)
        }
        pub fn is(&self, value: &str, constant: i64, ty: &str) -> bool {
            self.constants.get(value) == Some(&(constant, ty))
        }
        /// The position of the only inline assembly with these bytes.
        pub fn asm(&self, bytes: &str) -> usize {
            let found: Vec<_> = (0..self.ops.len())
                .filter(|&i| {
                    self.ops[i].name == "llvm.inline_asm" && self.ops[i].rest.contains(bytes)
                })
                .collect();
            let [at] = found[..] else {
                panic!("{bytes} at {found:?}")
            };
            at
        }
        /// The base and the byte offset of a `getelementptr` with one index.
        pub fn field(&self, pointer: &str) -> Option<(&'a str, usize)> {
            let gep = self.def_by(pointer, "llvm.getelementptr")?;
            let (index, ty) = gep.rest.split_once('[')?.1.split_once(']')?;
            let size = match ty.rsplit_once(", ")?.1 {
                "i8" => 1,
                "i64" => 8,
                other => panic!("element type {other}"),
            };
            Some((gep.args[0], index.parse::<usize>().ok()? * size))
        }
        /// Every operation that must be true for the `i1` value `value`.
        pub fn conjuncts(&self, value: &str) -> Vec<&Op<'a>> {
            match self.def(value) {
                Some(op) if op.name == "arith.andi" => {
                    op.args.iter().flat_map(|v| self.conjuncts(v)).collect()
                }
                op => op.into_iter().collect(),
            }
        }
    }
    /// Give every SSA value a new name that says nothing about its use.
    pub fn rename(ml: &str) -> String {
        let mut names = BTreeMap::new();
        let mut out = String::new();
        for (i, part) in ml.split('"').enumerate() {
            if i > 0 {
                out.push('"');
            }
            if i % 2 == 1 {
                out.push_str(part);
                continue;
            }
            for (j, piece) in part.split('%').enumerate() {
                if j == 0 {
                    out.push_str(piece);
                    continue;
                }
                let (name, tail) = piece.split_at(name_len(piece));
                let next = names.len();
                let id = names.entry(name).or_insert(next);
                write!(out, "%r.{id}{tail}").unwrap();
            }
        }
        out
    }
}
fn compile(ll: &str) -> Vec<u8> {
    let d = wasi::temp();
    fs::write(d.0.join("m.ll"), ll).unwrap();
    let out = Command::new("clang")
        .current_dir(&d.0)
        .args(["-target", X86, "-O2", "-ffreestanding"])
        .args(["-c", "m.ll", "-o", "m.o"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read(d.0.join("m.o")).unwrap()
}

/// Compile `user` against `tee` as the text of `std.tee`, on both backends.
fn objects(user: &str, tee: &str) -> [Vec<Vec<u8>>; 2] {
    let mut d = silex_diag::DiagBag::new();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let user = silex_parser::parse_module(silex_diag::FileId(0), user, &mut d)
        .unwrap_or_else(|| panic!("{:?}", d.items()));
    let imports = |m: &silex_ast::Module| -> Vec<String> {
        m.imports
            .iter()
            .map(|i| {
                let parts: Vec<_> = i.path.iter().map(|p| p.name.as_str()).collect();
                parts.join(".")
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
            tee.to_owned()
        } else {
            fs::read_to_string(dir.join(path.replace('.', "/")).with_extension("sx")).unwrap()
        };
        let id = silex_diag::FileId(u32::try_from(loaded.len()).unwrap());
        let m = silex_parser::parse_module(id, &text, &mut d)
            .unwrap_or_else(|| panic!("{:?}", d.items()));
        pending.extend(imports(&m));
        library.push(m);
    }
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Declassify);
    let programs = silex_typeck::check_package_with_core(
        &[("m.sx".into(), user)],
        &library,
        policy,
        false,
        silex_ast::TargetLayout::from_triple(None).unwrap(),
        &mut d,
    )
    .unwrap_or_else(|| panic!("{:?}", d.items()));
    MODES.map(|mode| {
        programs
            .iter()
            .map(|p| {
                if mode == "--dev" {
                    let o = silex_codegen_cranelift::CodegenOptions::default();
                    let out = silex_codegen_cranelift::emit_all(p, &o, &mut d);
                    out.unwrap().object
                } else {
                    let o = silex_codegen_mlir::ReleaseCodegenOptions::default();
                    let out = silex_codegen_mlir::emit_all_release(p, &o, &mut d);
                    out.unwrap().object
                }
            })
            .collect()
    })
}
/// Build the control and every `std.tee` mutant in `dir` as `{name}{mode}`.
/// Each mutation must change the object code of both backends.
fn build_mutants(dir: &std::path::Path, user: &str, driver: &str, mutants: &[(&str, String)]) {
    fs::write(dir.join("mutant.c"), driver).unwrap();
    let build = |name: &str, tee: &str| {
        let objects = objects(user, tee);
        for (mode, objects) in MODES.iter().zip(&objects) {
            let mut cc = Command::new("cc");
            cc.current_dir(dir).arg("mutant.c");
            for (i, object) in objects.iter().enumerate() {
                let file = format!("{name}{mode}{i}.o");
                fs::write(dir.join(&file), object).unwrap();
                cc.arg(file);
            }
            let out = cc.args(["-o", &format!("{name}{mode}")]).output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        objects
    };
    std::thread::scope(|scope| {
        let control = scope.spawn(|| build("control", STD_TEE));
        let workers: Vec<_> = mutants
            .iter()
            .map(|(name, tee)| (name, scope.spawn(|| build(name, tee))))
            .collect();
        let control = control.join().unwrap();
        for (name, objects) in workers {
            for (good, bad) in control.iter().zip(&objects.join().unwrap()) {
                assert!(good != bad, "{name} did not reach the object");
            }
        }
    });
}
const STD_TEE: &str = include_str!("../std/tee.sx");

/// Lane 1: `tee_tdx_get_report` (M140).
mod report {
    use super::machine::snp::{Guest, Stop};
    use super::tee_abi_ref::*;
    use super::{
        Seed, X86, compile, edit, emit, guest, image, killed, lower, lower_mlir, remove, ssa, swap,
        vp,
    };
    use silex_codegen_mlir::boot_image::{Format, Windows, build, build_with_windows};

    /// One variant for each assertion that can kill a report mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// `TDCALL` got an operand below its architectural alignment.
        Misaligned {
            operand: &'static str,
            required: u64,
        },
        /// `TDCALL` got a leaf other than `TDG.MR.REPORT`.
        WrongLeaf { found: u64 },
        /// A failed call left old bytes in the caller's output.
        StaleOutput { offset: usize },
        /// A private staging slot kept its bytes after the return.
        StackResidue { slot: &'static str },
        /// The MLIR emitter lost one part of the same contract.
        Mlir { site: &'static str, found: usize },
    }

    const PROBE: &str = "fn report(let u:cap Unsafe,let d:Slice[u8]@host,inout o:MutSlice[u8]@host)->u64{tee_tdx_get_report(d,inout o)}";
    const TDCALL: u64 = 0xcc01_0f66;

    /// A linked single call whose operands the test supplies.
    struct Probe {
        entry: Guest,
        data: u64,
        out: u64,
    }
    struct Call<'a> {
        data: &'a [u8],
        out_len: usize,
        status: u64,
        fill: u8,
        /// Byte offsets that make the caller's slices unaligned.
        skew: [u64; 2],
    }
    impl Probe {
        fn new(image: &[u8]) -> Self {
            let mut entry = Guest::vp(image, vp(1, 0));
            assert_eq!(entry.run(), Stop::Main);
            let top = entry.r[4];
            // Both slices are below every frame of the call.
            Self {
                data: (top - 5_000) & !15,
                out: (top - 8_000) & !15,
                entry,
            }
        }
        fn enter(&self, c: &Call) -> Guest {
            let mut g = self.entry.clone();
            let [data, out] = self.at(c);
            for (i, &b) in c.data.iter().enumerate() {
                g.store(data + i as u64, 1, b.into());
            }
            for i in 0..1_024 + 48 {
                g.store(out - 8 + i, 1, c.fill.into());
            }
            g.writes.clear();
            g.reads.clear();
            g.report_status = c.status;
            (g.r[7], g.r[6]) = (data, c.data.len() as u64);
            (g.r[2], g.r[1]) = (out, c.out_len as u64);
            g
        }
        fn at(&self, c: &Call) -> [u64; 2] {
            [self.data + c.skew[0], self.out + c.skew[1]]
        }
        /// The bytes from 8 below the output to 40 above a full report.
        fn output(&self, g: &Guest, c: &Call) -> Vec<u8> {
            let out = self.at(c)[1];
            (0..1_024 + 48)
                .map(|i| u8::try_from(g.load(out - 8 + i, 1)).unwrap())
                .collect()
        }
    }
    fn link(ll: &str) -> Vec<u8> {
        let object = vec![("m".into(), compile(ll))];
        build_with_windows(&object, Format::IgvmTdx, 16_384, Windows::default()).unwrap()
    }
    /// The report that the interpreter returns for `data`.
    fn expected_report(data: &[u8]) -> [u8; TDREPORT_SIZE] {
        let mut raw = [0; TDREPORT_SIZE];
        raw[0] = 0x81;
        raw[TDREPORT_OFF_REPORTDATA..][..TD_REPORTDATA_SIZE].copy_from_slice(data);
        for (i, b) in (1..=48).zip(&mut raw[TDREPORT_OFF_MRTD..]) {
            *b = i;
        }
        raw
    }
    /// A status of one class with random operand and detail bits.
    fn status(seed: &mut Seed, class: u64) -> u64 {
        class | seed.below(1 << 32)
    }

    #[test]
    fn seeded_calls() {
        let mut seed = Seed::new();
        let p = Probe::new(&link(&emit(&lower(PROBE)).0));
        for trial in 0..240 {
            let raw: [u8; 256] = seed.bytes();
            let any = [seed.index(256), seed.index(1_057)];
            let dl = if trial % 3 == 0 {
                seed.pick(&[0, 1, 63, 65, 128, any[0]])
            } else {
                64
            };
            let ol = if trial % 4 == 0 {
                seed.pick(&[0, 1, 64, 1_023, 1_025, any[1]])
            } else {
                1_024
            };
            let class = seed.pick(&[
                TDX_SUCCESS,
                TDX_OPERAND_BUSY_CLASS,
                TDX_OPERAND_INVALID_CLASS,
            ]);
            let c = Call {
                data: &raw[..dl],
                out_len: ol,
                status: if class == TDX_SUCCESS {
                    TDX_SUCCESS
                } else {
                    status(&mut seed, class)
                },
                fill: seed.byte() | 1,
                // Most outputs start at an odd address.
                skew: [seed.below(16), seed.below(16) | u64::from(trial % 5 != 0)],
            };
            let label = format!("trial {trial}: {dl} {ol} {:#x} {:?}", c.status, c.skew);
            let mut g = p.enter(&c);
            assert_eq!(g.run(), Stop::Returned, "{label}");
            let valid = dl == TD_REPORTDATA_SIZE && ol == TDREPORT_SIZE;
            assert_eq!(g.reports.len(), usize::from(valid), "{label}");
            assert_eq!(g.r[0], if valid { c.status } else { u64::MAX }, "{label}");
            let mut want = vec![c.fill; 1_024 + 48];
            if ol == TDREPORT_SIZE {
                want[8..1_032].copy_from_slice(&if valid && c.status == TDX_SUCCESS {
                    expected_report(c.data)
                } else {
                    [0; TDREPORT_SIZE]
                });
            }
            assert!(p.output(&g, &c) == want, "{label}");
            let out = p.at(&c)[1];
            let touches = |a: u64, n: usize| a < out + 1_064 && a + n as u64 > out - 8;
            assert!(!g.reads.iter().any(|&(a, n)| touches(a, n)), "{label}");
            if ol != TDREPORT_SIZE {
                assert!(!g.writes.iter().any(|&(a, n, _)| touches(a, n)), "{label}");
            }
            for &(r, d) in &g.reports {
                for (a, n) in [(r, TDREPORT_SIZE), (d, TD_REPORTDATA_SIZE)] {
                    assert!((0..n as u64).all(|i| g.load(a + i, 1) == 0), "{label}");
                }
            }
        }
    }

    /// The guest parses its own report and retries a bounded number of times.
    #[test]
    fn parsed_after_busy_retries() {
        let mut seed = Seed::new();
        for _ in 0..3 {
            let data: [u8; 64] = seed.bytes();
            let list: Vec<_> = data.iter().map(|b| format!("{b}u8")).collect();
            let skew = 2 * seed.index(8) + 1;
            let bytes = image(
                &format!(
                    "import core.tee {{parse_tdx_tdreport}}
fn main(sink root:RootCap){{
 let u=cap_unsafe(root);
 let d=[{}];
 var o=[1u8;1056];
 var s=tee_tdx_get_report(d[..],inout o[{skew}..{}]);
 var n=0u32;
 while (s>>32u64)==0x80000200u64 && n<8u32 {{
  for i in {skew}..{} {{if o[i]!=0u8 {{trap();}}}}
  s=tee_tdx_get_report(d[..],inout o[{skew}..{}]);
  n=n+1u32;
 }}
 if s!=0u64 {{trap();}}
 match parse_tdx_tdreport(o[{skew}..{}]){{
  Option::None=>{{trap();}},
  Option::Some(t)=>{{
   for i in 0..64 {{if t.report_data[i]!=d[i]{{trap();}}}}
   for i in 0..48 {{if t.mrtd[i]!=(i+1usize) as u8 {{trap();}}}}
  }}
 }};
}}",
                    list.join(","),
                    skew + 1_024,
                    skew + 1_024,
                    skew + 1_024,
                    skew + 1_024
                ),
                &["--boot-format=igvm", "--boot-tee=tdx"],
            );
            let retries = 1 + seed.index(4);
            let mut g = Guest::vp(&bytes, vp(1, 0));
            assert_eq!(g.run(), Stop::Main);
            g.report_status = status(&mut seed, TDX_OPERAND_BUSY_CLASS);
            while g.reports.len() < retries {
                assert_eq!(g.step(), None);
            }
            g.report_status = TDX_SUCCESS;
            assert_eq!(g.run(), Stop::Returned);
            assert_eq!(g.reports.len(), retries + 1);
        }
    }

    const SMP: &str = "fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){
 let s=tee_tdx_get_report(input,inout chunk);}
fn main(sink root:RootCap){let u=cap_unsafe(root);let a=[DATA];var b=[93u8;TOTAL];
 let input:Slice[u8]=a[..];let out:MutSlice[u8]=b[..];tee_smp_run(u,input,inout out,worker);}";

    #[test]
    fn smp_workers() {
        let mut seed = Seed::new();
        for n in 2..=4u32 {
            let data: [u8; 64] = seed.bytes();
            let list: Vec<_> = data.iter().map(|b| format!("{b}u8")).collect();
            let src = SMP
                .replace("DATA", &list.join(","))
                .replace("TOTAL", &(1_024 * n).to_string());
            let count = format!("--boot-vcpus={n}");
            let bytes = image(&src, &["--boot-format=igvm", "--boot-tee=tdx", &count]);
            let mut bsp = Guest::vp(&bytes, vp(n, 0));
            assert_eq!(bsp.run(), Stop::Main);
            let state = bsp.claims[0].target;
            for _ in 0..40_000 {
                if bsp.load(state + SMP_STATE_OFF_EPOCH as u64, 8) == 1 {
                    break;
                }
                assert_eq!(bsp.step(), None);
            }
            let out = bsp.load(state + SMP_STATE_OFF_OUT_PTR as u64, 8);
            let mut want = vec![expected_report(&data)];
            // The APs run in a seeded order, and some of them fail.
            let mut order: Vec<_> = (1..n).collect();
            for i in (1..order.len()).rev() {
                order.swap(i, seed.index(i + 1));
            }
            want.resize(n as usize, [0; TDREPORT_SIZE]);
            for i in order {
                let mut ap = Guest::vp(&bytes, vp(n, i));
                if seed.below(3) == 0 {
                    ap.report_status = status(&mut seed, TDX_OPERAND_INVALID_CLASS);
                } else {
                    want[i as usize] = expected_report(&data);
                }
                ap.share_memory(&mut bsp);
                let done = state + SMP_STATE_OFF_DONE_EPOCH as u64 + 8 * u64::from(i);
                for _ in 0..40_000 {
                    if ap.load(done, 8) == 1 {
                        break;
                    }
                    assert_eq!(ap.step(), None);
                }
                assert_eq!((ap.load(done, 8), ap.reports.len()), (1, 1), "vCPU {i}");
                ap.share_memory(&mut bsp);
            }
            assert_eq!(bsp.run(), Stop::Returned);
            assert_eq!(bsp.reports.len(), 1);
            for (i, report) in want.iter().enumerate() {
                for (j, &b) in report.iter().enumerate() {
                    let at = out + (1_024 * i + j) as u64;
                    assert_eq!(bsp.load(at, 1), b.into(), "vCPU {i} byte {j}");
                }
            }
        }
    }

    #[test]
    fn worker_call_chain_limit() {
        use silex_diag::{DiagBag, ErrorCode};
        // The report lowering calls `memset`, which adds a 256-byte reserve.
        const FRAMES: u64 = SMP_AP_STACK_BUDGET - 256;
        let mut seed = Seed::new();
        let args = [
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--emit=obj",
            "--no-cache",
            "--max-stack-bytes=1048576",
        ];
        let source = |outer: usize, inner: usize| {
            let chain = format!(
                "var a=[0u8;{outer}];a[0]=1u8;let s=helper(u,input,inout chunk);}}
fn helper(let u:cap Unsafe,let d:Slice[u8],inout o:MutSlice[u8])->u64{{var a=[0u8;{inner}];a[0]=1u8;tee_tdx_get_report(d,inout o)}}"
            );
            SMP.replace("let s=tee_tdx_get_report(input,inout chunk);}", &chain)
                .replace("DATA", "17u8;64")
                .replace("TOTAL", "2048")
        };
        // Each frame fits alone. Only the sum of the chain can exceed the cap.
        // The buffers of the report lowering and the reserve need over 2,300
        // bytes, so 10,000 bytes of arrays never fit. LLVM can inline `helper`
        // into `worker`, and the budget still adds the call. The accepted
        // chain therefore leaves room for two copies of the inner frame.
        for ok in [true, false] {
            let (outer, inner) = if ok {
                let inner = 100 + seed.index(2_900);
                (6_800 - 2 * inner, inner)
            } else {
                let inner = 1_000 + seed.index(8_000);
                (10_000 - inner, inner)
            };
            let d = guest(&source(outer, inner));
            let text = d.run(&args, X86, (!ok).then_some("E0606_STACK_BUDGET_EXCEEDED"));
            if !ok {
                let cap = SMP_AP_STACK_BUDGET.to_string();
                assert!(
                    text.contains("AP call chain") && text.contains(&cap),
                    "{text}"
                );
            }
        }
        // Measured frames meet the cap exactly, at any split of the chain. The
        // helper reserve of the report lowering is part of the chain.
        let ir = lower(&source(16, 16));
        let name = |source: &str| {
            let f = ir.functions.iter().find(|f| f.source_name == source);
            f.unwrap().name.clone()
        };
        // A measured frame never lowers the estimate, so both parts stay above it.
        for _ in 0..8 {
            let outer = 1_000 + seed.below(FRAMES - 4_000);
            for over in [0, 1] {
                let inner = FRAMES - outer + over;
                let measured = [(name("worker"), outer), (name("helper"), inner)].into();
                let mut d = DiagBag::new();
                let ok =
                    silex_ir::verify_measured_stack_budget(&ir, Some(1 << 20), &measured, &mut d);
                assert_eq!(ok.is_some(), over == 0, "{outer} {inner} {:?}", d.items());
                if over == 1 {
                    let [error] = d.items() else {
                        panic!("{:?}", d.items())
                    };
                    assert_eq!(error.code, ErrorCode::E0606_STACK_BUDGET_EXCEEDED);
                }
            }
        }
    }

    #[test]
    fn boot_formats() {
        let _seed = Seed::new();
        let object = || vec![("m".into(), compile(&emit(&lower(PROBE)).0))];
        build(&object(), Format::IgvmTdx, 16_384).unwrap();
        for format in [Format::Pvh, Format::Multiboot2, Format::IgvmSevSnp] {
            let error = build(&object(), format, 16_384).unwrap_err();
            assert!(
                error.contains("__silex_tdx_report: undefined external symbol"),
                "{error}"
            );
        }
        // The helper hides the call from `main`, and both lengths are invalid.
        let d = guest(&format!(
            "fn main(sink root:RootCap){{let u=cap_unsafe(root);let d=[0u8;1];var o=[0u8;1];let s=report(u,d[..],inout o[..]);}} {PROBE}"
        ));
        for flags in [
            &["--boot-format=pvh"][..],
            &["--boot-format=multiboot2"],
            &["--boot-format=igvm", "--boot-tee=sev-snp"],
        ] {
            let mut args = vec![
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                "--emit=exe",
                "--no-cache",
            ];
            args.extend(flags);
            let text = d.run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
            assert!(text.contains("__silex_tdx_report"), "{text}");
        }
    }

    /// One complete call. The operands are checked before the interpreter sees
    /// the `TDCALL`, because the interpreter panics on an invalid one.
    fn contract(image: &[u8], data: &[u8], status: u64) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        let c = Call {
            data,
            out_len: TDREPORT_SIZE,
            status,
            fill: 0x5d,
            skew: [3, 1],
        };
        let mut g = p.enter(&c);
        if data.len() == TD_REPORTDATA_SIZE {
            while g.load(g.ip, 4) != TDCALL {
                assert_eq!(g.step(), None);
            }
            if g.r[0] != TDCALL_LEAF_MR_REPORT {
                return Err(MutantFail::WrongLeaf { found: g.r[0] });
            }
            for (operand, address, required) in [
                ("TDREPORT", g.r[1], TDREPORT_ALIGN),
                ("REPORTDATA", g.r[2], TD_REPORTDATA_ALIGN),
            ] {
                if address % required != 0 {
                    return Err(MutantFail::Misaligned { operand, required });
                }
            }
        }
        assert_eq!(g.run(), Stop::Returned);
        let valid = data.len() == TD_REPORTDATA_SIZE;
        assert_eq!(g.reports.len(), usize::from(valid));
        assert_eq!(g.r[0], if valid { status } else { u64::MAX });
        let output = &p.output(&g, &c)[8..1_032];
        if valid && status == TDX_SUCCESS {
            assert_eq!(output, expected_report(data));
        } else if let Some(offset) = output.iter().position(|&b| b != 0) {
            return Err(MutantFail::StaleOutput { offset });
        }
        for &(r, d) in &g.reports {
            for (slot, a, n) in [
                ("REPORTDATA", d, TD_REPORTDATA_SIZE),
                ("TDREPORT", r, TDREPORT_SIZE),
            ] {
                if (0..n as u64).any(|i| g.load(a + i, 1) != 0) {
                    return Err(MutantFail::StackResidue { slot });
                }
            }
        }
        Ok(())
    }
    /// Check the same steps in the MLIR along its def-use edges, from the
    /// operands of `TDCALL` back to their constants.
    fn mlir_contract(ml: &str) -> Result<(), MutantFail> {
        let g = ssa::Graph::new(ml);
        let at = g.asm(".byte 0x66, 0x0f, 0x01, 0xcc");
        let [leaf, report, data] = g.ops[at].args[..3] else {
            unreachable!()
        };
        let mask = |address: &str, mask: i64| {
            let and = g.def_by(address, "arith.andi");
            usize::from(and.is_some_and(|op| g.is(op.args[1], mask, "i64")))
        };
        // Count each cleared pointer once, so a repeated store hides nothing.
        let cleared = |align: u8| {
            let align = format!("{{alignment = {align} : i64}}");
            g.ops[at..]
                .iter()
                .filter(|op| op.volatile_store() && op.rest.contains(&align))
                .filter(|op| g.is(op.args[0], 0, "i64"))
                .map(|op| op.args[1])
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        };
        for (site, found, expected) in [
            ("TDREPORT mask", mask(report, -1_024), 1),
            ("REPORTDATA mask", mask(data, -64), 1),
            ("leaf", usize::from(g.is(leaf, 4, "i64")), 1),
            ("failure zero-fill", cleared(1), 256),
            ("stack scrub", cleared(8), 136),
        ] {
            if found != expected {
                return Err(MutantFail::Mlir { site, found });
            }
        }
        Ok(())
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
    /// Run the same MLIR mutant in the interpreter when the MLIR tools exist.
    fn kill_lowered(name: &str, ml: [&str; 2], data: &[u8], status: u64, expected: &MutantFail) {
        if let [Some(good), Some(bad)] = ml.map(lower_mlir) {
            let name = format!("{name}, lowered MLIR");
            kill(&name, [&good, &bad], data, status, expected);
        }
    }
    fn kill(name: &str, ll: [&str; 2], data: &[u8], status: u64, expected: &MutantFail) {
        killed(
            name,
            &link(ll[0]),
            &link(ll[1]),
            |i| contract(i, data, status),
            expected,
        );
    }
    /// The data slot also needs a nonzero byte for the residue check.
    fn report_data(seed: &mut Seed) -> [u8; 64] {
        let mut data: [u8; 64] = seed.bytes();
        data[seed.index(64)] |= 1;
        data
    }

    #[test]
    fn m140_m1_broken_alignment_mask() {
        let mut seed = Seed::new();
        let data = report_data(&mut seed);
        let (ll, ml) = emit(&lower(PROBE));
        for (operand, slot, required) in [("TDREPORT", "r", 1_024), ("REPORTDATA", "d", 64)] {
            let from = format!("{slot}round, -{required}");
            let bad = edit(
                &ll,
                1,
                |l| l.ends_with(&from),
                |l| Some(l.replace(&format!("-{required}"), "-16")),
            );
            let name = format!("M140-M1 {operand} mask");
            let expected = MutantFail::Misaligned { operand, required };
            kill(&name, [&ll, &bad], &data, TDX_SUCCESS, &expected);
            let from = format!("{slot}mask = arith.constant -{required} :");
            let site = if slot == "r" {
                "TDREPORT mask"
            } else {
                "REPORTDATA mask"
            };
            let bad = swap(&ml, &from, &from.replace(&required.to_string(), "16"));
            kill_mlir(&name, &ml, &bad, site, 0);
            kill_lowered(&name, [&ml, &bad], &data, TDX_SUCCESS, &expected);
        }
    }
    #[test]
    fn m140_m2_wrong_leaf() {
        let mut seed = Seed::new();
        let data = report_data(&mut seed);
        let (ll, ml) = emit(&lower(PROBE));
        // Leaves 0 to 3 and 5 to 8 are other TDG functions.
        let found = seed.pick(&[0, 1, 2, 3, 5, 6, 7, 8]);
        let bad = swap(
            &ll,
            "\"(i64 4, i64 %rep",
            &format!("\"(i64 {found}, i64 %rep"),
        );
        let name = "M140-M2 RAX is not 4";
        let expected = MutantFail::WrongLeaf { found };
        kill(name, [&ll, &bad], &data, TDX_SUCCESS, &expected);
        let from = "leaf = arith.constant 4 :";
        let bad = swap(&ml, from, &from.replace('4', &found.to_string()));
        kill_mlir(name, &ml, &bad, "leaf", 0);
        kill_lowered(name, [&ml, &bad], &data, TDX_SUCCESS, &expected);
    }
    #[test]
    fn m140_m3_missing_failure_zero_fill() {
        let mut seed = Seed::new();
        let data = report_data(&mut seed);
        let (ll, ml) = emit(&lower(PROBE));
        let fill = |l: &str, path: &str| l.contains("store volatile") && l.contains(path);
        let busy = status(&mut seed, TDX_OPERAND_BUSY_CLASS);
        let invalid = status(&mut seed, TDX_OPERAND_INVALID_CLASS);
        let one = seed.index(128);
        for (path, data, status) in [
            ("errp", &data[..], busy),
            ("errp", &data, invalid),
            ("badp", &data[..63], TDX_SUCCESS),
        ] {
            // Remove the whole loop, and then only one seeded word.
            for (what, count, offset) in [("all words", 128, 0), ("one word", 1, 8 * one)] {
                let cut = |text: &str, end: &str| {
                    let word = format!("{path}{one}{end}");
                    let what = if count == 1 { &word } else { path };
                    remove(text, count, |l| fill(l, what))
                };
                let name = format!("M140-M3 no zero-fill on {path}, {what}, {status:#x}");
                let expected = MutantFail::StaleOutput { offset };
                kill(&name, [&ll, &cut(&ll, ", ")], data, status, &expected);
                let bad = cut(&ml, " {");
                kill_mlir(&name, &ml, &bad, "failure zero-fill", 256 - count);
                kill_lowered(&name, [&ml, &bad], data, status, &expected);
            }
            // The host slice can be odd, so an aligned store is also wrong.
            let bad = edit(
                &ml,
                128,
                |l| fill(l, path),
                |l| Some(l.replace("alignment = 1", "alignment = 8")),
            );
            let name = format!("M140-M3 aligned zero-fill on {path}");
            kill_mlir(&name, &ml, &bad, "failure zero-fill", 128);
        }
    }
    #[test]
    fn m140_m4_missing_stack_scrub() {
        let mut seed = Seed::new();
        let data = report_data(&mut seed);
        let (ll, ml) = emit(&lower(PROBE));
        for (slot, suffix, count) in [("REPORTDATA", "d", 8), ("TDREPORT", "r", 128)] {
            let scrub = |l: &str| {
                l.contains("store volatile")
                    && !l.contains("errp")
                    && !l.contains("badp")
                    && l.split_whitespace().any(|w| {
                        let name = w.trim_end_matches(',');
                        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
                        name.starts_with("%rep") && stem != name && stem.ends_with(suffix)
                    })
            };
            let name = format!("M140-M4 no scrub of {slot}");
            let expected = MutantFail::StackResidue { slot };
            let bad = remove(&ll, count, scrub);
            kill(&name, [&ll, &bad], &data, TDX_SUCCESS, &expected);
            let bad = remove(&ml, count, scrub);
            kill_mlir(&name, &ml, &bad, "stack scrub", 136 - count);
            kill_lowered(&name, [&ml, &bad], &data, TDX_SUCCESS, &expected);
        }
    }
    /// New value names change nothing. The mutants still die without them.
    #[test]
    fn m140_mlir_contract_ignores_names() {
        let _seed = Seed::new();
        let ml = emit(&lower(PROBE)).1;
        let one = swap(&ml, "rmask = ", "renamed_mask = ");
        let one = swap(&one, "rmask : i64", "renamed_mask : i64");
        assert_eq!(mlir_contract(&one), Ok(()));
        let ml = ssa::rename(&ml);
        assert!(!ml.contains("mask") && !ml.contains("leaf"));
        for (from, to, site) in [
            (
                "constant -1024 : i64",
                "constant -16 : i64",
                "TDREPORT mask",
            ),
            (
                "constant -64 : i64",
                "constant -16 : i64",
                "REPORTDATA mask",
            ),
            ("constant 4 : i64", "constant 5 : i64", "leaf"),
        ] {
            let bad = swap(&ml, from, to);
            kill_mlir(&format!("renamed {site}"), &ml, &bad, site, 0);
            // An unused constant with the right value does not help.
            let decoy = format!("    %decoy = arith.{from}\n  ^trap:");
            let bad = swap(&bad, "  ^trap:", &decoy);
            kill_mlir(&format!("renamed {site}, decoy"), &ml, &bad, site, 0);
        }
        for (align, site, left) in [(1, "failure zero-fill", 255), (8, "stack scrub", 135)] {
            let align = format!("{{alignment = {align} : i64}}");
            let line = ml
                .lines()
                .find(|l| l.contains("llvm.store volatile") && l.contains(&align))
                .unwrap();
            let bad = swap(&ml, line, &line.replace(" volatile", ""));
            kill_mlir(&format!("renamed plain {site}"), &ml, &bad, site, left);
            // The report address is an `i64` value that is not zero.
            let g = ssa::Graph::new(&ml);
            let address = g.ops[g.asm(".byte 0x66, 0x0f, 0x01, 0xcc")].args[1];
            let zero = line.split(['%', ',']).nth(1).unwrap();
            let stored = line.replacen(&format!("%{zero},"), &format!("%{address},"), 1);
            let bad = swap(&ml, line, &stored);
            kill_mlir(&format!("renamed nonzero {site}"), &ml, &bad, site, left);
        }
    }
}

/// Lane 2, transport: `tee_snp_guest_request` (M141).
mod request {
    use super::machine::snp::{GhcbReject, Guest, Stop};
    use super::tee_abi_ref::*;
    use super::{
        PAGE, Seed, compile, edit, emit, killed, lower, lower_mlir, remove, ssa, swap, vp,
    };
    use silex_codegen_mlir::boot_image::{Format, Windows, build, build_with_windows};

    /// One variant for each assertion that can kill a transport mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        Ghcb(GhcbReject),
        /// A GHCB field was not cleared after the exit.
        ScrubMissing {
            offset: u64,
        },
        /// The call was sent with one page as both request and response.
        SamePage {
            offset: u64,
        },
        /// The MLIR emitter lost one part of the same contract.
        Mlir {
            site: &'static str,
            found: usize,
        },
    }

    const PROBE: &str = "fn request(inout dma:MutSlice[u8]@dma_shared,copy a:usize,copy b:usize,inout dst:MutSlice[u64],let u:cap Unsafe)->u64{tee_snp_guest_request(inout dma,a,b,inout dst)}";
    const DEVICE: u64 = 0xfeb0_0000;
    const DMA_PAGES: u64 = 8;
    /// The fields that both scrubs clear.
    const SCRUBBED: [usize; 7] = [
        GHCB_OFF_SHARED_BUFFER,
        GHCB_OFF_VALID_BITMAP,
        GHCB_OFF_VALID_BITMAP + 8,
        GHCB_OFF_SW_EXIT_CODE,
        GHCB_OFF_SW_EXIT_INFO_1,
        GHCB_OFF_SW_EXIT_INFO_2,
        GHCB_OFF_SW_SCRATCH,
    ];

    /// A linked single call whose operands the test supplies.
    pub struct Probe {
        entry: Guest,
        ghcb: u64,
        dma: u64,
        out: u64,
    }
    pub type Reply = ([u8; 4096], u64, u64);
    impl Probe {
        pub fn new(image: &[u8]) -> Self {
            let mut entry = Guest::vp(image, vp(1, 0));
            assert_eq!(entry.run(), Stop::Main);
            Self {
                ghcb: entry.registered.unwrap(),
                dma: entry.r[7],
                out: entry.r[4] - 512,
                entry,
            }
        }
        pub fn control() -> Self {
            Self::new(&link(&emit(&lower(PROBE)).0))
        }
        fn enter(&self, req: u64, resp: u64, out: [u64; 2]) -> Guest {
            let mut g = self.entry.clone();
            g.store(self.out, 8, 111);
            g.store(self.out + 8, 8, 222);
            let args = [self.dma, DMA_PAGES * PAGE, req, resp, out[0], out[1]];
            for (r, v) in [7, 6, 2, 1, 8, 9].into_iter().zip(args) {
                g.r[r] = v;
            }
            g.writes.clear();
            g.reads.clear();
            g.requests.clear();
            g
        }
        /// Send `page` and return the status, both output words and the response.
        pub fn send(
            &self,
            pages: [u64; 2],
            page: &[u8; 4096],
            reply: &Reply,
        ) -> (u64, [u64; 2], [u8; 4096]) {
            let [req, resp] = pages.map(|p| p * PAGE);
            let mut g = self.enter(req, resp, [self.out, 2]);
            put(&mut g, self.dma + req, page);
            g.writes.clear();
            let (expected, reply) = (*page, *reply);
            g.on_request = Some(std::sync::Arc::new(move |sent| {
                assert!(sent == &expected, "the host got other request bytes");
                reply
            }));
            assert_eq!(g.run(), Stop::Returned);
            assert_eq!(
                g.calls,
                [[
                    GHCB_SW_EXITCODE_SNP_GUEST_REQUEST,
                    self.dma + req,
                    self.dma + resp,
                    0,
                    0
                ]]
            );
            assert!(get(&g, self.dma + req) == expected);
            assert_eq!(self.scrubbed(&g), Ok(()));
            // The guest writes only its GHCB, its stack and the two words.
            let window = self.dma..self.dma + DMA_PAGES * PAGE;
            assert!(!g.writes.iter().any(|w| window.contains(&w.0)));
            let words = [self.out, self.out + 8].map(|a| g.load(a, 8));
            (g.r[0], words, get(&g, self.dma + resp))
        }
        fn scrubbed(&self, g: &Guest) -> Result<(), MutantFail> {
            let bitmap = self.ghcb + GHCB_OFF_VALID_BITMAP_BYTE14 as u64;
            let sent = g.writes.iter().position(|w| w.0 == bitmap).unwrap();
            for offset in SCRUBBED {
                let store = (self.ghcb + offset as u64, 8, 0);
                if !g.writes[sent..].contains(&store) {
                    let offset = offset as u64;
                    return Err(MutantFail::ScrubMissing { offset });
                }
                assert_eq!(g.load(store.0, 8), 0);
            }
            Ok(())
        }
    }
    fn put(g: &mut Guest, at: u64, page: &[u8; 4096]) {
        for (i, w) in page.chunks_exact(8).enumerate() {
            g.store(
                at + 8 * i as u64,
                8,
                u64::from_le_bytes(w.try_into().unwrap()),
            );
        }
    }
    fn get(g: &Guest, at: u64) -> [u8; 4096] {
        let mut page = [0; 4096];
        for (i, w) in page.chunks_exact_mut(8).enumerate() {
            w.copy_from_slice(&g.load(at + 8 * i as u64, 8).to_le_bytes());
        }
        page
    }
    fn link(ll: &str) -> Vec<u8> {
        let mut w = Windows::default();
        w.set_dma(DMA_PAGES * PAGE).unwrap();
        let object = vec![("m".into(), compile(ll))];
        build_with_windows(&object, Format::IgvmSevSnp, 16_384, w).unwrap()
    }
    fn two_pages(seed: &mut Seed) -> [u64; 2] {
        let a = seed.below(DMA_PAGES);
        [a, (a + 1 + seed.below(DMA_PAGES - 1)) % DMA_PAGES]
    }

    #[test]
    fn seeded_transport() {
        let mut seed = Seed::new();
        let p = Probe::control();
        for trial in 0..60 {
            let pages = two_pages(&mut seed);
            let (page, response) = (seed.bytes(), seed.bytes());
            let info = [
                seed.pick(&[0, 0xff, u64::MAX]),
                match trial % 4 {
                    0 => 0,
                    1 => SNP_GUEST_VMM_ERR_BUSY,
                    2 => SNP_GUEST_VMM_ERR_INVALID_LEN,
                    _ => seed.next(),
                },
            ];
            let got = p.send(pages, &page, &(response, info[0], info[1]));
            assert!(
                got == (0, info, response),
                "trial {trial} {pages:?} {info:x?}"
            );
        }
        // Offsets that are unaligned, equal or outside the window.
        let size = DMA_PAGES * PAGE;
        for trial in 0..60 {
            let [a, b] = two_pages(&mut seed).map(|p| p * PAGE);
            let bad = match trial % 5 {
                0 => a,
                1 => a + 1 + seed.below(PAGE - 1),
                2 => size + seed.below(1 << 40) * PAGE,
                3 => size - PAGE + 1 + seed.below(PAGE - 1),
                // A negative multiple of the page size wraps the address.
                _ => ((1 + seed.below(1 << 20)) * PAGE).wrapping_neg(),
            };
            let (req, resp) = if trial % 5 == 0 {
                (a, a)
            } else if seed.below(2) == 0 {
                (bad, b)
            } else {
                (b, bad)
            };
            let mut g = p.enter(req, resp, [p.out, 2]);
            assert_eq!(g.run(), Stop::Returned);
            assert_eq!(g.r[0], u64::MAX, "{req:#x} {resp:#x}");
            assert!(g.requests.is_empty());
            assert_eq!([p.out, p.out + 8].map(|a| g.load(a, 8)), [0, 0]);
        }
    }

    #[test]
    fn short_output_touches_nothing() {
        let mut seed = Seed::new();
        let p = Probe::control();
        for len in [0, 1, 1 << 61, (1 << 61) + seed.below(1 << 60)] {
            for _ in 0..8 {
                // Valid and invalid offsets give the same result.
                let [req, resp] = [seed.below(9 * PAGE), seed.below(9) * PAGE];
                let mut g = p.enter(req, resp, [p.out, len]);
                assert_eq!(g.run(), Stop::Returned);
                assert_eq!(g.r[0], u64::MAX);
                assert!(g.requests.is_empty() && g.calls.is_empty());
                let protected = |a: u64, n: usize| {
                    [
                        (g.gs, 16),
                        (p.out, 16),
                        (p.dma, DMA_PAGES * PAGE),
                        (p.ghcb - PAGE, 3 * PAGE),
                    ]
                    .iter()
                    .any(|&(at, size)| a < at + size && a + n as u64 > at)
                };
                assert!(!g.reads.iter().any(|&(a, n)| protected(a, n)), "{len}");
                assert!(!g.writes.iter().any(|&(a, n, _)| protected(a, n)), "{len}");
                assert_eq!([p.out, p.out + 8].map(|a| g.load(a, 8)), [111, 222]);
            }
        }
    }

    #[test]
    fn link_windows() {
        let mut seed = Seed::new();
        let mmio = "let r=mmio_region(0xfeb00000u64,4096u64,ReadWrite,u32);tee_snp_mmio_read_u32(r,0usize,inout dst);";
        let request = compile(&emit(&lower(PROBE)).0);
        let both = PROBE.replace("->u64{", &format!("->u64{{{mmio}"));
        let both = compile(&emit(&lower(&both)).0);
        for n in [1, 2 + u8::try_from(seed.below(62)).unwrap(), 64] {
            for (dma, device) in [(false, false), (false, true), (true, false), (true, true)] {
                for (object, needs_device) in [(&request, false), (&both, true)] {
                    let mut w = Windows::default();
                    w.set_vcpus(n).unwrap();
                    if dma {
                        w.set_dma(2 * PAGE).unwrap();
                    }
                    if device {
                        w.push(DEVICE, PAGE).unwrap();
                    }
                    let object = vec![("m".into(), object.clone())];
                    let result = build_with_windows(&object, Format::IgvmSevSnp, 16_384, w);
                    let label = format!("N={n} dma={dma} mmio={device} both={needs_device}");
                    if dma && (device || !needs_device) {
                        let mut g = Guest::vp(&result.unwrap(), vp(n.into(), 0));
                        assert_eq!(g.run(), Stop::Main, "{label}");
                        continue;
                    }
                    let error = result.unwrap_err();
                    let missing = if dma {
                        "__silex_snp_ghcb"
                    } else {
                        "__silex_snp_guest_req"
                    };
                    assert!(error.contains("undefined external symbol"), "{label}");
                    // Either missing symbol can be first when both are absent.
                    if dma || device || !needs_device {
                        assert!(error.contains(missing), "{label} {error}");
                    }
                }
            }
        }
        for format in [Format::Pvh, Format::Multiboot2, Format::IgvmTdx] {
            let error = build(&[("m".into(), request.clone())], format, 16_384).unwrap_err();
            assert!(
                error.contains("__silex_snp_guest_req: undefined external symbol"),
                "{error}"
            );
        }
    }

    /// Check the same steps in the MLIR along its def-use edges, from the GHCB
    /// address that `VMGEXIT` gets.
    fn mlir_contract(ml: &str) -> Result<(), MutantFail> {
        let g = ssa::Graph::new(ml);
        let exit = g.asm(".byte 0xf3, 0x0f, 0x01, 0xd9");
        let ghcb = g.ops[exit].args[0];
        // The GHCB offset and the value of every volatile store to the page.
        let stores = |ops: &[ssa::Op<'_>]| -> Vec<(usize, String)> {
            ops.iter()
                .filter(|op| op.volatile_store())
                .filter_map(|op| {
                    let (page, offset) = g.field(op.args[1])?;
                    let base = g.def_by(page, "llvm.inttoptr")?.args[0];
                    (base == ghcb).then(|| (offset, op.args[0].to_owned()))
                })
                .collect()
        };
        let (before, after) = (stores(&g.ops[..exit]), stores(&g.ops[exit..]));
        // The value that the host sees in one field.
        let sent = |offset: usize| {
            let last = before.iter().rfind(|s| s.0 == offset);
            last.map_or("", |s| s.1.as_str())
        };
        let bitmap = g.is(sent(GHCB_OFF_VALID_BITMAP_BYTE14), 28, "i8");
        let cleared = SCRUBBED
            .iter()
            .filter(|&&o| after.iter().any(|s| s.0 == o && g.is(&s.1, 0, "i64")))
            .count();
        // The condition of the branch that holds the exit.
        let branch = g.ops[..exit].iter().rfind(|op| op.name == "scf.if");
        let guards = g.conjuncts(branch.unwrap().args[0]);
        let compares = |op: &ssa::Op, predicate: &str| {
            op.name == "arith.cmpi" && op.rest.split(',').next() == Some(predicate)
        };
        let aligned = |address: &str| {
            guards.iter().any(|op| {
                compares(op, "eq")
                    && g.is(op.args[1], 0, "i64")
                    && g.def_by(op.args[0], "arith.andi").is_some_and(|and| {
                        and.args[0] == address && g.is(and.args[1], 4_095, "i64")
                    })
            })
        };
        let pages = [GHCB_OFF_SW_EXIT_INFO_1, GHCB_OFF_SW_EXIT_INFO_2].map(sent);
        let distinct = guards
            .iter()
            .filter(|op| compares(op, "ne"))
            .filter(|op| op.args == pages || op.args == [pages[1], pages[0]])
            .count();
        for (site, found, expected) in [
            ("bitmap", usize::from(bitmap), 1),
            ("scrub", cleared, SCRUBBED.len()),
            ("aligned", pages.iter().filter(|p| aligned(p)).count(), 2),
            ("distinct", distinct, 1),
        ] {
            if found != expected {
                return Err(MutantFail::Mlir { site, found });
            }
        }
        Ok(())
    }
    fn kill_mlir(name: &str, good: &String, bad: &String, site: &'static str, found: usize) {
        let expected = MutantFail::Mlir { site, found };
        killed(
            &format!("{name}, MLIR"),
            good,
            bad,
            |m| mlir_contract(m),
            &expected,
        );
    }

    /// Run the same MLIR mutant in the interpreter when the MLIR tools exist.
    fn kill_lowered(
        name: &str,
        ml: [&str; 2],
        check: impl Fn(&Vec<u8>) -> Result<(), MutantFail>,
        expected: &MutantFail,
    ) {
        if let [Some(good), Some(bad)] = ml.map(lower_mlir) {
            let name = format!("{name}, lowered MLIR");
            killed(&name, &link(&good), &link(&bad), check, expected);
        }
    }

    /// Two different pages with an accepted request.
    fn transaction(image: &[u8]) -> Result<(), MutantFail> {
        let p = Probe::new(image);
        let mut g = p.enter(0, PAGE, [p.out, 2]);
        g.response = [0, SNP_GUEST_VMM_ERR_BUSY, 0];
        assert_eq!(g.try_run().map_err(MutantFail::Ghcb)?, Stop::Returned);
        assert_eq!(g.r[0], 0);
        assert_eq!(
            [p.out, p.out + 8].map(|a| g.load(a, 8)),
            [0, SNP_GUEST_VMM_ERR_BUSY]
        );
        p.scrubbed(&g)
    }
    #[test]
    fn m141_m1_wrong_valid_bitmap() {
        let mut seed = Seed::new();
        let (ll, ml) = emit(&lower(PROBE));
        // The MMIO value also marks SW_SCRATCH. The others drop one field.
        let wrong = seed.pick(&[0x0c, 0x14, 0x18]);
        for byte in [u64::from(GHCB_VALID_BITMAP_MMIO_BYTE14), wrong] {
            let name = format!("M141-M1 VALID_BITMAP {byte:#x}");
            let expected = MutantFail::Ghcb(GhcbReject::ValidBitmap {
                found: byte << 48,
                expected: GHCB_VALID_BITMAP_SNP_GUEST_REQUEST_QWORD_3F8,
            });
            killed(
                &name,
                &link(&ll),
                &link(&swap(
                    &ll,
                    "store volatile i8 28,",
                    &format!("store volatile i8 {byte},"),
                )),
                |i| transaction(i),
                &expected,
            );
            let from = "arith.constant 28 : i8";
            let bad = swap(&ml, from, &from.replace("28", &byte.to_string()));
            kill_mlir(&name, &ml, &bad, "bitmap", 0);
            kill_lowered(&name, [&ml, &bad], |i| transaction(i), &expected);
        }
    }
    #[test]
    fn m141_m2_missing_ghcb_scrub() {
        let _seed = Seed::new();
        let (ll, ml) = emit(&lower(PROBE));
        let good = link(&ll);
        // Keep the scrub before the exit. Remove one or all stores after it.
        let cut = |text: &str, offset: Option<usize>| {
            let at = text.find(".byte 0xf3, 0x0f, 0x01, 0xd9").unwrap();
            let (before, after) = text.split_at(text[..at].rfind('\n').unwrap() + 1);
            let count = if offset.is_some() { 1 } else { SCRUBBED.len() };
            let after = remove(after, count, |l| {
                l.contains("store volatile")
                    && SCRUBBED
                        .iter()
                        .filter(|&&o| offset.is_none_or(|only| only == o))
                        .any(|o| {
                            l.split([' ', ','])
                                .any(|w| w.starts_with("%req") && w.ends_with(&format!("p{o}")))
                        })
            });
            format!("{before}{after}")
        };
        let mut cases = vec![(None, SCRUBBED[0])];
        cases.extend(SCRUBBED.map(|o| (Some(o), o)));
        for (removed, offset) in cases {
            let name = format!("M141-M2 no scrub of {removed:x?}");
            let expected = MutantFail::ScrubMissing {
                offset: offset as u64,
            };
            killed(
                &name,
                &good,
                &link(&cut(&ll, removed)),
                |i| transaction(i),
                &expected,
            );
            let left = removed.map_or(0, |_| SCRUBBED.len() - 1);
            let bad = cut(&ml, removed);
            kill_mlir(&name, &ml, &bad, "scrub", left);
            kill_lowered(&name, [&ml, &bad], |i| transaction(i), &expected);
        }
    }
    #[test]
    fn m141_m3_same_request_and_response_page() {
        let mut seed = Seed::new();
        let offset = seed.below(DMA_PAGES) * PAGE;
        let (ll, ml) = emit(&lower(PROBE));
        // Stop at the last store before the exit. The interpreter panics on
        // equal pages, and this gate accepts only typed failures.
        let distinct = |image: &Vec<u8>| {
            assert_eq!(transaction(image), Ok(()));
            let p = Probe::new(image);
            let mut g = p.enter(offset, offset, [p.out, 2]);
            let bitmap = p.ghcb + GHCB_OFF_VALID_BITMAP_BYTE14 as u64;
            loop {
                let stop = g.step();
                if g.writes.last().is_some_and(|w| w.0 == bitmap) {
                    let field = |off: usize| g.load(p.ghcb + off as u64, 8) - p.dma;
                    assert_eq!(field(GHCB_OFF_SW_EXIT_INFO_2), offset);
                    return Err(MutantFail::SamePage {
                        offset: field(GHCB_OFF_SW_EXIT_INFO_1),
                    });
                }
                if let Some(stop) = stop {
                    assert_eq!((stop, g.r[0]), (Stop::Returned, u64::MAX));
                    assert!(g.requests.is_empty());
                    assert_eq!([p.out, p.out + 8].map(|a| g.load(a, 8)), [0, 0]);
                    return Ok(());
                }
            }
        };
        let name = "M141-M3 no check for distinct pages";
        let expected = MutantFail::SamePage { offset };
        let bad = edit(
            &ll,
            1,
            |l| l.contains("distinct = icmp ne"),
            |l| {
                Some(format!(
                    "{} = icmp eq i64 0, 0",
                    l.split_once(" = ").unwrap().0
                ))
            },
        );
        killed(name, &link(&ll), &link(&bad), distinct, &expected);
        let bad = swap(
            &ml,
            "distinct = arith.cmpi ne,",
            // `transaction` sends the lower page as the request, so `ule`
            // keeps it valid and only stops refusing equal pages.
            "distinct = arith.cmpi ule,",
        );
        kill_mlir(name, &ml, &bad, "distinct", 0);
        kill_lowered(name, [&ml, &bad], distinct, &expected);
    }
    /// New value names change nothing. The mutants still die without them.
    #[test]
    fn m141_mlir_contract_ignores_names() {
        let _seed = Seed::new();
        let ml = emit(&lower(PROBE)).1;
        let one = swap(&ml, "v1022 = ", "renamed_bm = ");
        let one = swap(&one, "v1022, ", "renamed_bm, ");
        assert_eq!(mlir_contract(&one), Ok(()));
        let ml = ssa::rename(&ml);
        assert!(!ml.contains("v1022") && !ml.contains("distinct"));
        let from = "constant 28 : i8";
        let bad = swap(&ml, from, "constant 60 : i8");
        kill_mlir("renamed bitmap", &ml, &bad, "bitmap", 0);
        // An unused constant with the right value does not help.
        let decoy = format!("    %decoy = arith.{from}\n  ^trap:");
        let bad = swap(&bad, "  ^trap:", &decoy);
        kill_mlir("renamed bitmap, decoy", &ml, &bad, "bitmap", 0);

        // Find the page comparison by its operands.
        let g = ssa::Graph::new(&ml);
        let mut compares = g.ops.iter().filter(|op| {
            let page = |v: &&str| g.def_by(v, "arith.addi").is_some();
            op.name == "arith.cmpi" && op.rest.starts_with("ne,") && op.args.iter().all(page)
        });
        let compare = compares.next().unwrap().rest;
        assert!(compares.next().is_none());
        for predicate in ["eq", "ule", "uge"] {
            let bad = swap(&ml, compare, &compare.replacen("ne", predicate, 1));
            let name = format!("renamed distinct, {predicate}");
            kill_mlir(&name, &ml, &bad, "distinct", 0);
        }

        let exit = ml.find(".byte 0xf3, 0x0f, 0x01, 0xd9").unwrap();
        let (before, after) = ml.split_at(exit);
        let plain = after.replacen("llvm.store volatile", "llvm.store", 1);
        let bad = format!("{before}{plain}");
        kill_mlir("renamed plain scrub", &ml, &bad, "scrub", 6);
        // Store the GHCB address, which is an `i64` value that is not zero.
        let ghcb = g.ops[g.asm(".byte 0xf3, 0x0f, 0x01, 0xd9")].args[0];
        let line = after
            .lines()
            .find(|l| l.contains("store volatile"))
            .unwrap();
        let zero = line.split(['%', ',']).nth(1).unwrap();
        let stored = line.replacen(&format!("%{zero},"), &format!("%{ghcb},"), 1);
        let bad = format!("{before}{}", after.replacen(line, &stored, 1));
        kill_mlir("renamed nonzero scrub", &ml, &bad, "scrub", 6);
    }
}

/// Lane 2, messages: the linear `SnpGuestChannel` (M141).
mod channel {
    use super::request::Probe;
    use super::tee_abi_ref::*;
    use super::{MODES, STD_TEE, Seed, build_mutants, killed, swap, wasi};
    use std::{fs, io::Write, process::Command, process::Stdio};

    /// One variant for each assertion that can kill a channel mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// A request used a sequence number that belongs to a response.
        EvenRequest { mode: &'static str, seqno: u64 },
        /// A response with a request sequence number was accepted.
        OddResponse { mode: &'static str, seqno: u64 },
        /// OpenSSL refused the tag of a request with the right ciphertext.
        RequestTag { mode: &'static str },
        /// A valid OpenSSL response was refused.
        ResponseRefused { mode: &'static str },
        /// An authentic report for another request was accepted.
        Unbound {
            mode: &'static str,
            field: &'static str,
        },
    }

    const INIT: u8 = 0;
    const SEAL: u8 = 1;
    const OPEN: u8 = 2;
    const TRANSPORT: u8 = 3;
    const RETIRE: u8 = 4;
    /// Each operation and each result is 8 bytes and one page.
    const RECORD: usize = 8 + SNP_GUEST_MSG_PAGE_SIZE;
    const MAX_RECORDS: usize = 64;
    /// The fill value of the report buffer, which is longer than a report.
    const FILL: u8 = 88;
    const REPORT_BUFFER: usize = 1_200;

    // The request page lives across operations, as in a guest. Every result
    // holds the return value, three state flags and the page that changed.
    const PROGRAM: &str = r#"module m
import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_retire,snp_channel_drop,snp_channel_has_pending,snp_channel_is_retired,snp_channel_seal_report_request,snp_channel_open_report_response}
import std.crypto.hash {ct_is_zero_enclave}
fn word(let s:Slice[u8])->usize{(s[0] as usize)+(s[1] as usize)*256usize}
fn step(inout ch:SnpGuestChannel@enclave,inout page:MutSlice[u8],let all:Slice[u8],copy p:usize,inout out:MutSlice[u8],let d:cap Declassify){
 let s=all[p..p+4104usize];
 let op=s[0];
 let n=word(s[2..4]);
 let m=word(s[4..6]);
 var ok=false;
 if op==0u8{
  var key:[u8;40]@enclave=[0u8;40];
  for i in 0..40{key[i]=s[8+i];}
  ok=snp_channel_init(inout ch,inout key[..n],s[1],from_le_bytes_u32([s[4],s[5],s[6],s[7]]),d);
  if ct_is_zero_enclave(key[..n],d){out[p+3usize]=1u8;}
 }
 if op==1u8{
  ok=snp_channel_seal_report_request(inout ch,s[8..8usize+n],s[1] as u32,inout page[..m],d);
  for i in 0..4096{out[p+8usize+i]=page[i];}
 }
 if op==2u8{
  var report=[88u8;1200];
  ok=snp_channel_open_report_response(inout ch,s[8..8usize+n],inout report[..m],d);
  for i in 0..1200{out[p+8usize+i]=report[i];}
 }
 if op==3u8{
  // The documented caller policy. Only BUSY keeps the request alive.
  let info=from_le_bytes_u64([s[8],s[9],s[10],s[11],s[12],s[13],s[14],s[15]]);
  if info!=0u64 && info!=(2u64<<32u64){snp_channel_retire(inout ch);}
 }
 if op==4u8{snp_channel_retire(inout ch);}
 if ok{out[p]=1u8;}
 if snp_channel_has_pending(ch,d){out[p+1usize]=1u8;}
 if snp_channel_is_retired(ch,d){out[p+2usize]=1u8;}
}
export "C" fn probe(let d:cap Declassify,let s:Slice[u8],inout out:MutSlice[u8])->u32{
 var ch:SnpGuestChannel@enclave=snp_channel();
 var page=[99u8;4096];
 var p=0usize;
 while p<s.len{
  step(inout ch,inout page[..],s,p,inout out,d);
  p=p+4104usize;
 }
 snp_channel_drop(sink ch);
 7u32
}"#;
    const DRIVER: &str = r"
#include <stdint.h>
#include <stdio.h>
extern uint32_t probe(const uint8_t*,size_t,uint8_t*,size_t);
int main(void){
 static uint8_t in[64*4104+1],out[64*4104];
 size_t n=fread(in,1,sizeof in,stdin);
 if(n>sizeof out || n%4104)return 3;
 if(probe(in,n,out,n)!=7)return 4;
 return fwrite(out,1,n,stdout)==n?0:5;
}";
    // OpenSSL runs only in this fixture process. It takes the AAD, the nonce
    // and the length from the page, so it does not share code with `std.tee`.
    const GCM: &str = r"
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#if OPENSSL_VERSION_MAJOR < 3
#error OpenSSL 3 required
#endif
#define NEED(x) do{if(!(x))return 3;}while(0)
int main(int argc,char **argv){
 unsigned char key[32],iv[12]={0},page[4096],buf[1216];
 int enc=argc==2,n=0,end=0;
 NEED(fread(key,1,32,stdin)==32 && fread(page,1,4096,stdin)==4096);
 memcpy(iv,page+32,8);
 int len=page[54]+256*page[55];
 NEED(len==96 || len==1216);
 EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
 NEED(ctx && EVP_CipherInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,iv,enc));
 NEED(EVP_CipherUpdate(ctx,NULL,&n,page+48,48));
 NEED(EVP_CipherUpdate(ctx,buf,&n,page+96,len) && n==len);
 if(!enc)NEED(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,16,page));
 if(EVP_CipherFinal_ex(ctx,buf+n,&end)!=1)return enc?3:1;
 if(enc)NEED(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_GET_TAG,16,page));
 EVP_CIPHER_CTX_free(ctx);
 memcpy(page+96,buf,len);
 return fwrite(page,1,4096,stdout)==4096?0:3;
}";

    type Page = [u8; SNP_GUEST_MSG_PAGE_SIZE];
    fn pipe(mut cmd: Command, input: &[u8]) -> (Option<i32>, Vec<u8>) {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        (out.status.code(), out.stdout)
    }
    struct Lane(wasi::Temp);
    impl Lane {
        fn new() -> Self {
            let d = wasi::temp();
            fs::write(d.0.join("gcm.c"), GCM).unwrap();
            let mut cc = Command::new("cc");
            cc.current_dir(&d.0);
            if cfg!(target_os = "macos") {
                cc.args([
                    "-I/opt/homebrew/opt/openssl@3/include",
                    "-L/opt/homebrew/opt/openssl@3/lib",
                ]);
            }
            let status = cc.args(["gcm.c", "-lcrypto", "-o", "gcm"]).status();
            assert!(status.unwrap().success());
            Self(d)
        }
        /// Build the probe with the command-line compiler on both backends.
        fn probes(&self) {
            let d = &self.0;
            d.grant("\"Declassify\"");
            fs::write(d.0.join("m.sx"), PROGRAM).unwrap();
            fs::write(d.0.join("driver.c"), DRIVER).unwrap();
            for mode in MODES {
                let args = ["build", "m.sx", mode, "--emit=obj", "--no-cache"];
                d.run(&args, "", None);
                let status = Command::new("cc")
                    .current_dir(&d.0)
                    .args(["driver.c", "m.o", "-o", &format!("probe{mode}")])
                    .status();
                assert!(status.unwrap().success());
            }
        }
        fn seal(&self, key: &[u8; 32], page: &Page) -> Page {
            let mut cmd = Command::new(self.0.0.join("gcm"));
            cmd.arg("seal");
            let (code, out) = pipe(cmd, &[&key[..], page].concat());
            assert_eq!(code, Some(0));
            out.try_into().unwrap()
        }
        /// `None` means that OpenSSL refused the tag.
        fn open(&self, key: &[u8; 32], page: &Page) -> Option<Page> {
            let cmd = Command::new(self.0.0.join("gcm"));
            match pipe(cmd, &[&key[..], page].concat()) {
                (Some(0), out) => Some(out.try_into().unwrap()),
                (Some(1), _) => None,
                other => panic!("{:?}", other.0),
            }
        }
        fn run(&self, probe: &str, script: &[u8]) -> Vec<Outcome> {
            assert!(script.len() <= MAX_RECORDS * RECORD);
            let (code, out) = pipe(Command::new(self.0.0.join(probe)), script);
            assert_eq!((code, out.len()), (Some(0), script.len()), "{probe}");
            let outcome = |r: &[u8]| Outcome {
                ok: r[0] == 1,
                flags: [r[1] == 1, r[2] == 1, r[3] == 1],
                page: r[8..].try_into().unwrap(),
            };
            out.chunks_exact(RECORD).map(outcome).collect()
        }
    }
    #[derive(Clone, PartialEq)]
    struct Outcome {
        ok: bool,
        /// `snp_channel_has_pending`, `snp_channel_is_retired`, and whether the
        /// supplied key is zero.
        flags: [bool; 3],
        page: Page,
    }

    fn record(op: u8, a: u8, n: usize, m: u32, body: &[u8]) -> Vec<u8> {
        let mut r = vec![0; RECORD];
        (r[0], r[1]) = (op, a);
        r[2..4].copy_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
        r[4..8].copy_from_slice(&m.to_le_bytes());
        r[8..8 + body.len()].copy_from_slice(body);
        r
    }
    fn init(key: &[u8; 32], id: u8, max: u32) -> Vec<u8> {
        record(INIT, id, 32, max, key)
    }
    fn seal(data: &[u8], vmpl: u8) -> Vec<u8> {
        record(SEAL, vmpl, data.len(), 4_096, data)
    }
    fn open(page: &[u8], report: u32) -> Vec<u8> {
        record(OPEN, 0, page.len(), report, page)
    }
    /// The header of one message, transcribed from the ABI reference.
    fn message(id: u8, seqno: u64, kind: u8, payload: &[u8]) -> Page {
        let mut p = [0; SNP_GUEST_MSG_PAGE_SIZE];
        p[SNP_GUEST_MSG_OFF_SEQNO..][..8].copy_from_slice(&seqno.to_le_bytes());
        let size = u16::try_from(payload.len()).unwrap().to_le_bytes();
        p[SNP_GUEST_MSG_OFF_ALGO..][..8].copy_from_slice(&[
            SNP_AEAD_AES_256_GCM,
            SNP_MSG_HDR_VER,
            u8::try_from(SNP_GUEST_MSG_HDR_SIZE).unwrap(),
            0,
            kind,
            SNP_MSG_REPORT_VER,
            size[0],
            size[1],
        ]);
        p[SNP_GUEST_MSG_OFF_ALGO + 12] = id;
        p[SNP_GUEST_MSG_HDR_SIZE..][..payload.len()].copy_from_slice(payload);
        p
    }
    fn request(id: u8, seqno: u64, data: &[u8; 64], vmpl: u8) -> Page {
        let mut plain = [0; SNP_MSG_REPORT_REQ_SIZE];
        plain[..64].copy_from_slice(data);
        plain[64] = vmpl;
        plain[SNP_MSG_REPORT_REQ_OFF_KEY_SEL..][..4]
            .copy_from_slice(&SNP_KEY_SEL_VCEK.to_le_bytes());
        message(id, seqno, SNP_MSG_REPORT_REQ, &plain)
    }
    /// The channel does not parse the report, so the other bytes are random.
    fn response(seed: &mut Seed, id: u8, seqno: u64, data: &[u8; 64], vmpl: u8) -> Page {
        let mut plain: [u8; SNP_MSG_REPORT_RSP_SIZE] = seed.bytes();
        plain[..SNP_MSG_REPORT_RSP_HDR_SIZE].fill(0);
        let size = u32::try_from(SNP_ATTESTATION_REPORT_SIZE).unwrap();
        plain[4..8].copy_from_slice(&size.to_le_bytes());
        let report = &mut plain[SNP_MSG_REPORT_RSP_HDR_SIZE..];
        report[SNP_REPORT_OFF_FLAGS] &= !SNP_REPORT_FLAGS_SIGNING_KEY_MASK;
        report[SNP_REPORT_OFF_VMPL..][..4].copy_from_slice(&u32::from(vmpl).to_le_bytes());
        report[SNP_REPORT_OFF_REPORT_DATA..][..64].copy_from_slice(data);
        message(id, seqno, SNP_MSG_REPORT_RSP, &plain)
    }
    fn report_of(plain: &Page) -> &[u8] {
        let start = SNP_GUEST_MSG_HDR_SIZE + SNP_MSG_REPORT_RSP_HDR_SIZE;
        &plain[start..start + SNP_ATTESTATION_REPORT_SIZE]
    }

    /// A model of the channel that predicts every result of a script.
    struct Model<'a> {
        lane: &'a Lane,
        key: [u8; 32],
        id: u8,
        max: u32,
        /// 0 uninitialized, 1 ready, 2 pending, 3 retired, as in `std.tee`.
        state: u8,
        next: u64,
        sent: ([u8; 64], u8),
        page: Page,
        script: Vec<u8>,
        expected: Vec<Outcome>,
        trace: Vec<String>,
    }
    impl<'a> Model<'a> {
        fn new(lane: &'a Lane, seed: &mut Seed, max: u32) -> Self {
            Self {
                lane,
                key: seed.bytes(),
                id: seed.byte() % 4,
                max,
                state: 0,
                next: 1,
                sent: ([0; 64], 0),
                page: [99; SNP_GUEST_MSG_PAGE_SIZE],
                script: vec![],
                expected: vec![],
                trace: vec![],
            }
        }
        fn push(&mut self, what: &str, record: Vec<u8>, ok: bool, page: &Page) {
            self.trace.push(format!("{what} -> {}", self.state));
            self.expected.push(Outcome {
                ok,
                flags: [self.state == 2, self.state == 3, record[0] == INIT],
                page: *page,
            });
            self.script.extend(record);
        }
        fn init(&mut self) {
            self.state = 1;
            let record = init(&self.key, self.id, self.max);
            self.push("init", record, true, &[0; 4_096]);
        }
        /// Every bad key, bad argument and used channel wipes the key.
        fn bad_init(&mut self, seed: &mut Seed) {
            let (mut id, mut len, mut max) = (self.id, 32, self.max);
            if self.state == 0 {
                self.state = 3;
                match seed.below(4) {
                    0 => id = 4 + seed.byte() % 252,
                    1 => len = seed.pick(&[0, 1, 31, 33, 40]),
                    2 => max = 0,
                    _ => max = SNP_CHANNEL_MAX_REQUESTS + 1 + u32::from(seed.byte()),
                }
            }
            let key: [u8; 40] = seed.bytes();
            let record = record(INIT, id, len, max, &key);
            self.push("bad init", record, false, &[0; 4_096]);
        }
        fn seal(&mut self, seed: &mut Seed) {
            let (data, vmpl) = (seed.bytes(), seed.byte() % 4);
            let ok = self.state == 1 && self.next < 2 * u64::from(self.max);
            if ok {
                let plain = request(self.id, self.next, &data, vmpl);
                self.page = self.lane.seal(&self.key, &plain);
                self.sent = (data, vmpl);
                self.next += 2;
                self.state = 2;
            } else if self.state != 2 {
                self.page = [0; 4_096];
                if self.state == 1 {
                    self.state = 3;
                }
            }
            let page = self.page;
            self.push("seal", seal(&data, vmpl), ok, &page);
        }
        /// A bad argument does not consume a sequence number.
        fn bad_seal(&mut self, seed: &mut Seed) {
            assert_eq!(self.state, 1);
            let data: [u8; 65] = seed.bytes();
            let mut record = seal(&data[..64], 0);
            let mut size = 4_096u32;
            match seed.below(3) {
                0 => record = seal(&data[..seed.pick(&[0, 63, 65])], 0),
                1 => record[1] = 4 + seed.byte() % 252,
                _ => {
                    size = seed.pick(&[0, 1, 4_095]);
                    record[4..8].copy_from_slice(&size.to_le_bytes());
                }
            }
            if size == 4_096 {
                self.page = [0; 4_096];
            }
            let page = self.page;
            self.push("bad seal", record, false, &page);
        }
        fn reply(&self, seed: &mut Seed) -> Page {
            response(seed, self.id, self.next - 1, &self.sent.0, self.sent.1)
        }
        fn open(&mut self, plain: &Page) {
            assert_eq!(self.state, 2);
            self.state = 1;
            let mut report = [0; 4_096];
            report[..REPORT_BUFFER].fill(FILL);
            report[..SNP_ATTESTATION_REPORT_SIZE].copy_from_slice(report_of(plain));
            let sealed = self.lane.seal(&self.key, plain);
            self.push("open", open(&sealed, 1_184), true, &report);
        }
        /// Every failure retires the channel. Only a full report is cleared.
        fn bad_open(&mut self, what: &str, page: &[u8], len: u32) {
            self.state = 3;
            let mut report = [0; 4_096];
            report[..REPORT_BUFFER].fill(FILL);
            if len as usize == SNP_ATTESTATION_REPORT_SIZE {
                report[..SNP_ATTESTATION_REPORT_SIZE].fill(0);
            }
            self.push(what, open(page, len), false, &report);
        }
        fn transport(&mut self, info: u64) {
            if info != 0 && info != SNP_GUEST_VMM_ERR_BUSY {
                self.state = 3;
            }
            let record = record(TRANSPORT, 0, 0, 0, &info.to_le_bytes());
            self.push(&format!("transport {info:#x}"), record, false, &[0; 4_096]);
        }
        fn retire(&mut self) {
            self.state = 3;
            self.push("retire", record(RETIRE, 0, 0, 0, &[]), false, &[0; 4_096]);
        }
        /// One request and one response, with duplicates and BUSY replies.
        fn round(&mut self, seed: &mut Seed) {
            if seed.below(3) == 0 {
                self.bad_seal(seed);
            }
            self.seal(seed);
            for _ in 0..seed.below(3) {
                self.transport(SNP_GUEST_VMM_ERR_BUSY);
                // This leaves the page and the sequence number alone.
                self.seal(seed);
            }
            self.transport(0);
            let reply = self.reply(seed);
            self.open(&reply);
        }
        fn check(&self) {
            for mode in MODES {
                let got = self.lane.run(&format!("probe{mode}"), &self.script);
                for (i, (got, want)) in got.iter().zip(&self.expected).enumerate() {
                    let label = format!("{mode} step {i} of {:#?}", self.trace);
                    assert_eq!((got.ok, got.flags), (want.ok, want.flags), "{label}");
                    assert!(got.page == want.page, "page: {label}");
                }
                assert_eq!(got.len(), self.expected.len());
            }
        }
    }

    /// The events that end a channel. Each one runs for every seed.
    const ENDINGS: [&str; 13] = [
        "bad init",
        "open before init",
        "open while ready",
        "INVALID_LEN",
        "other transport error",
        "replay",
        "exhausted counter",
        "short report",
        "short page",
        "changed wire byte",
        "changed plaintext",
        "stale sequence number",
        "retire",
    ];
    fn end(m: &mut Model, seed: &mut Seed, ending: &str) {
        if !matches!(ending, "bad init" | "open before init") {
            m.init();
            for _ in 0..seed.below(3) {
                m.round(seed);
            }
        }
        match ending {
            "bad init" => return m.bad_init(seed),
            "open before init" => {
                m.seal(seed);
                return m.bad_open(ending, &seed.bytes::<4_096>(), 1_184);
            }
            "open while ready" => return m.bad_open(ending, &seed.bytes::<4_096>(), 1_184),
            "exhausted counter" => {
                while m.next < 2 * u64::from(m.max) {
                    m.round(seed);
                }
                assert_eq!(m.state, 1);
                return m.seal(seed);
            }
            _ => m.seal(seed),
        }
        let plain = m.reply(seed);
        let sealed = m.lane.seal(&m.key, &plain);
        match ending {
            "INVALID_LEN" => m.transport(SNP_GUEST_VMM_ERR_INVALID_LEN),
            "other transport error" => m.transport((3 + seed.below(1 << 20)) << 32 | seed.below(9)),
            "replay" => {
                m.open(&plain);
                m.bad_open(ending, &sealed, 1_184);
            }
            "short report" => {
                let any = u32::try_from(seed.below(1_183)).unwrap();
                m.bad_open(ending, &sealed, seed.pick(&[0, 1, 1_183, 1_185, any]));
            }
            "short page" => {
                let len = seed.pick(&[0, 96, 1_312, 4_095]);
                m.bad_open(ending, &sealed[..len], 1_184);
            }
            "changed wire byte" => {
                // The header or the ciphertext. The rest of the page is unused.
                let at = if seed.below(2) == 0 {
                    seed.index(96)
                } else {
                    seed.index(1_312)
                };
                let mut bad = sealed;
                bad[at] ^= 1 << seed.below(8);
                m.bad_open(&format!("{ending} {at}"), &bad, 1_184);
            }
            "changed plaintext" => {
                // Header fields, status, size, reserved bytes, VMPL and data.
                let field = seed.pick(&[
                    (48, 6),
                    (56, 40),
                    (96, 4),
                    (100, 4),
                    (104, 24),
                    (176, 4),
                    (208, 64),
                ]);
                let at = field.0 + seed.index(field.1);
                let mut bad = plain;
                bad[at] ^= 1 << seed.below(8);
                m.bad_open(&format!("{ending} {at}"), &m.lane.seal(&m.key, &bad), 1_184);
            }
            "stale sequence number" => {
                let wrong = seed.pick(&[m.next - 2, m.next, m.next + 1, m.next.wrapping_sub(3)]);
                let bad = response(seed, m.id, wrong, &m.sent.0, m.sent.1);
                m.bad_open(
                    &format!("{ending} {wrong}"),
                    &m.lane.seal(&m.key, &bad),
                    1_184,
                );
            }
            "retire" => m.retire(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn seeded_sequences() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        lane.probes();
        for ending in ENDINGS {
            for _ in 0..2 {
                // Two requests is the smallest limit with an odd/even advance.
                let max = 2 + u32::try_from(seed.below(2)).unwrap();
                let max = if ending == "exhausted counter" {
                    2
                } else {
                    max + 2
                };
                let mut m = Model::new(&lane, &mut seed, max);
                end(&mut m, &mut seed, ending);
                assert_eq!(m.state, 3, "{ending}");
                // Nothing revives a retired channel.
                m.seal(&mut seed);
                m.bad_init(&mut seed);
                m.bad_open("dead open", &seed.bytes::<4_096>(), 1_184);
                m.seal(&mut seed);
                m.check();
            }
        }
    }

    /// Carry one sealed page through the interpreted transport and back.
    #[test]
    fn busy_retry_through_transport() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        lane.probes();
        let transport = Probe::control();
        for info in [SNP_GUEST_VMM_ERR_BUSY, SNP_GUEST_VMM_ERR_INVALID_LEN] {
            let mut m = Model::new(&lane, &mut seed, 2);
            m.init();
            m.seal(&mut seed);
            let page = m.page;
            // OpenSSL reads KEY_SEL = 1 (VCEK) in the page that the guest made.
            for mode in MODES {
                let made = &lane.run(&format!("probe{mode}"), &m.script)[1].page;
                let plain = lane.open(&m.key, made).unwrap();
                let at = SNP_GUEST_MSG_HDR_SIZE + SNP_MSG_REPORT_REQ_OFF_KEY_SEL;
                assert_eq!(plain[at..at + 4], SNP_KEY_SEL_VCEK.to_le_bytes());
                assert!(made == &page);
            }
            let pages = [seed.below(4), 4 + seed.below(4)];
            let (status, words, _) = transport.send(pages, &page, &([0; 4_096], 0, info));
            assert_eq!((status, words), (0, [0, info]));
            m.transport(words[1]);
            m.seal(&mut seed);
            if info == SNP_GUEST_VMM_ERR_BUSY {
                assert!(m.page == page && m.state == 2);
                let plain = m.reply(&mut seed);
                let sealed = lane.seal(&m.key, &plain);
                let (status, words, reply) = transport.send(pages, &page, &(sealed, 0, 0));
                assert_eq!((status, words), (0, [0, 0]));
                assert!(reply == sealed);
                m.transport(words[1]);
                m.open(&plain);
                m.seal(&mut seed);
                assert_eq!(m.state, 2);
            } else {
                assert!(m.page == [0; 4_096] && m.state == 3);
            }
            m.check();
        }
    }

    #[test]
    fn m141_channel_mutants() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        let start = "ch.next_seqno[0] = 1u64;";
        let even = swap(STD_TEE, start, &start.replace("1u64", "2u64"));
        // Take the sequence number from the response, with no parity check.
        let odd = swap(
            STD_TEE,
            "let seq = declassify(ch.pending_seqno[0], d);",
            "let seq = from_le_bytes_u64([resp_page[32], resp_page[33], resp_page[34], resp_page[35], resp_page[36], resp_page[37], resp_page[38], resp_page[39]]);",
        );
        let odd = swap(&odd, "seq >= 2u64 && (seq & 1u64) == 0u64 && ", "");
        let aad = "        aad[..],\n        plain[..],\n        inout ct[..],";
        let short = swap(STD_TEE, aad, &aad.replace("aad[..]", "aad[..47]"));
        let moved = swap(STD_TEE, aad, &aad.replace("aad[..]", "req_page[32..80]"));
        let from = "            resp_page[48..96],\n            resp_page[96..1312],";
        let refused = swap(STD_TEE, from, &from.replace("48..96", "32..80"));
        let data = " && ct_eq_enclave(ch.pending_report_data[..], plain[112..176], d)";
        let vmpl = " && vmpl == declassify(ch.pending_vmpl[0], d)";
        build_mutants(
            &lane.0.0,
            PROGRAM,
            DRIVER,
            &[
                ("even", even),
                ("odd", odd),
                ("short", short),
                ("moved", moved),
                ("refused", refused),
                ("data", swap(STD_TEE, data, "")),
                ("vmpl", swap(STD_TEE, vmpl, "")),
            ],
        );

        let (key, id): ([u8; 32], u8) = (seed.bytes(), seed.byte() % 4);
        let (sent, level): ([u8; 64], u8) = (seed.bytes(), seed.byte() % 4);
        let head = [init(&key, id, 2), seal(&sent, level)].concat();
        let page = lane.seal(&key, &request(id, 1, &sent, level));
        let with = |plain: &Page| [&head[..], &open(&lane.seal(&key, plain), 1_184)].concat();
        let valid = response(&mut seed, id, 2, &sent, level);
        let accept = with(&valid);
        let odd = with(&response(&mut seed, id, 3, &sent, level));
        let mut other = sent;
        other[seed.index(64)] ^= 1 << seed.below(8);
        let other_data = with(&response(&mut seed, id, 2, &other, level));
        let other_vmpl = with(&response(&mut seed, id, 2, &sent, (level + 1) % 4));

        // The probe opens the valid response and returns its exact report.
        let works = |probe: &String| {
            let got = lane.run(probe, &accept);
            assert!(got[0].ok && got[1].ok && got[1].page == page, "{probe}");
            got[2].ok && got[2].page[..1_184] == *report_of(&valid)
        };
        // An extra round trip proves that the mutant did not break the rest.
        let accepts = |probe: &String, script: &[u8]| {
            assert!(works(probe), "{probe}: valid response");
            let got = &lane.run(probe, script)[2];
            assert_eq!(got.ok, !got.flags[1]);
            got.ok
        };
        for mode in MODES {
            let good = format!("control{mode}");
            let kill = |name: &str,
                        mutant: &str,
                        check: &dyn Fn(&String) -> Result<(), MutantFail>,
                        expected: MutantFail| {
                let name = format!("{name}, {mode}");
                killed(&name, &good, &format!("{mutant}{mode}"), check, &expected);
            };
            kill(
                "M141-M4 even request sequence number",
                "even",
                &|probe| {
                    let got = &lane.run(probe, &head)[1];
                    assert!(got.ok);
                    let at = SNP_GUEST_MSG_OFF_SEQNO;
                    let seqno = u64::from_le_bytes(got.page[at..at + 8].try_into().unwrap());
                    if seqno % 2 == 0 {
                        return Err(MutantFail::EvenRequest { mode, seqno });
                    }
                    assert!(got.page == page);
                    Ok(())
                },
                MutantFail::EvenRequest { mode, seqno: 2 },
            );
            kill(
                "M141-M4 odd response sequence number",
                "odd",
                &|probe| {
                    if accepts(probe, &odd) {
                        return Err(MutantFail::OddResponse { mode, seqno: 3 });
                    }
                    Ok(())
                },
                MutantFail::OddResponse { mode, seqno: 3 },
            );
            for (what, mutant) in [("length", "short"), ("offset", "moved")] {
                kill(
                    &format!("M141-M5 wrong request AAD {what}"),
                    mutant,
                    &|probe| {
                        let got = &lane.run(probe, &head)[1];
                        assert!(got.ok && got.page[16..] == page[16..]);
                        if lane.open(&key, &got.page).is_none() {
                            return Err(MutantFail::RequestTag { mode });
                        }
                        Ok(())
                    },
                    MutantFail::RequestTag { mode },
                );
            }
            kill(
                "M141-M5 wrong response AAD offset",
                "refused",
                &|probe| {
                    let got = lane.run(probe, &accept);
                    assert!(got[0].ok && got[1].ok && got[1].page == page, "{probe}");
                    let report = &got[2].page[..1_184];
                    if !got[2].ok {
                        // A refusal retires the channel and clears the output.
                        assert!(got[2].flags[1], "{probe}: not retired");
                        assert_eq!(report, &[0u8; 1_184], "{probe}");
                        return Err(MutantFail::ResponseRefused { mode });
                    }
                    // Wrong bytes in an accepted response are another failure.
                    assert_eq!(report, report_of(&valid), "{probe}");
                    Ok(())
                },
                MutantFail::ResponseRefused { mode },
            );
            for (field, mutant, script) in [
                ("REPORT_DATA", "data", &other_data),
                ("VMPL", "vmpl", &other_vmpl),
            ] {
                kill(
                    &format!("M141-M6 no {field} binding"),
                    mutant,
                    &|probe| {
                        if accepts(probe, script) {
                            return Err(MutantFail::Unbound { mode, field });
                        }
                        Ok(())
                    },
                    MutantFail::Unbound { mode, field },
                );
            }
        }
    }
}

/// Lane 3: TDX Quote v5 `TD_RELAUNCH_ADVISED` (M142).
#[allow(dead_code)]
mod quote {
    use super::{STD_TEE, Seed, build_mutants, killed, swap, tee_abi_ref};
    include!("common/tdx_quote.rs");
    include!("common/tdx_relaunch.rs");

    /// One variant for each assertion that can kill a policy mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        /// The strict function accepted an `OutOfDate` launch TCB.
        StrictAcceptedRelaunch { mode: &'static str },
        /// The opt-in accepted a `Revoked` launch TCB.
        RevokedAccepted { mode: &'static str },
        /// The current TCB of the host is stale, and the quote was accepted.
        StaleCurrentAccepted {
            mode: &'static str,
            what: &'static str,
        },
        /// These components of the current TCB can be below the launch TCB.
        ComponentDowngrades {
            mode: &'static str,
            indices: Vec<usize>,
        },
        /// A TD 1.0 quote got the relaunch exception.
        Td10Accepted { mode: &'static str },
    }

    // Operations of the `APPRAISE` probe.
    const STRICT: u8 = 0;
    const OPT_OUT: u8 = 1;
    const CURRENT: u8 = 2;
    const RELAUNCH: u8 = 3;
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Verdict {
        Current,
        Relaunch,
        Reject,
    }

    /// One signed fixture set. Every quote and body gets a valid signature, so
    /// a rejection comes from the policy and not from the cryptography.
    struct Lane {
        f: Fixture,
        e: Evidence,
        qe: String,
        td15: Bytes,
        td10: Bytes,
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
            let td15 = f.quote(&e.key, &e.certs, true, 23);
            let td10 = f.quote(&e.key, &e.certs, false, 0);
            Self {
                f,
                e,
                qe,
                td15,
                td10,
            }
        }
        fn probes(&self) {
            fs::write(self.f.0.join("driver.c"), DRIVER).unwrap();
            for mode in MODES {
                self.f.build(mode, APPRAISE, 0);
                let status = Command::new("cc")
                    .current_dir(&self.f.0)
                    .args(["driver.c", "m.o", "-o", &format!("probe{mode}")])
                    .status();
                assert!(status.unwrap().success());
            }
        }
        fn update(&self, launch: (u8, u8), current: (u8, u8)) -> Bytes {
            self.f.update(&self.td15, launch, current)
        }
        /// Set complete launch and current TCB values.
        fn components(&self, launch: [u8; 16], current: [u8; 16]) -> Bytes {
            let mut q = self.td15.clone();
            q[TDX_QUOTE_V5_OFF_TEE_TCB_SVN..][..16].copy_from_slice(&launch);
            q[TDX_QUOTE_V5_OFF_TEE_TCB_SVN_2..][..16].copy_from_slice(&current);
            self.f.resign(&mut q, TDX_QUOTE_V5_TD15_SIGNED_LEN);
            q
        }
        fn signed_with(&self, q: &[u8], body: &str, qe: &str) -> Signed {
            let e = &self.e;
            let tcb = self.f.envelope("tcbInfo", body);
            let pin: &[u8] = if q[TDX_QUOTE_V5_DESC_OFF] == 3 {
                &[23; 48]
            } else {
                &[]
            };
            let parts = [
                q,
                &e.root,
                &e.pck_crl,
                &e.signing,
                &e.crl,
                tcb.as_bytes(),
                qe.as_bytes(),
                pin,
            ];
            Signed {
                lens: parts.map(|p| p.len().to_string()),
                bytes: parts.concat(),
            }
        }
        /// Sign the collateral once. ECDSA signatures differ on every call, so
        /// a control and its mutant must share one `Signed` value.
        fn signed(&self, q: &[u8], body: &str) -> Signed {
            self.signed_with(q, body, &self.qe)
        }
        fn accepts(&self, probe: &str, op: u8, input: &Signed) -> bool {
            let mut cmd = Command::new(self.f.0.join(probe));
            cmd.arg(op.to_string()).args(&input.lens);
            let o = run(cmd, &input.bytes);
            // 2 means a wrong variant or accessor, and a trap has no status.
            match o.status.code() {
                Some(0) => false,
                Some(1) => true,
                _ => panic!("{probe} op={op}: {o:?}"),
            }
        }
        /// Compare all four entry policies with one verdict on both backends.
        fn check(&self, label: &str, input: &Signed, verdict: Verdict) {
            for mode in MODES {
                let probe = format!("probe{mode}");
                let opt_in = if verdict == Verdict::Relaunch {
                    RELAUNCH
                } else {
                    CURRENT
                };
                for (op, ok) in [
                    (STRICT, verdict == Verdict::Current),
                    (OPT_OUT, verdict == Verdict::Current),
                    (opt_in, verdict != Verdict::Reject),
                ] {
                    let got = self.accepts(&probe, op, input);
                    assert_eq!(got, ok, "{mode} op={op} {label}: {verdict:?}");
                }
            }
        }
    }

    /// Two platform levels that differ only in TDX component `index`.
    fn component_body(index: usize) -> String {
        let info = tcb_body(1, &module_identity(1, &levels(2)));
        let (high, low) = info.split_once("UpToDate").unwrap();
        // Components 0 and 1 are 255 in the fixture, so `"svn":3` starts at 2.
        let field = r#""svn":3"#;
        let (at, _) = high.match_indices(field).nth(index - 2).unwrap();
        let (before, after) = high.split_at(at);
        format!(
            r#"{before}"svn":4{}UpToDate{}"#,
            &after[field.len()..],
            low.replacen("UpToDate", "OutOfDate", 1)
        )
    }

    #[test]
    fn seeded_policy_matrix() {
        use Verdict::*;
        let mut seed = Seed::new();
        let lane = Lane::new();
        lane.probes();
        for trial in 0..2 {
            let mut byte =
                |low: u8, high: u8| low + u8::try_from(seed.below((high - low).into())).unwrap();
            // The first trial uses the versions that the milestone names.
            let a = if trial == 0 { 1 } else { byte(1, 200) };
            let b = if trial == 0 { 2 } else { byte(a + 1, 255) };
            let (need_a, need_b) = (byte(2, 100), byte(1, 100));
            let (old, new) = (byte(0, need_a), byte(need_a, 250));
            let (svn_b, index, up) = (byte(need_b, 250), byte(2, 16), byte(4, 250));
            let index = usize::from(index);
            let label = |what: &str| format!("trial {trial} {what} {a}->{b} j={index}");
            let one = module_identity(a, &levels(need_a));
            let two = module_identity(b, &levels(need_b));
            let info = tcb_body(1, &format!("{one},{two}"));

            let same = lane.update((a, old), (a, new));
            let cross = lane.update((a, old), (b, svn_b));
            let mut launch = [3; 16];
            launch[1] = 1;
            let mut current = launch;
            current[index] = up;
            let component = lane.components(launch, current);
            let component_info = component_body(index);
            for (what, q, body, verdict) in [
                ("same module", &same, &info, Relaunch),
                ("cross module", &cross, &info, Relaunch),
                ("component", &component, &component_info, Relaunch),
                (
                    "current",
                    &lane.update((a, new), (b, svn_b)),
                    &info,
                    Current,
                ),
                // Only an update can explain a stale launch TCB.
                ("no update", &lane.update((a, old), (a, old)), &info, Reject),
                (
                    "SVN downgrade",
                    &lane.update((a, new), (a, new - 1)),
                    &tcb_body(1, &module_identity(a, &levels(1))),
                    if new == 1 { Current } else { Reject },
                ),
                (
                    "version downgrade",
                    &lane.update((b, svn_b), (a, new)),
                    &info,
                    Reject,
                ),
                (
                    "current OutOfDate",
                    &cross,
                    &tcb_body(
                        1,
                        &format!("{one},{}", two.replace("UpToDate", "OutOfDate")),
                    ),
                    Reject,
                ),
                (
                    "host SGX",
                    &component,
                    &component_info.replacen(r#""svn":5"#, r#""svn":6"#, 1),
                    Reject,
                ),
                (
                    "host PCE",
                    &component,
                    &component_info.replacen(r#""pcesvn":7"#, r#""pcesvn":8"#, 1),
                    Reject,
                ),
            ] {
                lane.check(&label(what), &lane.signed(q, body), verdict);
            }
            for status in ["Revoked", "OutOfDateConfigurationNeeded", "Unknown"] {
                for (q, body) in [(&cross, &info), (&component, &component_info)] {
                    let body = body.replace("OutOfDate", status);
                    lane.check(&label(status), &lane.signed(q, &body), Reject);
                }
            }
            // The first level that fits decides, even if a lower one is better.
            for status in ["Revoked", "OutOfDate"] {
                let first = levels(need_b)
                    .replace("OutOfDate", "UpToDate")
                    .replacen("UpToDate", status, 1);
                let body = tcb_body(1, &format!("{one},{}", module_identity(b, &first)));
                lane.check(&label("precedence"), &lane.signed(&cross, &body), Reject);
            }
            // Every component can only increase, although both TCBs are current.
            for j in 2..16 {
                let mut high = [3; 16];
                high[1] = 1;
                let low = high;
                high[j] += 1 + u8::try_from(seed.below(200)).unwrap();
                let q = lane.components(high, low);
                let body = tcb_body(1, &module_identity(1, &levels(3)));
                let label = format!("trial {trial} component {j} downgrade");
                lane.check(&label, &lane.signed(&q, &body), Reject);
            }
            let stale_qe = lane.e.qe_body.replace("UpToDate", "OutOfDate");
            let stale_qe = lane.f.envelope("enclaveIdentity", &stale_qe);
            let input = lane.signed_with(&same, &info, &stale_qe);
            lane.check(&label("QE OutOfDate"), &input, Reject);
            // TD 1.0 has no current TCB, so it cannot use the exception.
            for (need, verdict) in [(3, Current), (4 + seed.byte() % 200, Reject)] {
                let body = tcb_body(1, &module_identity(1, &levels(need)));
                lane.check(&label("TD10"), &lane.signed(&lane.td10, &body), verdict);
            }
        }
    }

    /// The two identities are different types, so a strict consumer cannot
    /// take a relaunch identity.
    #[test]
    fn strict_consumer_rejects_relaunch_identity() {
        let _seed = Seed::new();
        let f = Fixture::new();
        let source = |given: &str| {
            format!(
                "module m
import std.tee {{VerifiedTdxPcsIdentityV5,VerifiedTdxPcsRelaunchIdentityV5}}
fn strict(let id:VerifiedTdxPcsIdentityV5){{}}
fn pass(let r:{given}){{strict(r);}}"
            )
        };
        for mode in MODES {
            f.build(mode, &source("VerifiedTdxPcsIdentityV5"), 0);
            let (ok, text) = f.compile(mode, &source("VerifiedTdxPcsRelaunchIdentityV5"), 0);
            assert!(!ok && text.contains("E0202_TYPE_MISMATCH"), "{mode} {text}");
        }
    }

    #[test]
    fn m142_mutants() {
        let mut seed = Seed::new();
        let lane = Lane::new();
        let index = 2 + seed.index(14);
        // Only the default function changes. The opt-in function stays strict.
        let default = "        expected_mrservicetd,\n        false\n    ) {";
        let m1 = swap(STD_TEE, default, &default.replace("false", "true"));
        let m1 = swap(
            &m1,
            "TdxPcsAppraisalV5::RelaunchAdvised(r) => Option::None",
            "TdxPcsAppraisalV5::RelaunchAdvised(r) => Option::Some(VerifiedTdxPcsIdentityV5 { seal: Seal::Verified, body: r.body, qe_mrsigner: r.qe_mrsigner, qe_isvsvn: r.qe_isvsvn, tcb_eval: r.tcb_eval, qe_eval: r.qe_eval })",
        );
        let m2 = swap(
            STD_TEE,
            "if launch_status == TCB_STATUS_OUT_OF_DATE && allow_relaunch",
            "if allow_relaunch",
        );
        let current = "pcs_platform(policy, policy.current, pck, updated) != TCB_STATUS_UP_TO_DATE";
        let m3 = swap(
            STD_TEE,
            current,
            "pcs_platform(policy, policy.current, pck, updated) == TCB_STATUS_REJECTED",
        );
        let m4 = swap(
            STD_TEE,
            "if svn2[j] < p.tee_tcb_svn[j] {",
            &format!("if j != {index}usize && svn2[j] < p.tee_tcb_svn[j] {{"),
        );
        let m5 = swap(
            STD_TEE,
            "policy.current_ver || launch_status != TCB_STATUS_UP_TO_DATE",
            "policy.current_ver || launch_status == TCB_STATUS_REJECTED",
        );
        build_mutants(
            &lane.f.0,
            APPRAISE,
            DRIVER,
            &[("m1", m1), ("m2", m2), ("m3", m3), ("m4", m4), ("m5", m5)],
        );

        let one = module_identity(1, &levels(3));
        let two = module_identity(2, &levels(0));
        let info = tcb_body(1, &format!("{one},{two}"));
        let stale = tcb_body(
            1,
            &format!("{one},{}", two.replace("UpToDate", "OutOfDate")),
        );
        let cross = lane.update((1, 1), (2, 0));
        let mut low = [3; 16];
        low[1] = 1;
        let mut high = low;
        high[index] += 1;
        let ordinary = lane.signed(&lane.td15, &info);
        let relaunch = lane.signed(&cross, &info);
        let revoked = lane.signed(&cross, &info.replace("OutOfDate", "Revoked"));
        let stale_module = lane.signed(&lane.update((1, 3), (2, 0)), &stale);
        let sgx = component_body(index).replacen(r#""svn":5"#, r#""svn":6"#, 1);
        let stale_sgx = lane.signed(&lane.components(low, high), &sgx);
        // Every other component must still reject a downgrade.
        let downgrades: Vec<_> = (2..16)
            .map(|j| {
                let mut launch = low;
                launch[j] += 1;
                (j, lane.signed(&lane.components(launch, low), &info))
            })
            .collect();
        let td10 = lane.signed(&lane.td10, &tcb_body(1, &module_identity(1, &levels(4))));
        for mode in MODES {
            let good = format!("control{mode}");
            // Every mutant still appraises an ordinary quote and an ordinary
            // relaunch, so it compiled correctly and its signatures verify.
            let works = |probe: &String| {
                assert!(lane.accepts(probe, STRICT, &ordinary), "{probe}");
                assert!(lane.accepts(probe, CURRENT, &ordinary), "{probe}");
                assert!(lane.accepts(probe, RELAUNCH, &relaunch), "{probe}");
            };
            let rejects = |probe: &String, op: u8, input: &Signed, fail: MutantFail| {
                works(probe);
                if lane.accepts(probe, op, input) {
                    return Err(fail);
                }
                Ok(())
            };
            let kill = |name: &str,
                        mutant: &str,
                        op: u8,
                        input: &Signed,
                        fail: &dyn Fn() -> MutantFail| {
                killed(
                    &format!("{name}, {mode}"),
                    &good,
                    &format!("{mutant}{mode}"),
                    |probe| rejects(probe, op, input, fail()),
                    &fail(),
                );
            };
            kill(
                "M142-M1 strict function accepts OutOfDate",
                "m1",
                STRICT,
                &relaunch,
                &|| MutantFail::StrictAcceptedRelaunch { mode },
            );
            kill(
                "M142-M2 opt-in accepts Revoked",
                "m2",
                RELAUNCH,
                &revoked,
                &|| MutantFail::RevokedAccepted { mode },
            );
            for (what, op, input) in [
                ("module OutOfDate", CURRENT, &stale_module),
                ("host SGX", RELAUNCH, &stale_sgx),
            ] {
                kill(
                    &format!("M142-M3 stale current TCB, {what}"),
                    "m3",
                    op,
                    input,
                    &|| MutantFail::StaleCurrentAccepted { mode, what },
                );
            }
            killed(
                &format!("M142-M4 no downgrade check for component {index}, {mode}"),
                &good,
                &format!("m4{mode}"),
                |probe| {
                    works(probe);
                    // Try all components, so the mutant must accept only one.
                    let indices: Vec<usize> = downgrades
                        .iter()
                        .filter(|(_, input)| lane.accepts(probe, CURRENT, input))
                        .map(|(j, _)| *j)
                        .collect();
                    if !indices.is_empty() {
                        return Err(MutantFail::ComponentDowngrades { mode, indices });
                    }
                    Ok(())
                },
                &MutantFail::ComponentDowngrades {
                    mode,
                    indices: vec![index],
                },
            );
            kill(
                "M142-M5 TD 1.0 accepts OutOfDate",
                "m5",
                CURRENT,
                &td10,
                &|| MutantFail::Td10Accepted { mode },
            );
        }
    }

    #[test]
    fn stack_budgets() {
        let _seed = Seed::new();
        // v4 stays below 81,472 bytes and v5 below 98,304 bytes.
        check_stack();
        let f = Fixture::new();
        for mode in MODES {
            f.build(
                mode,
                "module m
import std.tee {verify_tdx_quote_v5_with_pcs_ex}
fn main(sink root:RootCap)->i32{let b=[0u8;64]; match verify_tdx_quote_v5_with_pcs_ex(b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0],true){Option::None=>0i32,Option::Some(id)=>1i32}}",
                98_304,
            );
        }
    }
}

/// The frozen images, sizes and stack budgets of earlier releases.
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

    /// Return the file offset of the page that is loaded at `gpa`.
    fn page_offset(image: &[u8], gpa: u64) -> usize {
        let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
        let page = |at: usize| u64::from_le_bytes(image[at + 8..at + 16].try_into().unwrap());
        let mut at = 72;
        while word(at) != IGVM_VHT_PAGE_DATA || page(at) != gpa {
            at += igvm_vht_aligned_size(word(at + 4) as usize);
        }
        word(at + 20) as usize
    }
    const MEMSET: [u8; 14] = [
        0x49, 0x89, 0xf8, 0x89, 0xf0, 0x48, 0x89, 0xd1, 0xf3, 0xaa, 0x4c, 0x89, 0xc0, 0xc3,
    ];
    /// The `memset` helper starts the linked text, which follows the stub. The
    /// whole region before it counts, because an instruction can end in zeros.
    fn stub_len(page: &[u8]) -> usize {
        let found: Vec<_> = (0..page.len())
            .filter(|&i| page[i..].starts_with(&MEMSET))
            .collect();
        let [text] = found[..] else {
            panic!("memset at {found:?}")
        };
        text
    }
    fn stub_fits(len: usize) -> bool {
        len > 0 && len <= 1_024
    }
    #[test]
    fn stub_len_counts_trailing_zeros() {
        let _seed = Seed::new();
        for (len, fits) in [(1_024, true), (1_025, false)] {
            for zeros in [1, 4] {
                let mut page = vec![0x90; len - zeros];
                page.resize(len, 0);
                page.extend(MEMSET);
                page.resize(4_096, 0);
                assert_eq!(stub_len(&page), len);
                assert_eq!(stub_fits(stub_len(&page)), fits, "{len}");
            }
        }
    }

    /// Both new intrinsics keep the limits of a 64-vCPU image.
    #[test]
    fn boot_budgets() {
        const BASE: u64 = 0x10_0000;
        let _seed = Seed::new();
        let request =
            "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
let u=cap_unsafe(root);let r=mmio_region(0x8000000000u64,4096u64,ReadWrite,u32);var w=[0u64;64];
tee_snp_mmio_read_u32(r,0usize,inout w[..]);
let s=tee_snp_guest_request(inout dma,0usize,4096usize,inout w[..]);}";
        let report =
            "fn main(sink root:RootCap){let u=cap_unsafe(root);let d=[7u8;64];var o=[0u8;1024];
let s=tee_tdx_get_report(d[..],inout o[..]);}";
        // Eight windows in separate 512 GiB slots need the most page tables.
        let windows: Vec<_> = (1u64..=8)
            .map(|i| format!("--boot-mmio={:#x}:262144", i << 39))
            .collect();
        for (tee, src) in [("sev-snp", request), ("tdx", report)] {
            let tee = format!("--boot-tee={tee}");
            let mut flags = vec!["--boot-format=igvm", &tee, "--boot-vcpus=64"];
            if src == request {
                flags.push("--boot-dma-shared=2097152");
                flags.extend(windows.iter().map(String::as_str));
            }
            let bytes = image(src, &flags);
            let code = page_offset(&bytes, BASE);
            let stub = stub_len(&bytes[code..code + 4_096]);
            let mut g = Guest::vp(&bytes, vp(64, 0));
            assert_eq!(g.run(), Stop::Main);
            let tables = (g.idtr - (g.cr3 & !(1 << SEV_SNP_CBIT_POS))) / PAGE;
            let end = g.idtr + 3 * PAGE;
            eprintln!("{tee}: stub={stub} tables={tables} RAM={}", end - BASE);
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
}
