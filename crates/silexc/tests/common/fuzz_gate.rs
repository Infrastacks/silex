// Shared seed, mutation, MLIR and build helpers for the M143, M147 and M151 gates.
// The gate that includes this file defines `DEFAULT_SEED` and `GATE`.
struct Seed {
    start: u64,
    state: u64,
}
impl Seed {
    fn new() -> Self {
        let start = std::env::var("SILEX_SIM_SEED").map_or(DEFAULT_SEED, |v| {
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
                "replay: SILEX_CACHE_DIR=\"\" SILEX_SIM_SEED={:#x} cargo test --offline --locked -p silexc --test {GATE} {test}",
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

/// Check `user` for `target`, or for the host. Each pair in `replaced` gives a
/// library module and the text to use for it.
fn typed(
    user: &str,
    replaced: &[(&str, &str)],
    target: Option<&str>,
    d: &mut silex_diag::DiagBag,
) -> Vec<silex_typeck::TypedProgram> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let user = silex_parser::parse_module(silex_diag::FileId(0), user, d)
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
        let text = if let Some((_, text)) = replaced.iter().find(|(name, _)| *name == path) {
            (*text).to_owned()
        } else {
            fs::read_to_string(dir.join(path.replace('.', "/")).with_extension("sx")).unwrap()
        };
        let id = silex_diag::FileId(u32::try_from(loaded.len()).unwrap());
        let m = silex_parser::parse_module(id, &text, d)
            .unwrap_or_else(|| panic!("{:?}", d.items()));
        pending.extend(imports(&m));
        library.push(m);
    }
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Declassify);
    silex_typeck::check_package_with_core(
        &[("m.sx".into(), user)],
        &library,
        policy,
        false,
        silex_ast::TargetLayout::from_triple(target).unwrap(),
        d,
    )
    .unwrap_or_else(|| panic!("{:?}", d.items()))
}
/// Compile `user` on both backends, with the modules in `replaced`.
fn objects(user: &str, replaced: &[(&str, &str)]) -> [Vec<Vec<u8>>; 2] {
    let mut d = silex_diag::DiagBag::new();
    let programs = typed(user, replaced, None, &mut d);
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
type Mutant<'a> = (&'a str, Vec<(&'a str, String)>);
/// Build every `std.tee` mutant with `build_library_mutants`.
#[allow(dead_code)]
fn build_mutants(dir: &std::path::Path, user: &str, driver: &str, mutants: &[(&str, String)]) {
    let mutants: Vec<Mutant> = mutants
        .iter()
        .map(|(name, tee)| (*name, vec![("std.tee", tee.clone())]))
        .collect();
    build_library_mutants(dir, user, driver, &mutants);
}
/// Build the control and every mutant in `dir` as `{name}{mode}`. A mutant is a
/// name and the library modules that it replaces. Each mutation must change the
/// object code of both backends.
fn build_library_mutants(dir: &std::path::Path, user: &str, driver: &str, mutants: &[Mutant]) {
    fs::write(dir.join("mutant.c"), driver).unwrap();
    let build = |name: &str, replaced: &[(&str, String)]| {
        let replaced: Vec<_> = replaced.iter().map(|(m, t)| (*m, t.as_str())).collect();
        let objects = objects(user, &replaced);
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
        let control = scope.spawn(|| build("control", &[]));
        let workers: Vec<_> = mutants
            .iter()
            .map(|(name, replaced)| (name, scope.spawn(|| build(name, replaced))))
            .collect();
        let control = control.join().unwrap();
        for (name, objects) in workers {
            for (good, bad) in control.iter().zip(&objects.join().unwrap()) {
                assert!(good != bad, "{name} did not reach the object");
            }
        }
    });
}
const STD_TEE: &str = include_str!("../../std/tee.sx");
