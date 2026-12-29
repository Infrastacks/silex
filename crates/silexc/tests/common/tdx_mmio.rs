const TARGET: &str = "x86_64-unknown-none-elf";
fn cases() -> impl Iterator<Item = (u32, bool)> {
    [8, 16, 32, 64]
        .into_iter()
        .flat_map(|bits| [(bits, false), (bits, true)])
}
fn source(bits: u32, write: bool) -> String {
    let (op, param, arg) = if write {
        ("write", format!("copy v:u{bits},"), "v,")
    } else {
        ("read", String::new(), "")
    };
    format!(
        r"fn probe(let r:MmioRegion,copy off:usize,{param}inout dst:MutSlice[u64]@host,let u:cap Unsafe)->u64{{tee_tdx_mmio_{op}_u{bits}(r,off,{arg}inout dst)}}"
    )
}
fn width_bit(bits: u32) -> u32 {
    match bits {
        8 => 4,
        16 => 8,
        32 => 1,
        64 => 2,
        _ => unreachable!(),
    }
}
fn wrapper(bits: u32, write: bool, perm: &str, mask: u32) -> String {
    let (op, param, arg) = if write {
        (
            "write",
            "copy v:u64,",
            format!("(v & {}u64) as u{bits},", u64::MAX >> (64 - bits)),
        )
    } else {
        ("read", "", String::new())
    };
    format!(
        r#"export "C" fn probe(copy base:u64,copy size:u64,copy off:usize,{param}inout dst:MutSlice[u64]@host,let u:cap Unsafe)->u64{{
        let r=mmio_region(base,size,{perm},{mask});
        tee_tdx_mmio_{op}_u{bits}(r,off,{arg}inout dst)
    }}"#
    )
}
fn check_objects(samples: &[Sample], control: impl Fn(&str, bool, &str)) {
    for bits in [8, 16, 32, 64] {
        for write in [false, true] {
            let d = wasi::temp();
            d.grant("\"Unsafe\"");
            let build = |perm, mask| {
                let src = wrapper(bits, write, perm, mask);
                d.source(&src);
                d.run(
                    &[
                        "build",
                        "m.sx",
                        "--release",
                        "--no-cache",
                        "--freestanding",
                        "--emit=obj,llvm-ir,mlir",
                    ],
                    TARGET,
                    None,
                );
                let elf = fs::read(d.0.join("m.o")).unwrap();
                let asm = disassemble(&d);
                (src, elf, asm)
            };
            let bit = width_bit(bits);
            let (perm, denied) = if write {
                ("WriteOnly", "ReadOnly")
            } else {
                ("ReadOnly", "WriteOnly")
            };
            let (_, denied_elf, denied_asm) = build(denied, bit);
            let (_, wrong_elf, wrong_asm) = build(perm, 15 ^ bit);
            let (src, elf, asm) = build(perm, bit);
            let llvm = fs::read_to_string(d.0.join("m.ll")).unwrap();
            let mlir = fs::read_to_string(d.0.join("m.mlir")).unwrap();
            let constraints = if write {
                "={rax},={rcx},={r10},={r11},={r12},={r13},={r14},={r15},0,1,2,3,4,5,6,7,"
            } else {
                "={rax},={rcx},={r10},={r11},={r12},={r13},={r14},0,1,2,3,4,5,6,"
            };
            for text in [&llvm, &mlir] {
                assert!(text.contains(&format!(
                    "{constraints}~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"
                )));
                assert_eq!(text.matches("0x66, 0x0f, 0x01, 0xcc").count(), 1);
            }
            assert!(llvm.contains("asm sideeffect") && llvm.contains("sub i64 140737488355328,"));
            assert!(mlir.contains("llvm.inline_asm has_side_effects") && mlir.contains("scf.if"));
            let ir =
                silex_ir::lower_program(&checked(&src), &mut silex_diag::DiagBag::new()).unwrap();

            check_mlir(&mlir, &ir, bits, write, constraints);
            control(&llvm, write, constraints);
            let frame = measured_frame(&elf);
            assert!(frame <= silex_ir::compute_stack_report(&ir)[0].frame_bytes.unwrap());

            assert_eq!(asm.matches(TD).count(), 1);
            assert!(!asm.contains("hlt"));
            assert!(
                asm.contains(if write {
                    "$64512, %ecx"
                } else {
                    "$31744, %ecx"
                }) && asm.contains("$48, %r11d"),
                "{asm}"
            );

            let code = decode(section(&elf, b".text\0"), &asm);
            let denied = decode(text_section(&denied_elf, &denied_asm), &denied_asm);
            let wrong = decode(text_section(&wrong_elf, &wrong_asm), &wrong_asm);
            exercise(&code, &denied, &wrong, u64::from(bits / 8), write, samples);
        }
    }
}

// Bind the expected fragment to the actual SSA inputs, so swapping the
// address, length, payload or output pointer cannot pass a text search.
fn check_mlir(mlir: &str, ir: &silex_ir::IrProgram, bits: u32, write: bool, constraints: &str) {
    use silex_ir::IrInst as Op;
    let (block, idx, inst) = ir.functions[0]
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(b, block)| block.insts.iter().enumerate().map(move |(n, i)| (b, n, i)))
        .find(|(_, _, i)| {
            matches!(
                i.kind,
                Op::TeeTdxMmioRead { .. } | Op::TeeTdxMmioWrite { .. }
            )
        })
        .unwrap();
    let (addr, ptr, len, value) = match inst.kind {
        Op::TeeTdxMmioRead {
            args: [ad, pt, ln], ..
        } if !write => (ad, pt, ln, None),
        Op::TeeTdxMmioWrite {
            args: [ad, val, pt, ln],
            ..
        } if write => (ad, pt, ln, Some(val)),
        _ => panic!("wrong MMIO operation"),
    };
    let result = inst.outputs[0];
    let width = bits / 8;
    let mask = if write { 0xfc00 } else { 0x7c00 };
    let dir = u8::from(write);
    let types = vec!["i64"; 7 + usize::from(write)].join(", ");
    let regs = format!("!llvm.struct<({types})>");
    let (extend, extra) = match value {
        Some(v) if bits < 64 => (
            format!("$payload = arith.extui {v} : i{bits} to i64\n"),
            ", $payload".into(),
        ),
        Some(v) => (String::new(), format!(", {v}")),
        None => Default::default(),
    };
    let (read, data) = if write {
        (String::new(), "$zero")
    } else {
        let (truncate, v) = if bits == 64 {
            (String::new(), "$r11")
        } else {
            let low = u64::MAX >> (64 - bits);
            (
                format!(
                    "$bits = arith.constant {low} : i64\n$masked = arith.andi $r11, $bits : i64\n"
                ),
                "$masked",
            )
        };
        (
            format!(
                "$r11 = llvm.extractvalue $regs[3] : {regs}
$ready = arith.cmpi eq, $r10, $zero : i64
$publish = arith.andi $success, $ready : i1
{truncate}$data = arith.select $publish, {v}, $zero : i64\n"
            ),
            "$data",
        )
    };
    let expected=format!(r#"$zero = arith.constant 0 : i64
$two = arith.constant 2 : i64
$bit = arith.constant {LIMIT} : i64
$width = arith.constant {width} : i64
$enough = arith.cmpi uge, {len}, $two : i64
$below = arith.cmpi ult, {addr}, $bit : i64
$room = arith.subi $bit, {addr} : i64
$fits = arith.cmpi uge, $room, $width : i64
$valid = arith.andi $below, $fits : i1
$ok = arith.andi $valid, $enough : i1
$base = llvm.inttoptr {ptr} : i64 to !llvm.ptr
$second = llvm.getelementptr $base[1] : (!llvm.ptr) -> !llvm.ptr, i64
{result} = scf.if $ok -> (i64) {{
$mask = arith.constant {mask} : i64
$op = arith.constant 48 : i64
$dir = arith.constant {dir} : i64
$shared = arith.ori {addr}, $bit : i64
{extend}$regs = llvm.inline_asm has_side_effects ".byte 0x66, 0x0f, 0x01, 0xcc", "{constraints}~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}" $zero, $mask, $zero, $op, $width, $dir, $shared{extra} : ({types}) -> {regs}
$rax = llvm.extractvalue $regs[0] : {regs}
$r10 = llvm.extractvalue $regs[2] : {regs}
$success = arith.cmpi eq, $rax, $zero : i64
$status = arith.select $success, $r10, $zero : i64
{read}llvm.store $status, $base : i64, !llvm.ptr
llvm.store {data}, $second : i64, !llvm.ptr
scf.yield $rax : i64
}} else {{
$any = arith.cmpi ne, {len}, $zero : i64
scf.if $any {{
llvm.store $zero, $base : i64, !llvm.ptr
}}
scf.if $enough {{
llvm.store $zero, $second : i64, !llvm.ptr
}}
$err = arith.constant -1 : i64
scf.yield $err : i64
}}"#).replace('$', &format!("%mm{block}_{idx}"));
    let mut actual = mlir
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("%mm"));
    for line in expected.lines() {
        assert_eq!(actual.next(), Some(line), "u{bits}, write={write}");
    }
}

use std::{fs, path::PathBuf, process::Command};
const TD: &str = "66 0f 01 cc";
fn disassemble(d: &wasi::Temp) -> String {
    let sibling = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .find_map(|dir| dir.join("clang").canonicalize().ok())
        .map(|clang| clang.with_file_name("llvm-objdump"));
    let asm = [
        "llvm-objdump",
        "llvm-objdump-20",
        "llvm-objdump-19",
        "llvm-objdump-18",
    ]
    .into_iter()
    .map(PathBuf::from)
    .chain(sibling)
    .chain(
        Command::new("xcrun")
            .args(["--find", "llvm-objdump"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| PathBuf::from(String::from_utf8(o.stdout).unwrap().trim())),
    )
    .find_map(|tool| {
        Command::new(tool)
            .current_dir(&d.0)
            .args(["-d", "--no-print-imm-hex", "m.o"])
            .output()
            .ok()
            .filter(|o| o.status.success())
    })
    .unwrap_or_else(|| panic!("no working llvm-objdump for {TARGET}"));
    String::from_utf8(asm.stdout).unwrap()
}
// Single-export ELF64 little-endian object. The relocation occupies the
// first eight bytes of the record, followed by its ULEB128 frame size.
fn section<'a>(elf: &'a [u8], name: &[u8]) -> &'a [u8] {
    assert_eq!(&elf[..6], b"\x7fELF\x02\x01");
    let u16_at = |i| u16::from_le_bytes(elf[i..i + 2].try_into().unwrap()) as usize;
    let u64_at =
        |i| usize::try_from(u64::from_le_bytes(elf[i..i + 8].try_into().unwrap())).unwrap();
    let header = |n| u64_at(40) + n * u16_at(58);
    let data = |h| &elf[u64_at(h + 24)..][..u64_at(h + 32)];
    let names = data(header(u16_at(62)));
    let section = (0..u16_at(60))
        .map(header)
        .find(|&h| {
            let off = u32::from_le_bytes(elf[h..h + 4].try_into().unwrap()) as usize;
            names[off..].starts_with(name)
        })
        .expect("missing ELF section");
    data(section)
}
fn text_section<'a>(elf: &'a [u8], asm: &str) -> &'a [u8] {
    let name = asm
        .split_once("Disassembly of section ")
        .unwrap()
        .1
        .split_once(':')
        .unwrap()
        .0;
    assert!(name.starts_with(".text"));
    section(elf, format!("{name}\0").as_bytes())
}
fn measured_frame(elf: &[u8]) -> u64 {
    let bytes = &section(elf, b".stack_sizes\0")[8..];
    let mut frame = 0;
    for (n, &byte) in bytes.iter().enumerate() {
        frame |= u64::from(byte & 127) << (7 * n);
        if byte < 128 {
            assert_eq!(bytes.len(), n + 1);
            return frame;
        }
    }
    panic!("truncated stack size")
}

fn checked(src: &str) -> silex_typeck::TypedProgram {
    let mut d = silex_diag::DiagBag::new();
    let mut sm = silex_diag::SourceMap::new();
    let text = format!("module m {src}");
    let id = sm.add_file("m.sx", text.clone());
    let m = silex_parser::parse_module(id, &text, &mut d).unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let layout = silex_ast::TargetLayout::from_triple(Some(TARGET)).unwrap();
    silex_typeck::check_package_with_core(&[("m.sx".into(), m)], &[], policy, false, layout, &mut d)
        .unwrap_or_else(|| panic!("{}", d.render_human(&sm)))
        .remove(0)
}

fn check_authority_and_targets() {
    let d = wasi::temp();
    let reject = |src: &str, args: &[&str], target: &str, code: &str| {
        d.source(src);
        let json = d.run(args, target, Some(&format!(r#""code":"{code}""#)));
        assert!(json.contains(r#""schema_version":1"#));
        assert!(
            json.contains(&format!(r#""diagnostics":[{{"code":"{code}""#)),
            "{json}"
        );
        if code == "E0604_UNSUPPORTED_TARGET" {
            let message = match target {
                TARGET if args.contains(&"--dev") => "--freestanding requires --release",
                TARGET => "bare-metal targets require --release --freestanding",
                "wasm32-wasip1" => {
                    "WASM requires host-only compute without devices, atomics, unsupported capabilities or external declarations"
                }
                _ => "port I/O or TEE operations require freestanding x86_64",
            };
            assert!(
                json.contains(&format!(
                    r#""diagnostics":[{{"code":"{code}","severity":"error","message":"{message}""#
                )),
                "{json}"
            );
        }
    };
    let check = ["check", "m.sx", "--no-cache", "--freestanding"];
    for (bits, write) in cases() {
        let src = source(bits, write);
        d.grant("");
        reject(&src, &check, TARGET, "E0503_MANIFEST_CAP_DENIED");
        d.grant("\"Unsafe\"");
        reject(
            &src.replace(",let u:cap Unsafe", ""),
            &check,
            TARGET,
            "E0502_MISSING_CAP",
        );
        for space in ["enclave", "dma_shared", "gpu"] {
            reject(
                &src.replace("@host", &format!("@{space}")),
                &check,
                TARGET,
                "E0401_SPACE_MISMATCH",
            );
        }
        for name in ["tee_tdx_vmcall", "tee_tdx_map_gpa"] {
            reject(
                &src.replace(
                    &format!(
                        "tee_tdx_mmio_{}_u{bits}",
                        if write { "write" } else { "read" }
                    ),
                    name,
                ),
                &check,
                TARGET,
                "E0208_UNKNOWN_IDENT",
            );
        }
        let unsupported = "E0604_UNSUPPORTED_TARGET";
        for (mode, target, free) in [
            ("--dev", TARGET, true),
            ("--release", TARGET, false),
            ("--release", "x86_64-unknown-linux-gnu", false),
            ("--release", "aarch64-unknown-none-elf", true),
            ("--release", "wasm32-wasip1", false),
        ] {
            let emit = if target == "wasm32-wasip1" {
                "--emit=llvm-ir"
            } else {
                "--emit=obj"
            };
            let mut args = vec!["build", "m.sx", "--no-cache", mode, emit];
            if free {
                args.push("--freestanding");
            }
            reject(&src, &args, target, unsupported);
        }
        reject(
            &src,
            &["test", "m.sx", "--no-cache", "--gpu=sim"],
            "",
            unsupported,
        );
    }
}

fn check_embedded_firewall() {
    // Uninstantiated templates must also be rejected before type checking.
    for (bits, write) in cases() {
        let op = if write { "write" } else { "read" };
        let mut d = silex_diag::DiagBag::new();
        let src =
            format!("module core.x fn f[const N:usize](){{tee_tdx_mmio_{op}_u{bits}(trap());}}");
        let core = silex_parser::parse_module(silex_diag::FileId(0), &src, &mut d).unwrap();
        let user =
            silex_parser::parse_module(silex_diag::FileId(1), "module user", &mut d).unwrap();
        assert!(!d.has_errors());
        assert!(
            silex_typeck::check_package_with_core(
                &[("user.sx".into(), user)],
                &[core],
                silex_typeck::BuildPolicy::default(),
                false,
                silex_ast::TargetLayout::from_triple(Some(TARGET)).unwrap(),
                &mut d
            )
            .is_none()
        );
        assert_eq!(
            d.items()[0].code,
            silex_diag::ErrorCode::E0503_MANIFEST_CAP_DENIED
        );
    }
    let core = include_str!("../../core/tee.sx");
    for word in core.split(|c: char| !c.is_alphanumeric() && c != '_') {
        assert!(
            !matches!(word, "cap" | "RootCap" | "MmioRegion") && !word.starts_with("tee_tdx_mmio_"),
            "{word}"
        );
    }
}

// llvm-objdump is the x86 decoder only. Check every byte against the ELF,
// then interpret the instructions by byte address, including taken branches.
use std::collections::BTreeMap;
struct Insn<'a> {
    next: usize,
    op: &'a str,
    a: &'a str,
    b: &'a str,
}
type Code<'a> = BTreeMap<usize, Insn<'a>>;
fn decode<'a>(bytes: &[u8], asm: &'a str) -> Code<'a> {
    let mut code = Code::new();
    let mut end = 0;
    for line in asm
        .split_once("<probe>:")
        .unwrap()
        .1
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let (pc, rest) = line.trim().split_once(':').unwrap();
        let pc = usize::from_str_radix(pc, 16).unwrap();
        assert_eq!(pc, end);
        let mut rest = rest.trim();
        while let Some((byte, tail)) = rest.split_once(char::is_whitespace) {
            if byte.len() != 2 || u8::from_str_radix(byte, 16).is_err() {
                break;
            }
            assert_eq!(u8::from_str_radix(byte, 16).unwrap(), bytes[end]);
            end += 1;
            rest = tail.trim_start();
        }
        assert!(end > pc);
        let (op, args) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let args = args.split('#').next().unwrap().trim();
        let (a, b) = args.rsplit_once(", ").unwrap_or((args, ""));
        assert!(
            matches!(
                op,
                "pushq"
                    | "popq"
                    | "testb"
                    | "testq"
                    | "movb"
                    | "movw"
                    | "setne"
                    | "movzbq"
                    | "movzwq"
                    | "movl"
                    | "movq"
                    | "movabsq"
                    | "movzbl"
                    | "movzwl"
                    | "cmpq"
                    | "subq"
                    | "addq"
                    | "orq"
                    | "xorl"
                    | "andl"
                    | "leaq"
                    | "incq"
                    | "shrq"
                    | "je"
                    | "jne"
                    | "jb"
                    | "jbe"
                    | "ja"
                    | "jae"
                    | "jmp"
                    | "setae"
                    | "setb"
                    | "sete"
                    | "cmoveq"
                    | "cmovneq"
                    | "tdcall"
                    | "retq"
                    | "ud2"
            ),
            "unknown instruction {line}"
        );
        if op == "tdcall" {
            assert_eq!(&bytes[pc..end], &[0x66, 0x0f, 1, 0xcc]);
        }
        code.insert(
            pc,
            Insn {
                next: end,
                op,
                a,
                b,
            },
        );
    }
    assert_eq!(end, bytes.len());
    code
}
const LIMIT: u64 = 1 << 47;
const OUT: u64 = 0x2000;
const SENTINEL: u64 = 0xa55a_a55a_a55a_a55a;
const PAYLOAD: u64 = 0xfeed_beef_8765_4321;
const RESPONSE: u64 = 0xdead_cafe_7654_3210;

fn register(name: &str) -> (usize, u64) {
    let name = name.strip_prefix('%').unwrap();
    for (index, names) in [
        ["rax", "eax", "ax", "al"],
        ["rcx", "ecx", "cx", "cl"],
        ["rdx", "edx", "dx", "dl"],
        ["rbx", "ebx", "bx", "bl"],
        ["rsp", "esp", "sp", "spl"],
        ["rbp", "ebp", "bp", "bpl"],
        ["rsi", "esi", "si", "sil"],
        ["rdi", "edi", "di", "dil"],
    ]
    .iter()
    .enumerate()
    {
        if let Some(size) = names.iter().position(|&n| n == name) {
            return (index, [u64::MAX, 0xffff_ffff, 65535, 255][size]);
        }
    }
    let name = name.strip_prefix('r').unwrap();
    let (n, mask) = match name.as_bytes().last().unwrap() {
        b'd' => (&name[..name.len() - 1], 0xffff_ffff),
        b'w' => (&name[..name.len() - 1], 65535),
        b'b' => (&name[..name.len() - 1], 255),
        _ => (name, u64::MAX),
    };
    (n.parse().unwrap(), mask)
}
#[derive(Clone, Copy)]
struct Sample {
    base: u64,
    off: u64,
    payload: u64,
    response: u64,
    clobber: u64,
}
struct Cpu {
    response: u64,
    clobber: u64,
    r: [u64; 16],
    out: [u8; 32],
    stack: Vec<u64>,
    calls: Vec<[u64; 16]>,
    zero: bool,
    carry: bool,
}
impl Cpu {
    fn new() -> Self {
        Self {
            response: RESPONSE,
            clobber: 0xbad0_0000_0000_0000,
            r: std::array::from_fn(|i| SENTINEL + i as u64),
            out: [SENTINEL.to_le_bytes(); 4]
                .as_flattened()
                .try_into()
                .unwrap(),
            stack: vec![],
            calls: vec![],
            zero: false,
            carry: false,
        }
    }
    fn words(&self) -> [u64; 4] {
        std::array::from_fn(|i| u64::from_le_bytes(self.out[i * 8..][..8].try_into().unwrap()))
    }

    fn address(&self, s: &str) -> u64 {
        let (off, regs) = s.strip_suffix(')').unwrap().split_once('(').unwrap();
        let mut addr = if off.is_empty() {
            0
        } else {
            off.parse::<i64>().unwrap().cast_unsigned()
        };
        let mut parts = regs.split(',').map(str::trim);
        let base = parts.next().unwrap();
        if !base.is_empty() {
            addr = addr.wrapping_add(self.read(base, 8));
        }
        if let Some(index) = parts.next() {
            let scale = parts.next().unwrap_or("1").parse::<u64>().unwrap();
            addr = addr.wrapping_add(self.read(index, 8).wrapping_mul(scale));
        }
        assert!(parts.next().is_none());
        addr
    }
    fn offset(&self, s: &str) -> usize {
        let addr = self.address(s);
        assert!(
            (OUT..OUT + 32).contains(&addr),
            "unexpected memory access {addr:x}"
        );
        usize::try_from(addr - OUT).unwrap()
    }
    fn read(&self, s: &str, width: usize) -> u64 {
        if let Some(imm) = s.strip_prefix('$') {
            return imm.parse::<i64>().unwrap().cast_unsigned();
        }
        if s.ends_with(')') {
            let off = self.offset(s);
            let mut bytes = [0; 8];
            bytes[..width].copy_from_slice(&self.out[off..off + width]);
            return u64::from_le_bytes(bytes);
        }
        let (i, mask) = register(s);
        self.r[i] & mask
    }
    fn put(&mut self, s: &str, value: u64, width: usize) {
        if s.ends_with(')') {
            let off = self.offset(s);
            self.out[off..off + width].copy_from_slice(&value.to_le_bytes()[..width]);
        } else {
            let (i, mask) = register(s);
            self.r[i] = if mask < 0xffff_ffff {
                self.r[i] & !mask
            } else {
                0
            } | (value & mask);
        }
    }
    fn condition(&self, cc: &str) -> bool {
        match cc {
            "e" => self.zero,
            "ne" => !self.zero,
            "b" => self.carry,
            "ae" => !self.carry,
            "be" => self.carry || self.zero,
            "a" => !self.carry && !self.zero,
            "mp" => true,
            _ => panic!("{cc}"),
        }
    }
    fn run(&mut self, code: &Code, write: bool, rax: u64, status: u64) -> bool {
        let mut pc = 0;
        for _ in 0..200 {
            let Insn { next, op, a, b } = code[&pc];
            pc = next;
            let width = match op {
                "movb" | "movzbl" | "movzbq" | "testb" | "sete" | "setne" | "setb" | "setae" => 1,
                "movw" | "movzwl" | "movzwq" => 2,
                "movl" | "xorl" | "andl" => 4,
                _ => 8,
            };
            match op {
                "retq" => return false,
                "ud2" => return true,
                "pushq" => {
                    self.stack.push(self.read(a, width));
                    self.r[4] -= 8;
                }
                "popq" => {
                    let value = self.stack.pop().unwrap();
                    self.put(a, value, width);
                    self.r[4] += 8;
                }
                "movb" | "movw" | "movzbq" | "movzwq" | "movq" | "movabsq" | "movl" | "movzbl"
                | "movzwl" => self.put(b, self.read(a, width), width),
                "leaq" => self.put(b, self.address(a), width),
                "incq" => {
                    let v = self.read(a, width).wrapping_add(1);
                    self.zero = v == 0;
                    self.put(a, v, width);
                }
                "testb" | "testq" | "cmpq" | "subq" | "addq" | "orq" | "xorl" | "andl" | "shrq" => {
                    let (x, y) = (self.read(b, width), self.read(a, width));
                    let (v, carry) = match op {
                        "cmpq" | "subq" => x.overflowing_sub(y),
                        "addq" => x.overflowing_add(y),
                        "orq" => (x | y, false),
                        "xorl" => (x ^ y, false),
                        "shrq" => (x >> y, x >> (y - 1) & 1 != 0),
                        "testb" | "testq" | "andl" => (x & y, false),
                        _ => unreachable!(),
                    };
                    self.carry = carry;
                    self.zero = v == 0;
                    if !matches!(op, "cmpq" | "testb" | "testq") {
                        self.put(b, v, width);
                    }
                }
                "tdcall" => {
                    self.calls.push(self.r);
                    self.r[0] = rax;
                    self.r[1] = !1 ^ (self.clobber ^ 0xbad0_0000_0000_0000);
                    for i in 10..=if write { 15 } else { 14 } {
                        self.r[i] = self.clobber.wrapping_add(i as u64);
                    }
                    self.r[10] = status;
                    self.r[11] = self.response;
                    self.zero = false;
                    self.carry = true;
                }
                _ if op.starts_with('j') => {
                    if self.condition(&op[1..]) {
                        pc = usize::from_str_radix(
                            a.split_whitespace()
                                .next()
                                .unwrap()
                                .strip_prefix("0x")
                                .unwrap(),
                            16,
                        )
                        .unwrap();
                    }
                }
                _ if op.starts_with("set") => {
                    self.put(a, u64::from(self.condition(&op[3..])), width);
                }
                "cmoveq" | "cmovneq" => {
                    if self.condition(&op[4..op.len() - 1]) {
                        self.put(b, self.read(a, width), width);
                    }
                }
                _ => panic!("unsupported opcode {op}"),
            }
        }
        panic!("helper did not return")
    }
}
fn exercise(code: &Code, denied: &Code, wrong: &Code, width: u64, write: bool, samples: &[Sample]) {
    let mask = u64::MAX >> (64 - width * 8);
    let bit = u64::from(width_bit(u32::try_from(width * 8).unwrap()));
    let perm = if write { 2 } else { 1 };
    let trial = |sample: Sample| {
        let run = |region: [u64; 4],
                   off: u64,
                   len: u64,
                   rax: u64,
                   status: u64,
                   trap: bool,
                   access: bool| {
            let code = if region[2] != perm {
                denied
            } else if region[3] != bit {
                wrong
            } else {
                code
            };
            let mut cpu = Cpu::new();
            cpu.response = sample.response;
            cpu.clobber = sample.clobber;
            cpu.r[7] = region[0];
            cpu.r[6] = region[1];
            cpu.r[2] = off;
            if write {
                cpu.r[1] = sample.payload;
                cpu.r[8] = OUT;
                cpu.r[9] = len;
            } else {
                cpu.r[1] = OUT;
                cpu.r[8] = len;
            }
            let initial = cpu.r;
            assert_eq!(
                cpu.run(code, write, rax, status),
                trap,
                "{region:x?} {off} {len}"
            );
            assert_eq!(cpu.calls.len(), usize::from(access));
            if trap {
                assert_eq!(cpu.words(), [SENTINEL; 4]);
                return;
            }
            for i in [3, 4, 5, 12, 13, 14, 15] {
                assert_eq!(cpu.r[i], initial[i], "register {i}");
            }
            assert!(cpu.stack.is_empty());
            let mut expected = [SENTINEL; 4];
            expected[..len.min(2) as usize].fill(0);
            if access {
                let r = cpu.calls[0];
                assert_eq!(
                    [r[0], r[1], r[10], r[11], r[12], r[13], r[14]],
                    [
                        0,
                        if write { 0xfc00 } else { 0x7c00 },
                        0,
                        48,
                        width,
                        u64::from(write),
                        (region[0] + off) | LIMIT
                    ]
                );
                if write {
                    assert_eq!(r[15], sample.payload & mask);
                }
                if rax == 0 {
                    expected[0] = status;
                    if !write && status == 0 {
                        expected[1] = sample.response & mask;
                    }
                }
            }
            assert_eq!(cpu.r[0], if access { rax } else { u64::MAX });
            assert_eq!(cpu.words(), expected);
        };
        if sample.base != 0 {
            let off = sample.off & !(width - 1);
            let region = [sample.base, off + width, perm, bit];
            run(region, off, 4, 0, 0, false, true);
            run(region, off, 2, sample.payload, sample.response, false, true);
            return;
        }
        for len in [0, 1, 2, 4] {
            for addr in [0x4000, LIMIT - width] {
                for (rax, status) in [
                    (0, 0),
                    (0, 0x1234),
                    (7, 0),
                    (7, 0x1234),
                    (0, 0x8000_1234_0000_0000),
                    (0x8000_0007_0000_0000, 0),
                    (0x8000_0007_0000_0000, 0x8000_1234_0000_0000),
                ] {
                    run(
                        [addr - width, 2 * width, perm, bit],
                        width,
                        len,
                        rax,
                        status,
                        false,
                        len >= 2,
                    );
                }
            }
            for addr in [LIMIT, LIMIT + width, u64::MAX - 15, u64::MAX - 7] {
                run(
                    [addr, width, perm, bit],
                    0,
                    len,
                    0,
                    0,
                    addr.checked_add(width).is_none(),
                    false,
                );
            }
        }
        for (region, off) in [
            ([0x4000, 16, 3 ^ perm, bit], 0),
            ([0x4000, 16, perm, 15 ^ bit], 0),
            ([0x4000, 16, perm, bit], 24),
            ([0x4000, width - 1, perm, bit], 0),
            ([u64::MAX - 7, 16, perm, bit], 8),
            ([0, 16, perm, bit], 0),
        ] {
            for len in [0, 1, 2, 4] {
                run(region, off, len, 0, 0, true, false);
            }
        }
        if width > 1 {
            for (base, off) in [(0x4001, 0), (0x4000, 1)] {
                run([base, 16, perm, bit], off, 2, 0, 0, true, false);
            }
        }
    };
    trial(Sample {
        base: 0,
        off: 0,
        payload: PAYLOAD,
        response: RESPONSE,
        clobber: 0xbad0_0000_0000_0000,
    });
    for &sample in samples {
        trial(sample);
    }
}
