#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    process::Command,
};
const X86: &str = "x86_64-unknown-none-elf";
const IGVM: &str = "--boot-format=igvm";
const TDX: &str = "--boot-tee=tdx";
const SNP: &str = "--boot-tee=sev-snp";
fn example(opts: &[&str]) -> Vec<u8> {
    let d = wasi::temp();
    let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .env("SILEX_CACHE_DIR", "")
        .env("TMPDIR", &d.0)
        .args([
            "build",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/freestanding_vm/main.sx"
            ),
            "--release",
            "--freestanding",
            "--emit=exe",
            "--target",
            X86,
            "--out",
            "out",
            "--no-cache",
        ])
        .args(opts)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    fs::read(d.0.join("out/main")).unwrap()
}
#[test]
fn baselines() {
    for (opts, size, hash) in [
        (
            &["--boot-format=pvh"][..],
            12288,
            "304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c",
        ),
        (
            &[IGVM, SNP],
            65536,
            "b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4",
        ),
    ] {
        let b = example(opts);
        assert_eq!(b.len(), size);
        assert_eq!(sha256::digest(b), hash);
    }
}
#[test]
fn tdx_image() {
    let b = example(&[IGVM, TDX]);
    assert_eq!(b.len(), 65536);
    assert_eq!(b, example(&[IGVM, TDX]));
    inspect(&b);
    assert_eq!(
        sha256::digest(b),
        "65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea"
    );
}

const UNSUPPORTED: &str = "\"code\":\"E0604_UNSUPPORTED_TARGET\"";
fn reject(d: &wasi::Temp, input: &str, target: &str, opts: &[&str], code: &str, needle: &str) {
    let mut args = vec!["build", input, "--no-cache", "--freestanding", "--emit=exe"];
    args.extend(opts);
    let output = d.run(&args, target, Some(code));
    for diag in output.split("\"code\":").skip(1) {
        assert!(
            diag.starts_with(code.trim_start_matches("\"code\":")),
            "{output}"
        );
    }
    assert!(
        output.contains(needle),
        "expected {needle:?} in {output}"
    );
}
#[test]
fn invalid_modes_and_entry() {
    let d = wasi::temp();
    d.source("fn main(sink root:RootCap){}");
    for (opts, needle) in [
        (&["--dev", IGVM, TDX][..], "requires build --freestanding"),
        (&["--release", TDX], "--boot-format=igvm"),
        (&["--release", IGVM, "--boot-tee=unknown"], "--boot-tee"),
    ] {
        reject(&d, "m.sx", X86, opts, UNSUPPORTED, needle);
    }
    reject(
        &d,
        "m.sx",
        "aarch64-unknown-none-elf",
        &["--release", IGVM, TDX],
        UNSUPPORTED,
        "requires build --freestanding",
    );
    d.source("fn main(){}");
    reject(
        &d,
        "m.sx",
        X86,
        &["--release", IGVM, TDX],
        "\"code\":\"E0607_BINARY_VERIFY_FAILED\"",
        "main",
    );
}
#[test]
fn shared_windows() {
    const DMA: &str =
        "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}";
    const ROOT: &str = "fn main(sink root:RootCap){}";
    for tee in [TDX, SNP] {
        let d = wasi::temp();
        for flag in ["--boot-mmio=0xfe000000:4096", "--boot-dma-shared=4096"] {
            d.source(if flag.contains("dma") { DMA } else { ROOT });
            d.run(
                &[
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--emit=exe",
                    IGVM,
                    tee,
                    flag,
                ],
                X86,
                None,
            );
        }
        for setting in [
            "[boot]\nmmio = [{base=0xfe000000,size=4096}]",
            "[boot]\ndma_shared = 4096",
            "[boot]\ndma_shared_bytes = 4096",
            "[build]\nboot_mmio = [{base=0xfe000000,size=4096}]",
            "[build]\ndma_shared_bytes = 4096",
        ] {
            fs::write(
                d.0.join("silex.toml"),
                format!("[package]\nname = \"m\"\nversion = \"0.1.0\"\n{setting}\n"),
            )
            .unwrap();
            d.source(if setting.contains("dma_shared_bytes") {
                DMA
            } else {
                ROOT
            });
            if setting.starts_with("[build]") || setting.contains("dma_shared =") {
                reject(
                    &d,
                    ".",
                    X86,
                    &["--release", IGVM, tee],
                    "\"code\":\"E0506_INVALID_MANIFEST\"",
                    "unknown",
                );
            } else {
                d.run(
                    &[
                        "build",
                        ".",
                        "--release",
                        "--freestanding",
                        "--emit=exe",
                        IGVM,
                        tee,
                    ],
                    X86,
                    None,
                );
            }
        }
    }
}
#[test]
fn imported_ports() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(r#"import helper {io}; export "C" fn wrapper(copy p:u16,let u:cap Unsafe){io(p,u);} fn main(sink root:RootCap){}"#);
    for operation in ["let v=pio_in_u8(p);", "pio_out_u8(p,0u8);"] {
        fs::write(
            d.0.join("helper.sx"),
            format!("module helper pub fn io(copy p:u16,let u:cap Unsafe){{{operation}}}"),
        )
        .unwrap();
        for tee in [SNP, TDX] {
            reject(
                &d,
                ".",
                X86,
                &["--release", IGVM, tee],
                UNSUPPORTED,
                "port I/O",
            );
        }
    }
}
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn q(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn crc(headers: &[u8]) -> u32 {
    // Use a byte lookup table independently of the writer's bit loop.
    let lut: [u32; 256] = std::array::from_fn(|i| {
        let mut r = u32::try_from(i).unwrap();
        for _ in 0..8 {
            r = if r & 1 == 0 {
                r >> 1
            } else {
                (r >> 1) ^ 0xedb8_8320
            };
        }
        r
    });
    !headers.iter().fold(u32::MAX, |r, &b| {
        (r >> 8) ^ lut[((r ^ u32::from(b)) & 255) as usize]
    })
}

const BASE: u64 = 0x10_0000;
const P: u64 = 4096;
const BFV: u64 = 0xffff_f000;
const NX: u64 = 1 << 63;
type Pages<'a> = BTreeMap<u64, Option<&'a [u8]>>;
fn parse(b: &[u8]) -> Pages<'_> {
    assert_eq!(&b[..4], b"IGVM");
    assert_eq!(
        (u32_at(b, 4), u32_at(b, 8), u32_at(b, 16) as usize),
        (1, 24, b.len())
    );
    let end = 24 + u32_at(b, 12) as usize;
    let mut headers = b[..end].to_vec();
    headers[20..24].fill(0);
    assert_eq!(crc(&headers), u32_at(b, 20));
    assert_eq!((u32_at(b, 24), u32_at(b, 28), u32_at(b, 32)), (1, 16, 1));
    assert_eq!(&b[36..40], &[0, 3, 1, 0]);
    assert_eq!(q(b, 40), 1 << 47);
    assert_eq!(
        (u32_at(b, 48), u32_at(b, 52), q(b, 56), q(b, 64)),
        (0x101, 16, 2, 1)
    );
    let mut pages = Pages::new();
    let mut offsets = BTreeSet::new();
    assert_eq!((end - 72) % 32, 0);
    for h in b[72..end].chunks_exact(32) {
        // Only measured NORMAL PAGE_DATA is allowed, including zero pages.
        assert_eq!((u32_at(h, 0), u32_at(h, 4)), (0x302, 24));
        assert_eq!((u32_at(h, 16), q(h, 24)), (1, 0));
        let gpa = q(h, 8);
        assert_eq!(gpa % P, 0);
        assert!(gpa == BFV || (BASE..0x100_0000).contains(&gpa));
        let off = u32_at(h, 20) as usize;
        let page = (off != 0).then(|| {
            assert!(off >= end && off.is_multiple_of(4096) && offsets.insert(off));
            &b[off..off + 4096]
        });
        assert!(pages.insert(gpa, page).is_none());
    }
    assert!(
        offsets
            .into_iter()
            .eq((end.next_multiple_of(4096)..b.len()).step_by(4096))
    );
    pages
}
fn walk(
    pages: &Pages,
    table: u64,
    shift: u32,
    prefix: u64,
    tables: &mut BTreeSet<u64>,
    leaves: &mut BTreeMap<u64, u64>,
) {
    assert!(tables.insert(table));
    let page = pages[&table].unwrap();
    for (i, entry) in page.chunks_exact(8).enumerate() {
        let raw = q(entry, 0);
        if raw == 0 {
            continue;
        }
        assert_eq!(raw & ((1 << 47) | 1), 1);
        let va = prefix | ((i as u64) << shift);
        let addr = raw & !(NX | 0xfff);
        if shift == 12 {
            assert_eq!(addr, va);
            assert!(leaves.insert(va, raw ^ addr).is_none());
        } else {
            assert_eq!(raw, addr | 3);
            walk(pages, addr, shift - 9, va, tables, leaves);
        }
    }
}

fn assemble(d: &wasi::Temp, source: &str, triple: &str) {
    fs::write(d.0.join("test.s"), source).unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .env("TMPDIR", &d.0)
            .args(["-target", triple, "-c", "test.s", "-o", "test.o"])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn writable_sections() {
    use silex_codegen_mlir::boot_image::{Format, Windows, build, build_with_windows};
    let d = wasi::temp();
    assemble(
        &d,
        r"
    .text
    .globl silex_main
    .type silex_main,@function
    silex_main:
    ret
    .size silex_main,.-silex_main
    .data
    .quad 0x12345678
    .bss
    .zero 32
    ",
        X86,
    );
    let objects = [("test".into(), fs::read(d.0.join("test.o")).unwrap())];
    let image = build(&objects, Format::IgvmTdx, 2 << 20).unwrap();
    let pages = parse(&image);
    let root = u64::from(u32_at(pages[&BASE].unwrap(), 19));
    let mut leaves = BTreeMap::new();
    walk(&pages, root, 39, 0, &mut BTreeSet::new(), &mut leaves);
    let guard = BASE + 2 * P;
    assert!(!pages.contains_key(&guard) && !leaves.contains_key(&guard));
    let data = guard + 514 * P;
    assert_eq!(root, data + 2 * P);
    assert_eq!(q(pages[&data].unwrap(), 0), 0x1234_5678);
    for addr in (guard + P..root).step_by(4096) {
        assert_eq!(leaves[&addr], NX | 3);
        assert_eq!(pages[&addr].is_some(), addr == data);
    }
    // Exact 16 MiB memory limit fit, one page over, invalid stack sizes, and library window guard.
    let limit = 16 << 20;
    let max_stack = limit - BASE - (6 + 11 + 1) * P;
    let max_image = build(&objects, Format::IgvmTdx, max_stack).unwrap();
    let max_pages = parse(&max_image);
    assert!(max_pages.contains_key(&(limit - P)));
    assert_eq!(
        build(&objects, Format::IgvmTdx, max_stack + P).unwrap_err(),
        "boot memory limit exceeded"
    );
    for bad_stack in [0, 16 << 20, u64::MAX] {
        assert!(build(&objects, Format::IgvmTdx, bad_stack).is_err());
    }
    let mut dma_win = Windows::default();
    dma_win.set_dma(4096).unwrap();
    let image = build_with_windows(&objects, Format::IgvmTdx, 16384, dma_win).unwrap();
    let pages = parse(&image);
    let root = u64::from(u32_at(pages[&BASE].unwrap(), 19));
    for addr in [root - 3 * P, root - 2 * P, root - P] {
        assert!(!pages.contains_key(&addr));
    }
    assert_eq!(
        build_with_windows(&objects, Format::IgvmTdx, max_stack, dma_win).unwrap_err(),
        "boot memory limit exceeded"
    );
}

fn disassemble(d: &wasi::Temp, code: &[u8], triple: &str) -> Vec<String> {
    // LLVM -m selects Mach-O. Set the ELF machine via the assembler triple.
    fs::write(d.0.join("stub.bin"), code).unwrap();
    assemble(d, ".text\n.incbin \"stub.bin\"\n", triple);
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
            .args([
                "-d",
                "--no-show-raw-insn",
                "--x86-asm-syntax=intel",
                "--print-imm-hex",
                "test.o",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
    })
    .unwrap_or_else(|| panic!("no working disassembler for {X86}"));
    let text = String::from_utf8(asm.stdout).unwrap();

    assert!(!text.contains("hlt") && !text.contains("wrmsr"), "{text}");
    text.lines()
        .filter_map(|line| {
            let (addr, op) = line.trim().split_once(':')?;
            usize::from_str_radix(addr, 16).ok()?;
            Some(
                op.split(" <")
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .replace("lgdtd ", "lgdt "),
            )
        })
        .collect()
}
fn inspect(b: &[u8]) {
    let pages = parse(b);
    let code = pages[&BASE].unwrap();
    let reset = pages[&BFV].unwrap();
    let root = u64::from(u32_at(code, 19));
    let idt = root + 11 * P;
    let mut tables = BTreeSet::new();
    let mut leaves = BTreeMap::new();
    walk(&pages, root, 39, 0, &mut tables, &mut leaves);
    assert_eq!(tables, (root..idt).step_by(4096).collect());
    let desc = pages[&idt].unwrap();
    assert_eq!(u16_at(desc, 536), 23);
    // The example has one text page, one rodata page, and five stack pages.
    let guard = BASE + 2 * P;
    let stack = guard + P;
    let top = stack + 5 * P;
    assert_eq!(root, top);
    assert_eq!(top % 16, 0);
    assert!(!pages.contains_key(&guard) && !leaves.contains_key(&guard));
    assert!(!leaves.contains_key(&BFV));
    assert!(
        pages.keys().copied().eq((BASE..=idt)
            .step_by(4096)
            .filter(|&a| a != guard)
            .chain([BFV]))
    );
    assert!(leaves.keys().eq(pages.range(..BFV).map(|(a, _)| a)));
    for (&addr, &flags) in &leaves {
        let zero = (stack..top).contains(&addr);
        assert_eq!(pages[&addr].is_none(), zero);
        assert_eq!(
            flags,
            if addr == BASE {
                1
            } else if zero {
                NX | 3
            } else {
                NX | 1
            }
        );
    }
    assert_eq!(q(desc, 512), 0);
    assert_eq!(q(desc, 520), 0x00af_9b00_0000_ffff);
    assert_eq!(q(desc, 528), 0x00cf_9300_0000_ffff);
    assert_eq!(u64::from(u32_at(desc, 538)), idt + 512);
    assert_eq!((u16_at(desc, 544), q(desc, 546)), (511, idt));
    let entry = usize::try_from(u64::from(u32_at(code, 38)) - BASE).unwrap();
    assert_eq!(entry, 44);
    let fatal = BASE + entry as u64 + 0x59;
    for g in desc[..512].chunks_exact(16) {
        let target = u64::from(u16_at(g, 0))
            | (u64::from(u16_at(g, 6)) << 16)
            | (u64::from(u32_at(g, 8)) << 32);
        assert_eq!(target, fatal);
        assert_eq!(&g[2..6], &[8, 0, 0, 0x8e]);
        assert_eq!(u32_at(g, 12), 0);
    }
    let d = wasi::temp();
    let i386 = "i386-unknown-none-elf";
    assert!(
        reset[..0xff0]
            .iter()
            .chain(&reset[0xff5..])
            .all(|&b| b == 0xcc)
    );
    assert_eq!(reset[0xff0], 0xe9);
    assert_eq!(
        u64::from(0xffff_fff5u32.wrapping_add(u32_at(reset, 0xff1))),
        BASE
    );
    let bfv = disassemble(&d, reset, i386);
    assert!(bfv[0xff0].starts_with("jmp "));
    assert_eq!(
        disassemble(&d, &code[..entry], i386),
        [
            "lgdt [0x113218]",
            "mov eax, cr4",
            "or eax, 0x620",
            "mov cr4, eax",
            "mov eax, 0x108000",
            "mov cr3, eax",
            "mov eax, cr0",
            "or eax, 0x80010000",
            "mov cr0, eax",
            "ljmp 0x8, 0x10002c",
        ]
    );
    let long = &code[entry..entry + 0x73];
    assert!(code[entry + 0x73..1024].iter().all(|&b| b == 0));
    assert_eq!(&long[0x27..0x2b], &[0x66, 0x0f, 1, 0xcc]);
    assert_eq!(&long[0x6c..], &[0x66, 0x0f, 1, 0xcc, 0xfa, 0xeb, 0xfe]);
    // Branch targets are relative to the start of the disassembled slice.
    // The call at +0x54 ends at the first instruction of ReportFatalError.
    let ops = disassemble(&d, long, X86);
    assert_eq!(
        ops,
        [
            "mov ax, 0x10",
            "mov ds, eax",
            "mov es, eax",
            "mov ss, eax",
            "lidt [0x113220]",
            "mov eax, 0x1",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "tdcall",
            "test r9d, r9d",
            "jne 0x70",
            "test rax, rax",
            "jne 0x59",
            "and ecx, 0x3f",
            "cmp ecx, 0x30",
            "jne 0x59",
            "test edx, 0x1",
            "jne 0x59",
            "test edx, 0x10000000",
            "je 0x59",
            "mov rsp, 0x108000",
            "call 0x424",
            "xor eax, eax",
            "mov ecx, 0x1c00",
            "xor r10d, r10d",
            "mov r11d, 0x10003",
            "xor r12d, r12d",
            "tdcall",
            "cli",
            "jmp 0x71",
        ]
    );
}
