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
const SNP: &str = "--boot-tee=sev-snp";
const FLAGS: [&str; 3] = ["--release", "--freestanding", "--emit=exe"];
fn build(d: &wasi::Temp, opts: &[&str]) -> Vec<u8> {
    let mut args = vec!["build", "m.sx", "--out", "out", "--no-cache"];
    args.extend(FLAGS);
    args.extend(opts);
    d.run(&args, X86, None);
    fs::read(d.0.join("out/m")).unwrap()
}
#[test]
fn pvh() {
    let d = wasi::temp();
    let src = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/freestanding_vm/main.sx"
    );
    d.run(
        &[
            "build",
            src,
            "--no-cache",
            "--out",
            "out",
            "--release",
            "--freestanding",
            "--emit=exe",
            "--boot-format=pvh",
        ],
        X86,
        None,
    );
    let b = fs::read(d.0.join("out/main")).unwrap();
    assert_eq!(b.len(), 12288);
    assert_eq!(
        sha256::digest(b),
        "304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c"
    );
}
#[test]
fn rejected() {
    const DMA: &str =
        "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}";
    const FORMAT: &str = "--boot-tee is only valid with --boot-format=igvm";
    const TEE: &str = "--boot-format=igvm requires --boot-tee=sev-snp";
    const MODE: &str =
        "requires build --freestanding --release --emit=exe --target=x86_64-unknown-none-elf";
    let d = wasi::temp();
    d.source("fn main(sink root:RootCap){}");
    let reject = |input, flags: &[&str], target, opts: &[&str]| {
        let mut args = vec!["build", input];
        args.extend(flags);
        args.extend(opts);
        d.run(&args, target, Some("\"code\":\"E0604_UNSUPPORTED_TARGET\""))
    };
    for (opts, message) in [
        (&[IGVM][..], TEE),
        (&[SNP], FORMAT),
        (&[IGVM, "--boot-tee=bad"], TEE),
        (&["--boot-format=pvh", "--boot-tee=tdx"], FORMAT),
        (&["--boot-format=pvh", SNP], FORMAT),
        (&["--boot-format=multiboot2", SNP], FORMAT),
    ] {
        assert!(
            reject("m.sx", &FLAGS, X86, opts).contains(message),
            "{opts:?}"
        );
    }
    for flags in [
        &["--dev", "--freestanding", "--emit=exe"][..],
        &["--release", "--emit=exe"],
        &["--release", "--freestanding", "--emit=obj"],
    ] {
        assert!(reject("m.sx", flags, X86, &[IGVM, SNP]).contains(MODE));
    }
    for target in ["aarch64-unknown-none-elf", "x86_64-unknown-linux-gnu"] {
        assert!(reject("m.sx", &FLAGS, target, &[IGVM, SNP]).contains(MODE));
    }
    for bad in ["--boot-dma-shared=1", "--boot-mmio=bad"] {
        let mut args = vec!["build", "m.sx", IGVM, SNP, bad];
        args.extend(FLAGS);
        d.run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
    }
    assert_eq!(
        &build(&d, &[IGVM, SNP, "--boot-mmio=0xfe000000:4096"])[..4],
        b"IGVM"
    );
    d.source(DMA);
    assert_eq!(
        &build(&d, &[IGVM, SNP, "--boot-dma-shared=65536"])[..4],
        b"IGVM"
    );
    let workspace = wasi::temp();
    fs::write(
        workspace.0.join("silex.toml"),
        "[workspace]\nmembers = [\"guest\"]\n",
    )
    .unwrap();
    let member = workspace.0.join("guest");
    fs::create_dir(&member).unwrap();
    for setting in [
        "[boot]\nmmio = [{base=0xfe000000,size=4096}]",
        "[boot]\ndma_shared_bytes = 65536",
        "[build]\nboot_mmio = [{base=0xfe000000,size=4096}]",
        "[build]\ndma_shared_bytes = 65536",
    ] {
        let manifest = format!("[package]\nname = \"guest\"\nversion = \"0.1.0\"\n{setting}\n");
        fs::write(d.0.join("silex.toml"), &manifest).unwrap();
        d.source(if setting.contains("dma_shared_bytes") {
            DMA
        } else {
            "fn main(sink root:RootCap){}"
        });
        fs::copy(d.0.join("m.sx"), member.join("m.sx")).unwrap();
        let error = setting
            .starts_with("[build]")
            .then_some("E0506_INVALID_MANIFEST");
        let mut args = vec!["build", ".", IGVM, SNP];
        args.extend(FLAGS);
        let output = d.run(&args, X86, error);
        assert!(!output.contains("E0604"), "{output}");
        fs::write(member.join("silex.toml"), manifest).unwrap();
        args.extend(["-p", "guest"]);
        let output = workspace.run(&args, X86, error);
        assert!(!output.contains("E0604"), "{output}");
    }
}
#[test]
fn ports() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(r#"export "C" fn ports(copy p:u16,let u:cap Unsafe){pio_out_u8(p,pio_in_u8(p));} fn main(sink root:RootCap){}"#);
    assert!(
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                "--emit=exe",
                IGVM,
                SNP
            ],
            X86,
            Some("E0604_UNSUPPORTED_TARGET")
        )
        .contains("port I/O")
    );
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
const C: u64 = 1 << 51;
const NX: u64 = 1 << 63;
const BASE: u64 = 0x0010_0000;
const P: u64 = 4096;
type Pages<'a> = BTreeMap<u64, (u16, Option<&'a [u8]>)>;
fn parse(b: &[u8]) -> (Pages<'_>, &[u8]) {
    assert_eq!(u32_at(b, 0), 0x4d56_4749);
    assert_eq!(u32_at(b, 4), 1);
    assert_eq!(u32_at(b, 8), 24);
    assert_eq!(u32_at(b, 16) as usize, b.len());
    let end = 24 + u32_at(b, 12) as usize;
    assert_eq!(end % 8, 0);
    let mut headers = b[..end].to_vec();
    headers[20..24].fill(0);
    assert_eq!(crc(&headers), u32_at(b, 20), "IGVM header CRC mismatch");

    assert_eq!((u32_at(b, 24), u32_at(b, 28)), (0x0001, 16));
    assert_eq!(
        &b[32..48],
        &[1, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!((u32_at(b, 48), u32_at(b, 52)), (0x0101, 16));
    assert_eq!((q(b, 56), q(b, 64)), (0x0003_0000, 1));
    let mut pages = Pages::new();
    let mut offsets = BTreeSet::new();
    let mut vp = None;
    let mut pos = 72;
    while pos < end {
        let typ = u32_at(b, pos);
        let len = u32_at(b, pos + 4) as usize;
        let body = &b[pos + 8..pos + 8 + len];
        let gpa = q(body, 0);
        assert_eq!(u32_at(body, 8), 1);
        let off = u32_at(body, 12) as usize;
        let content = (off != 0).then(|| {
            assert!(off >= end && off.is_multiple_of(4096) && offsets.insert(off));
            &b[off..off + 4096]
        });
        match typ {
            0x0302 => {
                assert_eq!(len, 24);
                assert_eq!(gpa % P, 0);
                assert!((0x0010_0000..0x0100_0000).contains(&gpa));
                assert_eq!(u32_at(body, 16), 0);
                assert_eq!(u16_at(body, 22), 0);
                let kind = u16_at(body, 20);
                assert!(kind <= 2);
                if kind != 0 {
                    assert_eq!(off, 0);
                }
                assert!(pages.insert(gpa, (kind, content)).is_none());
            }
            0x0304 => {
                assert_ne!(len, 16);
                assert_eq!(len, 20);
                assert_eq!(gpa, 0xffff_ffff_f000);
                assert_eq!(u32_at(body, 16), 0);
                assert_eq!(&b[pos + 28..pos + 32], &[0; 4]);
                assert!(vp.replace(content.unwrap()).is_none());
            }
            _ => panic!("unexpected directive {typ:x}"),
        }
        pos += 8 + len.next_multiple_of(8);
    }
    assert_eq!(pos, end);
    assert_eq!(
        offsets.into_iter().collect::<Vec<_>>(),
        (end.next_multiple_of(4096)..b.len())
            .step_by(4096)
            .collect::<Vec<_>>()
    );
    (pages, vp.unwrap())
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
    let page = pages[&table].1.unwrap();
    for (i, entry) in page.chunks_exact(8).enumerate() {
        let raw = q(entry, 0);
        if raw == 0 {
            continue;
        }
        assert_eq!(raw & (C | 1), C | 1);
        let va = prefix | ((i as u64) << shift);
        let addr = raw & !(C | NX | 0xfff);
        if shift == 12 {
            assert_eq!(addr, va);
            assert!(leaves.insert(va, raw ^ addr).is_none());
        } else {
            assert_eq!(raw, addr | C | 3);
            walk(pages, addr, shift - 9, va, tables, leaves);
        }
    }
}

fn check_vmsa(v: &[u8], root: u64, idt: u64, stack: u64) {
    let mut expected = [0u8; 4096];
    for i in 0..6 {
        let segment = if i == 1 {
            0xffff_ffff_029b_0008u64
        } else {
            0xffff_ffff_0093_0010
        };
        expected[i * 16..i * 16 + 8].copy_from_slice(&segment.to_le_bytes());
    }
    for (o, value) in [
        (0x60, 23 << 32),
        (0x68, idt + 512),
        (0x80, 511 << 32),
        (0x88, idt),
        (0xd0, 0x1d00),
        (0x148, 0x0660),
        (0x150, root | C),
        (0x158, 0x8001_0033),
        (0x160, 0x0400),
        (0x168, 0xffff_0ff0),
        (0x170, 2),
        (0x178, BASE),
        (0x1d8, stack),
        (0x268, 0x0007_0406_0007_0406),
        (0x3b0, 1),
        (0x3e8, 1),
        (0x408, 0x1f80),
        (0x410, 0x37f),
    ] {
        expected[o..o + 8].copy_from_slice(&value.to_le_bytes());
    }
    assert_eq!(q(v, 0xd0) & 1, 0);
    assert_eq!(q(v, 0x150) & C, C);
    assert_eq!(q(v, 0x1d8) % 16, 0);
    for (i, (&a, &b)) in v.iter().zip(&expected).enumerate() {
        assert_eq!(a, b, "VMSA byte {i:#x}");
    }
}

fn inspect(b: &[u8], has_data: bool, stack_pages: u64) -> &[u8] {
    let (pages, v) = parse(b);
    // Both small fixtures have one executable page and one read-only page.
    let guard = BASE + 2 * P;
    let stack = guard + P;
    let top = stack + stack_pages * P;
    let root = top + if has_data { 2 * P } else { 0 };
    let idt = root + 11 * P;
    check_vmsa(v, root, idt, top);
    let mut tables = BTreeSet::new();
    let mut leaves = BTreeMap::new();
    walk(&pages, q(v, 0x150) & !C, 39, 0, &mut tables, &mut leaves);
    assert_eq!(tables, (root..idt).step_by(4096).collect());
    assert!(!pages.contains_key(&guard) && !leaves.contains_key(&guard));
    assert!(pages.keys().eq(leaves.keys()));
    assert!(
        pages
            .keys()
            .copied()
            .eq((BASE..idt + 3 * P).step_by(4096).filter(|&a| a != guard))
    );
    for (&addr, &(kind, data)) in &pages {
        let flags = if addr == BASE {
            C | 1
        } else if (stack..root).contains(&addr) {
            C | NX | 3
        } else {
            C | NX | 1
        };
        assert_eq!(leaves[&addr], flags, "page {addr:#x}");
        let special = if addr > idt { (addr - idt) / P } else { 0 };
        assert_eq!(u64::from(kind), special);
        assert_eq!(
            data.is_none(),
            special != 0 || (stack..top).contains(&addr) || (has_data && addr == top + P)
        );
    }
    let descriptors = pages[&idt].1.unwrap();
    assert_eq!(q(descriptors, 512), 0);
    assert_eq!(q(descriptors, 520), 0x00af_9b00_0000_ffff);
    assert_eq!(q(descriptors, 528), 0x00cf_9300_0000_ffff);
    for gate in descriptors[..512].chunks_exact(16) {
        assert_eq!(u16_at(gate, 2), 8);
        assert_eq!(&gate[4..6], &[0, 0x8e]);
        assert_eq!(u32_at(gate, 12), 0);
        let target = u64::from(u16_at(gate, 0))
            | (u64::from(u16_at(gate, 6)) << 16)
            | (u64::from(u32_at(gate, 8)) << 32);
        assert_eq!(target, BASE + 5);
    }
    let code = pages[&BASE].1.unwrap();
    assert_eq!(code[0], 0xe8);
    let main = 5i32.checked_add(u32_at(code, 1).cast_signed()).unwrap();
    assert!((1024..4096).contains(&main));
    assert_eq!(
        &code[5..25],
        &[
            0xb9, 0x30, 1, 1, 0xc0, 0xb8, 0, 1, 0, 0, 0x31, 0xd2, 0x0f, 0x30, 0xf3, 0x0f, 1, 0xd9,
            0xeb, 0xfe
        ]
    );
    assert!(!code[..25].contains(&0xf4));
    assert!(code[25..1024].iter().all(|&x| x == 0));
    if has_data {
        assert_eq!(
            q(pages[&top].1.unwrap(), 0),
            BASE + u64::try_from(main).unwrap()
        );
        assert_eq!(q(pages[&(BASE + P)].1.unwrap(), 0), 0x1234_5678);
    }
    code
}

#[test]
#[should_panic(expected = "IGVM header CRC mismatch")]
fn rejects_tampered_header() {
    let d = wasi::temp();
    d.source("fn main(sink root:RootCap){}");
    let mut image = build(&d, &[IGVM, SNP]);
    image[32] ^= 1;
    parse(&image);
}

#[test]
fn image() {
    let d = wasi::temp();
    d.source("fn main(sink root:RootCap)->i32{42i32}");
    let b = build(&d, &[IGVM, SNP]);
    let code = inspect(&b, false, 5);
    let repeat = build(&d, &[IGVM, SNP]);
    assert_eq!(sha256::digest(b.clone()), sha256::digest(repeat));
    d.source("fn main(sink root:RootCap)->i32{43i32}");
    let changed = build(&d, &[IGVM, SNP]);
    assert_ne!(&code[1024..], &inspect(&changed, false, 5)[1024..]);
    fs::write(d.0.join("stub.bin"), &code[..25]).unwrap();
    assemble(&d, ".text\n.incbin \"stub.bin\"\n");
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
    .chain([PathBuf::from("objdump")])
    .find_map(|tool| {
        Command::new(tool)
            .current_dir(&d.0)
            .args(["-d", "test.o"])
            .output()
            .ok()
            .filter(|o| o.status.success())
    })
    .unwrap_or_else(|| panic!("no working disassembler for {X86}"));
    let text = String::from_utf8(asm.stdout).unwrap();
    assert!(text.contains("wrmsr") && !text.contains("hlt"), "{text}");
}
fn assemble(d: &wasi::Temp, src: &str) {
    fs::write(d.0.join("test.s"), src).unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .env("TMPDIR", &d.0)
            .args(["-target", X86, "-c", "test.s", "-o", "test.o"])
            .status()
            .unwrap()
            .success()
    );
}
#[test]
fn writable_sections() {
    use silex_codegen_mlir::boot_image::{Format, build};
    let d = wasi::temp();
    assemble(
        &d,
        r#"
 .text
 .globl silex_main
 .type silex_main,@function
 silex_main:
 ret
 .size silex_main,.-silex_main
 .section .rodata,"a"
 .quad 0x12345678
 .data
 .quad silex_main
 .bss
 .zero 32
 "#,
    );
    let objects = [("test".into(), fs::read(d.0.join("test.o")).unwrap())];
    for (limit, n) in [(16384, 5), (2 << 20, 513)] {
        let image = build(&objects, Format::IgvmSevSnp, limit).unwrap();
        inspect(&image, true, n);
    }
    // Code, rodata, guard, return addresses, data, BSS, 11 tables, IDT, secrets, CPUID.
    let limit = 16 << 20;
    let max_stack = limit - BASE - (6 + 11 + 3) * P;
    let image = build(&objects, Format::IgvmSevSnp, max_stack).unwrap();
    inspect(&image, true, max_stack / P + 1);
    let (pages, _) = parse(&image);
    assert_eq!(pages[&(limit - 2 * P)].0, 1);
    assert_eq!(pages[&(limit - P)].0, 2);
    assert_eq!(
        build(&objects, Format::IgvmSevSnp, max_stack + P).unwrap_err(),
        "boot memory limit exceeded"
    );
    for limit in [0, 16 << 20, u64::MAX] {
        assert!(build(&objects, Format::IgvmSevSnp, limit).is_err());
    }
}
