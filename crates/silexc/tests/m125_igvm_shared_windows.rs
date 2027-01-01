#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::fs;
const X86: &str = "x86_64-unknown-none-elf";
const TEES: [&str; 2] = ["--boot-tee=sev-snp", "--boot-tee=tdx"];
const FLAGS: [&str; 4] = ["--release", "--freestanding", "--emit=exe", "--no-cache"];
const DMA: &str =
    "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}";
fn build(d: &wasi::Temp, input: &str, tee: &str, opts: &[&str]) -> Vec<u8> {
    let mut args = vec!["build", input, "--out", "out", "--boot-format=igvm", tee];
    args.extend(FLAGS);
    args.extend(opts);
    d.run(&args, X86, None);
    fs::read(d.0.join("out/m")).unwrap()
}
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
use std::collections::{BTreeMap, BTreeSet};

const SIMPLE: &str = "fn main(sink root:RootCap){}";
const BASE: u64 = 0x0010_0000;
const P: u64 = 4096;
const TOP: u64 = BASE + 8 * P;
const C: u64 = 1 << 51;
const SHARED: u64 = 1 << 47;
const NX: u64 = 1 << 63;
const BFV: u64 = 0xffff_f000;
const LOW: u64 = 0xfeb0_0000;
const HIGH: u64 = 0x1_0000_0000;
const FAR: u64 = 0x100_0000_0000;
fn dword(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn q(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

type Pages<'a> = BTreeMap<u64, Option<&'a [u8]>>;
fn parse(b: &[u8], tdx: bool) -> (Pages<'_>, Option<&[u8]>) {
    assert_eq!(&b[..4], b"IGVM");
    assert_eq!(
        (dword(b, 4), dword(b, 8), dword(b, 16) as usize),
        (1, 24, b.len())
    );
    let end = 24 + dword(b, 12) as usize;
    let mut crc = !0u32;
    for (i, &byte) in b[..end].iter().enumerate() {
        if !(20..24).contains(&i) {
            crc ^= u32::from(byte);
        }
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    assert_eq!(!crc, dword(b, 20));
    assert_eq!((dword(b, 24), dword(b, 28), dword(b, 32)), (1, 16, 1));
    assert_eq!(
        (b[37], b[38], q(b, 40)),
        if tdx { (3, 1, SHARED) } else { (2, 1, 0) }
    );
    assert_eq!(
        (dword(b, 48), dword(b, 52), q(b, 56), q(b, 64)),
        (0x101, 16, if tdx { 2 } else { 0x30000 }, 1)
    );
    let mut pages = Pages::new();
    let mut vp = None;
    let mut offsets = BTreeSet::new();
    assert_eq!((end - 72) % 32, 0);
    for h in b[72..end].chunks_exact(32) {
        let addr = q(h, 8);
        assert_eq!((addr % P, dword(h, 16)), (0, 1));
        let off = dword(h, 20) as usize;
        let data = (off != 0).then(|| {
            assert!(off >= end && off.is_multiple_of(4096) && offsets.insert(off));
            &b[off..off + 4096]
        });
        match (dword(h, 0), dword(h, 4)) {
            (0x302, 24) => {
                assert_eq!(dword(h, 24), 0);
                let kind = dword(h, 28);
                if kind != 0 {
                    assert!(!tdx && data.is_none() && matches!(kind, 1 | 2));
                }
                assert!(pages.insert(addr, data).is_none());
            }
            (0x304, 20) => {
                assert!(!tdx && vp.is_none() && addr == 0xffff_ffff_f000);
                vp = Some(data.unwrap());
            }
            other => panic!("unexpected directive {other:?}"),
        }
    }
    assert_eq!(vp.is_none(), tdx);
    assert!(
        offsets
            .into_iter()
            .eq((end.next_multiple_of(4096)..b.len()).step_by(4096))
    );
    (pages, vp)
}

#[derive(Default)]
struct Walk {
    tables: BTreeSet<u64>,
    leaves: BTreeMap<u64, u64>,
}
impl Walk {
    fn visit(&mut self, pages: &Pages, table: u64, shift: u32, prefix: u64, private: u64) {
        assert!(self.tables.insert(table));
        for (i, slot) in pages[&table].unwrap().chunks_exact(8).enumerate() {
            let raw = q(slot, 0);
            if raw == 0 {
                continue;
            }
            let va = prefix | (i as u64) << shift;
            assert!(va < SHARED);
            if shift == 12 {
                // Comparing the entire raw PTE below also rejects any nonidentity
                // alias, reserved bit, wrong privacy tag or cache attribute.
                assert_ne!(raw & 1, 0);
                assert!(raw & 2 == 0 || raw & NX != 0);
                assert!(self.leaves.insert(va, raw).is_none());
            } else {
                // All ancestors are RW, executable and private. Thus the leaf
                // permissions are exactly the effective permissions.
                let child = raw & !(private | 0xfff);
                assert!(child < 16 << 20);
                assert_eq!(raw, child | private | 3);
                self.visit(pages, child, shift - 9, va, private);
            }
        }
    }
}

fn entry(code: &[u8], vp: Option<&[u8]>, dma: u64) -> (u64, u64, usize) {
    let (root, idt, mut pos) = if let Some(v) = vp {
        assert_eq!(q(v, 0x178), BASE);
        assert_eq!(q(v, 0x1d8), TOP);
        assert_eq!(q(v, 0xd0) & (1 << 11), 1 << 11);
        assert_eq!(q(v, 0x268), 0x0007_0406_0007_0406);
        assert_eq!(q(v, 0x150) & C, C);
        (q(v, 0x150) ^ C, q(v, 0x88), 0)
    } else {
        // TDX inherits EFER.LME/NXE and reset PAT from the VMM. Pin the
        // transition through TDG.VP.INFO, including all branches before RSP.
        assert_eq!(&code[..3], &[0x0f, 1, 0x15]);
        let idt = u64::from(dword(code, 3)) - 536;
        assert_eq!(
            &code[7..19],
            &[15, 32, 224, 13, 32, 6, 0, 0, 15, 34, 224, 184]
        );
        let root = u64::from(dword(code, 19));
        assert_eq!(
            &code[23..38],
            &[15, 34, 216, 15, 32, 192, 13, 0, 0, 1, 128, 15, 34, 192, 234]
        );
        assert_eq!(u64::from(dword(code, 38)), BASE + 44);
        assert_eq!(
            &code[42..58],
            &[
                8, 0, 102, 184, 16, 0, 142, 216, 142, 192, 142, 208, 15, 1, 28, 37
            ]
        );
        assert_eq!(u64::from(dword(code, 58)), idt + 544);
        assert_eq!(
            &code[62..87],
            &[
                184, 1, 0, 0, 0, 49, 201, 49, 210, 69, 49, 192, 69, 49, 201, 69, 49, 210, 69, 49,
                219, 102, 15, 1, 204
            ]
        );
        let fatal = if dma == 0 { 153 } else { 394 };
        let mut at = 87;
        for (check, target) in [
            (&[0x45, 0x85, 0xc9, 0x0f, 0x85][..], fatal + 23),
            (&[0x48, 0x85, 0xc0, 0x0f, 0x85], fatal),
            (&[0x83, 0xe1, 0x3f, 0x83, 0xf9, 48, 0x0f, 0x85], fatal),
            (&[0xf7, 0xc2, 1, 0, 0, 0, 0x0f, 0x85], fatal),
            (&[0xf7, 0xc2, 0, 0, 0, 16, 0x0f, 0x84], fatal),
        ] {
            assert_eq!(&code[at..at + check.len()], check);
            at += check.len();
            assert_eq!(at + 4 + dword(code, at) as usize, target);
            at += 4;
        }
        assert_eq!(&code[at..at + 3], &[72, 199, 196]);
        assert_eq!(u64::from(dword(code, at + 3)), TOP);
        (root, idt, at + 7)
    };
    if dma != 0 {
        assert_eq!(&code[pos..pos + 2], &[0x49, 0xb8]);
        assert_eq!(q(code, pos + 2), TOP + P);
        assert_eq!(&code[pos + 10..pos + 12], &[0x49, 0xb9]);
        if vp.is_some() {
            assert_eq!(q(code, pos + 12), dma / P);
            pos += 104; // PSC through register clearing
        } else {
            assert_eq!(q(code, pos + 12), dma);
            assert_eq!(code[pos + 20], 0xbb);
            assert_eq!(u64::from(dword(code, pos + 21)), dma / P * 4 + 16);
            pos += 226; // MapGPA through register clearing
        }
        for (op, val) in [(0xbf, TOP + P), (0xbe, dma), (0xba, TOP + P)] {
            assert_eq!(code[pos], op);
            assert_eq!(u64::from(dword(code, pos + 1)), val);
            pos += 5;
        }
    }
    assert_eq!(code[pos], 0xe8);
    let handler = pos + 5;
    let main = handler
        .checked_add_signed(dword(code, pos + 1).cast_signed() as isize)
        .unwrap();
    assert!(
        matches!(main, 0x446 | 0x448 | 0x450),
        "unexpected silex_main offset {main:#x}"
    );
    assert_eq!(code[main], 0xc3); // empty fixture main
    let terminate: &[u8] = if vp.is_some() {
        &[
            0xb9, 0x30, 1, 1, 0xc0, 0xb8, 0, 1, 0, 0, 0x31, 0xd2, 15, 48, 243, 15, 1, 217, 235, 254,
        ]
    } else {
        &[
            49, 192, 185, 0, 28, 0, 0, 69, 49, 210, 65, 187, 3, 0, 1, 0, 69, 49, 228, 102, 15, 1,
            204, 250, 235, 254,
        ]
    };
    assert_eq!(&code[handler..handler + terminate.len()], terminate);
    (root, idt, handler)
}

fn inspect(b: &[u8], tee: &str, dma: u64, mmio: &[(u64, u64)]) {
    let tdx = tee == TEES[1];
    let (private, shared) = if tdx { (0, SHARED) } else { (C, 0) };
    let (pages, vp) = parse(b, tdx);
    let (root, idt, handler) = entry(pages[&BASE].unwrap(), vp, dma);
    assert_eq!(root, if dma == 0 { TOP } else { TOP + dma + 2 * P });
    assert!((root + 4 * P..=root + 64 * P).contains(&idt));
    let desc = pages[&idt].unwrap();
    if tdx {
        assert_eq!(q(desc, 546), idt);
        let reset = pages[&BFV].unwrap();
        assert_eq!(reset[0xff0], 0xe9);
        assert_eq!(
            u64::from(0xffff_fff5u32.wrapping_add(dword(reset, 0xff1))),
            BASE
        );
    }
    for (vector, gate) in desc[..512].chunks_exact(16).enumerate() {
        let target = (q(gate, 0) & 65535) | (q(gate, 0) >> 48) << 16 | q(gate, 8) << 32;
        let offset = match (tdx, vector) {
            (true, 20) => 26,
            (false, 29) => 20,
            _ => 0,
        };
        assert_eq!(target, BASE + handler as u64 + offset);
        assert_eq!(&gate[2..6], &[8, 0, 0, 0x8e]);
    }
    let mut walk = Walk::default();
    walk.visit(&pages, root, 39, 0, private);
    assert_eq!(walk.tables, (root..idt).step_by(4096).collect());
    let mut measured = BTreeSet::new();
    let mut expected = BTreeMap::new();
    for addr in (BASE..TOP)
        .step_by(4096)
        .filter(|&a| a != BASE + 2 * P)
        .chain((root..=idt + if tdx { 0 } else { 2 * P }).step_by(4096))
    {
        let flags = if addr == BASE {
            1
        } else if (BASE + 3 * P..TOP).contains(&addr) {
            NX | 3
        } else {
            NX | 1
        };
        measured.insert(addr);
        expected.insert(addr, addr | private | flags);
    }
    if tdx {
        measured.insert(BFV);
    }
    assert!(pages.keys().copied().eq(measured));
    for addr in (TOP + P..TOP + P + dma).step_by(4096) {
        assert!(expected.insert(addr, addr | shared | NX | 3).is_none());
    }
    for &(base, len) in mmio {
        for addr in (base..base + len).step_by(4096) {
            assert!(expected.insert(addr, addr | shared | NX | 0x1b).is_none());
        }
    }
    assert_eq!(walk.leaves, expected);
}
#[test]
fn shared_windows() {
    for tee in TEES {
        let d = wasi::temp();
        d.source(SIMPLE);
        for addr in [LOW, HIGH, FAR, SHARED - P] {
            let b = build(&d, "m.sx", tee, &[&format!("--boot-mmio={addr:#x}:4096")]);
            inspect(&b, tee, 0, &[(addr, P)]);
        }
        d.source(DMA);
        for len in [8192, 2_097_152] {
            let b = build(&d, "m.sx", tee, &[&format!("--boot-dma-shared={len}")]);
            inspect(&b, tee, len, &[]);
        }
        let regions = [(LOW, 2 * P), (HIGH, P), (FAR, P)];
        let b = build(
            &d,
            "m.sx",
            tee,
            &[
                "--boot-dma-shared=8192",
                "--boot-mmio=0xfeb00000:8192",
                "--boot-mmio=0x100000000:4096",
                "--boot-mmio=0x10000000000:4096",
            ],
        );
        inspect(&b, tee, 2 * P, &regions);
        fs::write(
            d.0.join("silex.toml"),
            r#"[package]
name = "m"
version = "0.1.0"
[boot]
dma_shared_bytes = 8192
mmio = [{base=0xfeb00000,size=8192},{base=0x100000000,size=4096},{base=0x10000000000,size=4096}]
"#,
        )
        .unwrap();
        let manifest = build(&d, ".", tee, &[]);
        inspect(&manifest, tee, 2 * P, &regions);
        assert_eq!(manifest, b);
    }
}
#[test]
fn private_images() {
    for (tee, hash) in TEES.into_iter().zip([
        "b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4",
        "65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea",
    ]) {
        let d = wasi::temp();
        let src = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/freestanding_vm/main.sx"
        );
        d.run(
            &[
                &["build", src, "--out", "out", "--boot-format=igvm", tee][..],
                &FLAGS,
            ]
            .concat(),
            X86,
            None,
        );
        let b = fs::read(d.0.join("out/main")).unwrap();
        assert_eq!(b.len(), 65536);
        assert_eq!(sha256::digest(b), hash);
    }
}
#[test]
fn rejected() {
    let d = wasi::temp();
    let reject = |opts: &[&str], code: &str| {
        let mut args = vec!["build", "m.sx", "--out", "out"];
        args.extend(FLAGS);
        args.extend(opts);
        d.run(&args, X86, Some(code));
        assert!(!d.0.join("out/m").exists());
    };
    let link = "E0609_BOOT_IMAGE_LINK_FAILED";
    d.source(SIMPLE);
    for fmt in ["--boot-format=pvh", "--boot-format=multiboot2"] {
        reject(&[fmt, "--boot-mmio=0x100000000:4096"], link);
    }
    let igvm = "--boot-format=igvm";
    reject(&[igvm, TEES[1], "--boot-mmio=0xfffff000:4096"], link);
    for tee in TEES {
        d.source(DMA);
        for addr in [BASE, TOP, TOP + P, TOP + 2 * P, SHARED] {
            reject(
                &[
                    igvm,
                    tee,
                    "--boot-dma-shared=4096",
                    &format!("--boot-mmio={addr:#x}:4096"),
                ],
                link,
            );
        }
        d.grant("\"Unsafe\"");
        d.source(r#"export "C" fn ports(copy p:u16,let u:cap Unsafe){pio_out_u8(p,pio_in_u8(p));} fn main(sink root:RootCap){}"#);
        reject(
            &[igvm, tee, "--boot-mmio=0xfeb00000:4096"],
            "E0604_UNSUPPORTED_TARGET",
        );
    }
}

#[test]
fn sparse_table_budget() {
    use silex_codegen_mlir::boot_image::IgvmPageTables;
    let mut plan = IgvmPageTables::default();
    // Each new PML4 index needs one PDPT, one PD and one PT.
    for i in 0u64..21 {
        let base = i << 39;
        plan.reserve(base..base + P).unwrap();
    }
    assert_eq!(plan.pages(), 64);
    plan.reserve(P..2 * P).unwrap();
    let error = plan.reserve((1 << 21)..(1 << 21) + P).unwrap_err();
    assert!(error.starts_with("E0609_BOOT_IMAGE_LINK_FAILED"));
    assert_eq!(plan.pages(), 64);
}
