#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::fs;
const BASE: u64 = 0x0010_0000;
const X86: &str = "x86_64-unknown-none-elf";
const TEES: [&str; 2] = ["--boot-tee=sev-snp", "--boot-tee=tdx"];
fn build(d: &wasi::Temp, src: &str, flags: &[&str]) -> Vec<u8> {
    let mut args = vec![
        "build",
        src,
        "--out",
        "out",
        "--release",
        "--freestanding",
        "--emit=exe",
        "--no-cache",
    ];
    args.extend(flags);
    d.run(&args, X86, None);
    fs::read(d.0.join(if src == "m.sx" { "out/m" } else { "out/main" })).unwrap()
}
#[test]
fn baselines() {
    for (flags, size, hash) in [
        (
            &["--boot-format=pvh"][..],
            12288,
            "304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c",
        ),
        (
            &["--boot-format=igvm", TEES[0]],
            65536,
            "b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4",
        ),
        (
            &["--boot-format=igvm", TEES[1]],
            65536,
            "65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea",
        ),
    ] {
        let b = build(
            &wasi::temp(),
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/freestanding_vm/main.sx"
            ),
            flags,
        );
        assert_eq!(b.len(), size);
        assert_eq!(sha256::digest(b), hash);
    }
}
fn d(b: &[u8], i: usize) -> usize {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize
}
fn q(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn page(b: &[u8], addr: u64) -> &[u8] {
    let h = b[72..24 + d(b, 12)]
        .chunks_exact(32)
        .find(|h| q(h, 8) == addr)
        .unwrap();
    let off = d(h, 20);
    assert_ne!(off, 0);
    &b[off..off + 4096]
}
#[test]
fn shared_images() {
    for tee in TEES {
        let tdx = tee == TEES[1];
        for (dma, mmio) in [(true, false), (false, true), (true, true)] {
            let dir = wasi::temp();
            let mut flags = vec!["--boot-format=igvm", tee];
            if dma {
                dir.source("fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}");
                flags.push("--boot-dma-shared=16384");
            } else {
                dir.source("fn main(sink root:RootCap){}");
            }
            if mmio {
                flags.push("--boot-mmio=0xfeb00000:4096");
            }
            let b = build(&dir, "m.sx", &flags);
            let code = page(&b, BASE);
            let idt = if tdx {
                d(code, 58) as u64 - 544
            } else {
                q(&b[b.len() - 4096..], 0x88)
            };
            let gates = page(&b, idt);
            let gate = |i: usize| {
                let g = &gates[i * 16..];
                ((q(g, 0) & 65535) | ((q(g, 0) >> 48) << 16) | (q(g, 8) << 32)) - BASE
            };
            let vector = if tdx { 20 } else { 29 };
            let default = match (tdx, dma) {
                (true, true) => 394,
                (true, false) => 153,
                (false, true) => 124,
                (false, false) => 5,
            };
            let special = default + if tdx { 26 } else { 20 };
            let end = special + if tdx { 33 } else { 21 };
            assert!(end <= 1024);
            assert!(code[end..1024].iter().all(|&v| v == 0));
            assert_eq!(code[MAIN], 0xc3);
            let stub = &code[..end];
            run(stub, None, |_, _| unreachable!());
            for i in 0..32 {
                let target = usize::try_from(gate(i)).unwrap();
                assert_eq!(target, if i == vector { special } else { default });
                assert!(target < end);
                if i == 0 || i == vector {
                    fault(stub, target, tdx, i == vector);
                }
            }
            if tdx {
                check_info(stub);
            }
            if !dma {
                let mut events = vec![];
                run(stub, Some(0), |e, r| {
                    if e == Info {
                        info(r);
                    }
                    events.push(e);
                });
                assert_eq!(events, if tdx { vec![Info, Main] } else { vec![Main] });
            } else if tdx {
                map_cases(stub);
            } else {
                for response in [0x15, 1 << 32 | 0x15, 0x1015, 0x16] {
                    psc(stub, response);
                }
            }
        }
    }
}

#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
use machine::{Event::*, MAIN, P, TAG, TOP, info, run};
const START: u64 = TOP + P;
const LEN: u64 = 4 * P;
const MSR: u64 = 0xc001_0130;

fn fault(code: &[u8], target: usize, tdx: bool, special: bool) {
    let mut events = vec![];
    run(code, Some(target), |e, r| {
        assert_eq!(r[4], u64::MAX);
        match e {
            Fatal => assert_eq!(r[12], if special { 20 << 32 } else { 0 }),
            Write => assert_eq!(
                (r[1], r[0], r[2]),
                (MSR, if special { 0x001d_2100 } else { 0x100 }, 0)
            ),
            Exit | Park => (),
            _ => panic!("{e:?}"),
        }
        events.push(e);
    });
    assert_eq!(
        events,
        if tdx {
            vec![Fatal, Park]
        } else {
            vec![Write, Exit, Park]
        }
    );
    if special {
        assert_eq!(&code[code.len() - 3..], &[0xfa, 0xeb, 0xfe]);
    }
}

fn psc(code: &[u8], response: u64) {
    let mut pages = 0;
    let mut events = vec![];
    run(code, Some(0), |e, r| {
        let cur = START + pages * P;
        match e {
            Write => {
                assert_eq!(r[1], MSR);
                if r[0] == 0x100 {
                    assert_eq!(r[2], 0);
                } else {
                    assert_eq!((r[8], r[9]), (cur, LEN / P - pages));
                    assert_eq!(
                        (r[0], r[2]),
                        ((cur & 0xffff_ffff) | 0x14, (cur >> 32) | (2 << 20))
                    );
                }
            }
            Exit => r[1] = u64::MAX, // Force a fresh MSR selector before rdmsr.
            Read => {
                assert_eq!(r[1], MSR);
                let reply = if pages == 1 { response } else { 0x15 };
                r[0] = reply & 0xffff_ffff;
                r[2] = reply >> 32;
                pages += 1;
            }
            Args => assert_eq!([r[0], r[1], r[2], r[8], r[9]], [0; 5]),
            Main => assert_eq!((r[7], r[6], r[2]), (START, LEN, START)),
            Park => (),
            _ => panic!("{e:?}"),
        }
        events.push(e);
    });
    let mut expected = vec![];
    for _ in 0..if response == 0x15 { 4 } else { 2 } {
        expected.extend([Write, Exit, Read]);
    }
    if response == 0x15 {
        expected.extend([Args, Main]);
    } else {
        expected.extend([Write, Exit, Park]);
    }
    assert_eq!(events, expected);
}

fn check_info(code: &[u8]) {
    for (reg, value) in [(9, 1), (0, 1 << 32), (1, 52), (2, (1 << 28) | 1), (2, 0)] {
        let mut events = vec![];
        run(code, Some(0), |e, r| {
            assert_eq!(r[4], u64::MAX);
            if e == Info {
                info(r);
                r[reg] = value;
            }
            if e == Fatal {
                assert_eq!(r[12], 0);
            }
            events.push(e);
        });
        assert_eq!(
            events,
            if reg == 9 {
                vec![Info, Park]
            } else {
                vec![Info, Fatal, Park]
            }
        );
    }
}
fn map_cases(code: &[u8]) {
    let check = |replies: &[(u64, u64, u64)], ok| machine::tdx(code, START, LEN, replies, ok);
    let first = TAG | START;
    let ok = (0, 0, u64::MAX);
    let retry = |next| (0, 1, next);
    let stall = retry(first);
    let step = retry(first + P);
    check(&[ok], true);
    check(&[step, retry(first + 3 * P), ok], true);
    check(&[stall, stall, stall, ok], true);
    check(&[stall; 4], false);
    check(&[stall, stall, stall, step, step, step, step, ok], true);
    for bad in [
        first - P,
        first + LEN,
        first + 1,
        START,
        first | (1 << 48),
        first | (1 << 63),
    ] {
        check(&[retry(bad)], false);
    }
    check(&[step, stall], false);
    check(&[(1 << 32, 0, first)], false);
    check(&[(0, 2, first)], false);
    check(&[(0, (1 << 32) | 1, first)], false);
}
