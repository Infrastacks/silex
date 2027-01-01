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
include!("common/igvm_guest.rs");
#[test]
fn baselines() {
    private_baselines();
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
            assert!([0x446, 0x448, MAIN].into_iter().any(|pos| code[pos] == 0xc3));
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
                map_cases(stub, LEN);
            } else {
                for response in [0x15, 1 << 32 | 0x15, 0x1015, 0x16] {
                    psc(stub, response, LEN);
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
