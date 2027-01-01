#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write as _, fs};
const TARGET: &str = "x86_64-unknown-none-elf";
const ROOT: &str = "fn main(sink root:RootCap){}";
const DMA: &str =
    "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}";
fn boot(d: &wasi::Temp, opts: &[&str], err: Option<&str>) {
    let mut args = vec![
        "build",
        "m.sx",
        "--release",
        "--emit=exe",
        "--freestanding",
        "--boot-format=pvh",
        "--out",
        "out",
    ];
    args.extend(opts);
    d.run(&args, TARGET, err);
}
#[test]
fn boot_options() {
    let d = wasi::temp();
    d.source(ROOT);
    boot(&d, &[], None);
    assert_eq!(fs::read(d.0.join("out/m")).unwrap().len(), 12288);
    boot(&d, &["--boot-mmio", "0x2000000:4096"], None);
    d.source(DMA);
    boot(&d, &["--boot-dma-shared=16384"], None);
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--emit=exe",
            "--freestanding",
            "--boot-format=multiboot2",
            "--boot-dma-shared=16384",
            "--boot-mmio=0xd0000000:16384",
            "--out",
            "out",
        ],
        TARGET,
        None,
    );
    let image = fs::read(d.0.join("out/m")).unwrap();
    assert_eq!(word(&image, 512), 0xe852_50d6);
    assert_eq!(inspect(&image, 2)[2], (12 * 4096, 0xd000_001b, 4));
    boot(
        &d,
        &["--max-stack-bytes=13631488", "--boot-dma-shared=2097152"],
        Some("E0609"),
    );
}

fn word(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}
fn contains(b: &[u8], seq: &[u8]) -> bool {
    b.windows(seq.len()).any(|w| w == seq)
}
fn inspect(b: &[u8], extra: u32) -> Vec<(u32, u32, u32)> {
    assert_eq!(&b[..7], b"\x7fELF\x02\x01\x01");
    let stub = &b[4096..4096 + 768];
    assert!(contains(stub, &[0x0f, 0x32, 0x0d, 0, 9, 0, 0, 0x0f, 0x30]));
    let ph = &b[64 + 3 * 56..];
    assert_eq!(word(ph, 4), 6);
    let end = word(ph, 16) + word(ph, 40);
    assert!(end < 1 << 24);
    let t = end - (11 + extra) * 4096;
    assert_eq!(word(stub, 5) + 4 * word(stub, 10), end);
    for i in 0..8 {
        let link = 36 + 10 * i;
        assert_eq!(
            word(stub, link + 2),
            t + 8192 + u32::try_from(i).unwrap() * 8
        );
        assert_eq!(
            word(stub, link + 6),
            t + (3 + u32::try_from(i).unwrap()) * 4096 + 3
        );
    }
    let dma = t - 5 * 4096;
    let mut regs = Vec::new();
    for (op, n) in [(0xbf, dma), (0xbe, 16384), (0xba, dma)] {
        regs.push(op);
        regs.extend(n.to_le_bytes());
    }
    regs.push(0xe8);
    assert!(contains(stub, &regs));
    // The two absent pages surround the DMA run. The last run protects all tables.
    let runs = &stub[116..116 + 5 * 35];
    let run = |i: usize| &runs[i * 35..][..35];
    assert_eq!(
        (word(run(2), 6) & !4095) + 4096 * word(run(2), 16),
        dma - 4096
    );
    assert_eq!(word(run(3), 1), t + 3 * 4096 + (dma >> 12) * 8);
    assert_eq!(word(run(3), 6), dma | 3);
    assert_eq!(word(run(3), 11), 1 << 31);
    assert_eq!(word(run(3), 16), 4);
    assert_eq!(word(run(4), 6), t | 1);
    assert_eq!(word(run(4), 11), 1 << 31);
    assert_eq!(word(run(4), 16), 11 + extra);
    let p = 116 + 5 * 35;
    assert_eq!(stub[p], 0xbe);
    let start = (word(stub, p + 1) - 0x10_0000) as usize;
    let count = word(stub, p + 6) as usize;
    assert_eq!(stub[p + 5], 0xbb);
    assert_eq!(
        &stub[p + 10..p + 42],
        &[
            0xad, 0x97, 0xad, 0x91, 0xad, 0x91, // lodsd and xchg
            0x89, 0xc2, 0x83, 0xe2, 8, 0xc1, 0xe2, 28, // PWT to NX
            0x89, 7, 0x89, 0x57, 4, // store both halves
            0x05, 0, 0x10, 0, 0, 0x83, 0xc7, 8, 0xe2, 0xf1, // next page
            0x4b, 0x75, 0xe0, // dec ebx and branch back 32 bytes
        ]
    );
    stub[start..start + 12 * count]
        .chunks_exact(12)
        .map(|r| (word(r, 0) - t, word(r, 4), word(r, 8)))
        .collect()
}
#[test]
fn table_sharing_and_guards() {
    let d = wasi::temp();
    d.source(DMA);
    boot(
        &d,
        &[
            "--boot-dma-shared",
            "16384",
            "--boot-mmio",
            "0x02000000:0x2000",
            "--boot-mmio",
            "0xd0000000:4096",
            "--boot-mmio",
            "0xd0010000:8192",
        ],
        None,
    );
    let b = fs::read(d.0.join("out/m")).unwrap();
    let r = inspect(&b, 3);
    let t = word(&b, 64 + 3 * 56 + 16) + word(&b, 64 + 3 * 56 + 40) - 14 * 4096;
    assert_eq!(
        r,
        vec![
            (8192 + 16 * 8, t + 11 * 4096 + 3, 1),
            (11 * 4096, 0x0200_001b, 2),
            (4096 + 24, t + 12 * 4096 + 3, 1),
            (12 * 4096 + 128 * 8, t + 13 * 4096 + 3, 1),
            (13 * 4096, 0xd000_001b, 1),
            (13 * 4096 + 16 * 8, 0xd001_001b, 2)
        ]
    );
    let mut opts = vec!["--boot-dma-shared=16384".to_string()];
    for base in [
        0x4000_0000u32,
        0x8000_0000,
        0xc000_0000,
        0xc020_0000,
        0xc040_0000,
        0xc060_0000,
        0xc080_0000,
        0xc0a0_0000,
    ] {
        opts.push(format!("--boot-mmio={base:#x}:4096"));
    }
    boot(
        &d,
        &opts.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    );
    assert_eq!(inspect(&fs::read(d.0.join("out/m")).unwrap(), 11).len(), 19);
}
#[test]
fn invalid_windows_and_abi() {
    let d = wasi::temp();
    d.source(ROOT);
    for window in [
        "0x2000001:4096",
        "0x2000000:4097",
        "0x2000000:0",
        "0x21ff000:8192",
        "0xfff000:4096",
        "0xffffe000:8192",
        "0xfffffffffffff000:4096",
    ] {
        boot(&d, &["--boot-mmio", window], Some("E0609"));
    }
    for other in ["0x2200000:4096", "0x2001000:4096"] {
        boot(
            &d,
            &["--boot-mmio", "0x2000000:2097152", "--boot-mmio", other],
            Some("E0609"),
        );
    }
    boot(
        &d,
        &["--boot-mmio=0x2000000:8192", "--boot-mmio=0x2001000:4096"],
        Some("E0609"),
    );
    let many = (0..9)
        .map(|n| format!("--boot-mmio=0x200{n}000:4096"))
        .collect::<Vec<_>>();
    boot(
        &d,
        &many.iter().map(String::as_str).collect::<Vec<_>>(),
        Some("E0609"),
    );
    for size in ["0", "4097", "2101248"] {
        boot(&d, &["--boot-dma-shared", size], Some("E0609"));
    }
    for flag in ["--boot-mmio=0x2000000:4096", "--boot-dma-shared=4096"] {
        d.run(&["build", "m.sx", flag], "", Some("E0604"));
        d.run(
            &["build", "m.sx", "--release", "--freestanding", flag],
            TARGET,
            Some("E0604"),
        );
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--emit=exe",
                "--boot-format=pvh",
                "--freestanding",
                flag,
            ],
            "aarch64-unknown-none-elf",
            Some("E0604"),
        );
    }
    boot(&d, &["--boot-dma-shared=4096"], Some("E0607"));
    d.source(DMA);
    boot(&d, &[], Some("E0607"));
    d.source(&DMA.replace("copy dma_phys", "let dma_phys"));
    boot(&d, &["--boot-dma-shared=4096"], Some("E0607"));
}
#[test]
fn manifest() {
    let d = wasi::temp();
    d.source(DMA);
    let settings =
        "[boot]\nmmio = [\n { base = 0xd000_0000, size = 16384 },\n]\ndma_shared_bytes = 16384\n";
    fs::write(d.0.join("silex.toml"), settings).unwrap();
    boot(&d, &[], None);
    let runs = inspect(&fs::read(d.0.join("out/m")).unwrap(), 2);
    assert_eq!(runs[2], (12 * 4096, 0xd000_001b, 4));
    d.run(&["check", "m.sx"], "", None);
    d.run(&["inspect", "m.sx"], "", None);
    d.source(r#"test "boot policy" {}"#);
    d.run(&["test", "m.sx"], "", None);
    d.source(DMA);
    d.run(&["lock", "."], "", None);
    d.run(&["build", "m.sx"], "", Some("E0604"));
    let mut errors = silex_diag::DiagBag::new();
    assert!(
        silex_typeck::BuildPolicy::parse_dependency(settings, silex_diag::FileId(0), &mut errors)
            .is_none()
    );
    assert!(errors.has_errors());
}
#[test]
fn example() {
    let d = wasi::temp();
    let package = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/freestanding_virtio"
    );
    d.run(
        &[
            "build",
            package,
            "--release",
            "--freestanding",
            "--emit=exe",
            "--boot-format=pvh",
            "--out",
            "out",
        ],
        TARGET,
        None,
    );
    let r = inspect(&fs::read(d.0.join("out/freestanding_virtio")).unwrap(), 2);
    assert_eq!(r[2], (12 * 4096, 0xd000_001b, 4));
}

use std::process::Command;
fn probe(d: &wasi::Temp, mode: &str, c: &str) {
    d.run(&["build", "m.sx", mode, "--emit=obj"], "", None);
    fs::write(d.0.join("test.c"), c).unwrap();
    assert!(
        Command::new("cc")
            .current_dir(&d.0)
            .args(["test.c", "m.o", "-o", "probe"])
            .status()
            .unwrap()
            .success()
    );
    let result = Command::new(d.0.join("probe"))
        .current_dir(&d.0)
        .status()
        .unwrap();
    assert!(result.success(), "{mode} {result}");
}
#[test]
fn hostile_device() {
    let d = wasi::temp();
    d.source(r#"
 import core.virtq { Virtq, Used, virtq_init, virtq_close };
 export "C" fn run(inout d:MutSlice[u8]@dma_shared,copy case_id:u32)->u32{
 let initial=if case_id==1u32 {65535u16}else{0u16};
 let phys=if case_id==13u32 {18446744073709550592u64}else{if case_id==15u32 {4097u64}else{4096u64}};
 let init=virtq_init[16](inout d,phys,initial);
 var q=match sink init{Result::Ok(x)=>sink x,Result::Err(_)=>return if case_id==13u32 || case_id==15u32 {0u32}else{1u32}};
 let status=exercise(inout q,inout d,case_id,initial);
 virtq_close[16](sink q);
 status
 }
 fn exercise(inout q:Virtq[16],inout d:MutSlice[u8]@dma_shared,copy case_id:u32,copy initial:u16)->u32{
 match (inout q).poll_used(d){
 Result::Ok(o)=>match o{Option::None=>(),Option::Some(_)=>return 2u32},
 Result::Err(_)=>return 3u32};
 if case_id==9u32 {
 return match (inout q).submit(inout d,15u16,432,592u32,true){Result::Ok(_)=>0u32,Result::Err(_)=>14u32};
 }
 if case_id>=10u32 {
 let off=if case_id==10u32 {431usize}else{if case_id==11u32 {1025usize}else{if case_id==12u32 {1020usize}else{512usize}}};
 let id=if case_id==14u32 {16u16}else{2u16};
 return match (inout q).submit(inout d,id,off,8u32,true){Result::Ok(_)=>4u32,Result::Err(_)=>0u32};
 }
 match (inout q).submit(inout d,2u16,512,8u32,case_id!=5u32 && case_id!=8u32){
 Result::Ok(_)=>(),Result::Err(_)=>return 5u32};
 match (inout q).submit(inout d,2u16,640,16u32,true){
 Result::Ok(_)=>return 6u32,Result::Err(_)=>()};
 let slot=if case_id==1u32 {15usize}else{0usize};
 if dma_read_pod[u64](d,32)!=4608u64 || dma_read_pod[u32](d,40)!=8u32 || dma_read_pod[u16](d,260+slot*2)!=2u16 || dma_read_pod[u16](d,258)!=wrapping_add_u16(initial,1u16){return 7u32;}
 // The device overwrites shared descriptor metadata. Only the private copy is authoritative.
 dma_write_pod[u32](inout d,40,4096u32);
 dma_write_pod[u16](inout d,44,2u16);
 let id=if case_id==3u32 {3u32}else{if case_id==4u32 {16u32}else{2u32}};
 let n=if case_id==6u32 {9u32}else{if case_id==8u32 {0u32}else{8u32}};
 dma_write_pod[u32](inout d,300+slot*8,id);
 dma_write_pod[u32](inout d,304+slot*8,n);
 let advance=if case_id==2u32 {2u16}else{1u16};
 dma_write_pod[u16](inout d,298,wrapping_add_u16(initial,advance));
 match (inout q).poll_used(d){
 Result::Err(_)=>return if case_id>=2u32 && case_id<=6u32 {0u32}else{8u32},
 Result::Ok(o)=>match o{Option::Some(x)=>{if x.id!=2u32 || x.len!=n || (case_id>=2u32 && case_id<=6u32){return 9u32;}},Option::None=>return 10u32}};
 if case_id==7u32 {
 match (inout q).submit(inout d,3u16,640,8u32,true){Result::Ok(_)=>(),Result::Err(_)=>return 11u32};
 dma_write_pod[u32](inout d,308,2u32);
 dma_write_pod[u16](inout d,298,2u16);
 return match (inout q).poll_used(d){Result::Err(_)=>0u32,Result::Ok(_)=>12u32};
 }
 match (inout q).submit(inout d,2u16,512,8u32,true){Result::Ok(_)=>0u32,Result::Err(_)=>13u32}
 }
 "#);
    for mode in ["--dev", "--release"] {
        probe(
            &d,
            mode,
            r#"
 #include <stdint.h>
 #include <stdio.h>
 #include <string.h>
 extern uint32_t run(void*,size_t,uint32_t);
 int main(void){
 for(unsigned i=0;i<=15;i++){

 _Alignas(16) unsigned char d[1024]={0};
 unsigned result=run(d,sizeof d,i);
 if(result){fprintf(stderr,"case %u failed at %u\n",i,result);return 1;}
 if(i>=10 && memcmp(d,(unsigned char[432]){0},432))return 2;
 }
 return 0;}
 "#,
        );
    }
}
#[test]
fn ports() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(
        r#"export "C" fn ports(copy p:u16,let u:cap Unsafe){
 pio_out_u8(p,pio_in_u8(p));pio_out_u16(p,pio_in_u16(p));pio_out_u32(p,pio_in_u32(p));}"#,
    );
    let args = [
        "build",
        "m.sx",
        "--release",
        "--freestanding",
        "--emit=obj,llvm-ir,mlir",
    ];
    d.run(&args, TARGET, None);
    let disasm = if Command::new("llvm-objdump")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        "llvm-objdump"
    } else {
        "objdump"
    };
    let asm = Command::new(disasm)
        .current_dir(&d.0)
        .args(["-d", "m.o"])
        .output()
        .unwrap();
    assert!(asm.status.success());
    let asm = String::from_utf8(asm.stdout).unwrap();
    for (llvm_op, gnu_op, gnu_operands) in [
        ("inb", "in", "(%dx),%al"),
        ("inw", "in", "(%dx),%ax"),
        ("inl", "in", "(%dx),%eax"),
        ("outb", "out", "%al,(%dx)"),
        ("outw", "out", "%ax,(%dx)"),
        ("outl", "out", "%eax,(%dx)"),
    ] {
        let has_llvm = asm.split_whitespace().any(|s| s == llvm_op);
        let has_gnu = asm.lines().any(|line| {
            let mut tokens = line.split_whitespace().skip_while(|t| *t != gnu_op);
            tokens.next() == Some(gnu_op) && tokens.next() == Some(gnu_operands)
        });
        assert!(has_llvm || has_gnu, "missing {llvm_op}: {asm}");
    }
    for mode in ["--dev", "--release"] {
        d.run(&["build", "m.sx", mode, "--emit=obj"], "", Some("E0604"));
    }
    for device in ["--emit=ptx", "--emit=spv"] {
        d.run(
            &["build", "m.sx", "--release", "--freestanding", device],
            TARGET,
            Some("E0604"),
        );
    }
    for target in [
        "aarch64-unknown-none-elf",
        "thumbv7em-none-eabihf",
        "riscv32imac-unknown-none-elf",
        "wasm32-unknown-unknown",
    ] {
        d.run(&["check", "m.sx", "--freestanding"], target, Some("E0604"));
    }
}

#[test]
fn io_authority_and_enclave_operands() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    for mode in ["--dev", "--release"] {
        for (op, write, port) in [
            ("mmio_read", false, false),
            ("mmio_write", true, false),
            ("pio_in", false, true),
            ("pio_out", true, true),
        ] {
            for w in [8, 16, 32, 64] {
                if port && w == 64 {
                    continue;
                }
                let (region, arg, addr) = if port {
                    ("", "", "u16")
                } else {
                    ("let r:MmioRegion,", "r,", "u64")
                };
                for failure in ["authority", "address", "value"] {
                    if !write && failure == "value" {
                        continue;
                    }
                    let cap = if failure == "authority" {
                        ""
                    } else {
                        "let u:cap Unsafe,"
                    };
                    let space = |operand| if failure == operand { "@enclave" } else { "" };
                    let value = if write { ",x" } else { "" };
                    let src = format!(
                        "fn f({region}{cap}copy a:{addr}{},copy x:u{w}{}){{{op}_u{w}({arg}a{value});}}",
                        space("address"),
                        space("value")
                    );
                    d.source(&src);
                    let error = if cap.is_empty() { "E0502" } else { "E0401" };
                    d.run(
                        &["build", "m.sx", mode, "--emit=obj"],
                        "x86_64-unknown-linux-gnu",
                        Some(error),
                    );
                }
            }
        }
    }
}
#[test]
fn mmio() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    let mut src = String::new();
    for w in [8, 16, 32, 64] {
        let mask = if w == 8 { "15" } else { "u8|u16|u32|u64" };
        write!(
            src,
            r#"export "C" fn io{w}(copy b:u64,copy n:u64,copy off:u64,let u:cap Unsafe)->u{w}{{
 let r=mmio_region(b,n,ReadWrite,{mask});
 mmio_write_u{w}(r,off,42u{w});mmio_read_u{w}(r,off)
 }}"#
        )
        .unwrap();
    }
    src.push_str(r#"export "C" fn byte(copy b:u64,let u:cap Unsafe){let r=mmio_region(b,1u64,ReadWrite,u8);mmio_write_u8(r,0u64,9u8);}
 export "C" fn half(copy b:u64,let u:cap Unsafe){let r=mmio_region(b,2u64,ReadWrite,u8|u16);mmio_write_u16(r,0u64,55u16);}"#);
    for (w, other) in [(8, 16), (16, 8)] {
        for (name, perm, mask) in [
            ("mask", "ReadWrite", other),
            ("perm", "WriteOnly", w),
            ("mask_write", "ReadWrite", other),
            ("perm_write", "ReadOnly", w),
        ] {
            let access = if name.ends_with("write") {
                format!("mmio_write_u{w}(r,0u64,1u{w})")
            } else {
                format!("mmio_read_u{w}(r,0u64)")
            };
            writeln!(src,r#"export "C" fn {name}{w}(copy b:u64,let u:cap Unsafe){{let r=mmio_region(b,8u64,{perm},u{mask});{access};}}"#).unwrap();
        }
    }
    d.source(&src);
    for mode in ["--dev", "--release"] {
        probe(
            &d,
            mode,
            r"
 #include <stdint.h>
 #include <unistd.h>
 #include <sys/wait.h>
 #include <signal.h>
 extern uint8_t io8(uint64_t,uint64_t,uint64_t);
 extern uint16_t io16(uint64_t,uint64_t,uint64_t);
 extern uint32_t io32(uint64_t,uint64_t,uint64_t);
 extern uint64_t io64(uint64_t,uint64_t,uint64_t);
 extern void byte(uint64_t),half(uint64_t);
 extern void mask8(uint64_t),mask16(uint64_t),perm8(uint64_t),perm16(uint64_t);
 extern void mask_write8(uint64_t),mask_write16(uint64_t),perm_write8(uint64_t),perm_write16(uint64_t);
 static void (*const denied[])(uint64_t)={mask8,mask16,perm8,perm16,mask_write8,mask_write16,perm_write8,perm_write16};
 int main(void){
 uint64_t mem[2]={0};uint64_t p=(uintptr_t)mem;
 if(io8(p,16,1)!=42||io16(p,16,2)!=42||io32(p,16,4)!=42||io64(p,16,8)!=42)return 1;
 byte(p+1);half(p+2);if(mem[0]!=0x2a00370900ULL)return 2;
 for(int i=0;i<13;i++){
 pid_t pid=fork(); if(pid<0)return 3;
 if(!pid){switch(i){
 case 0:io8(p+4,8,0);break;
 case 1:io16(p,8,1);break;
 case 2:io16(p,1,0);break;
 case 3:io8(p,8,8);break;
 case 4:io64(p,8,UINT64_MAX-7);break;
 default:denied[i-5](p);break;
 }_exit(0);}
 int status;if(waitpid(pid,&status,0)!=pid||!WIFSIGNALED(status)||(WTERMSIG(status)!=SIGILL&&WTERMSIG(status)!=SIGTRAP))return 4;
 }
 return 0;}
 ",
        );
        for (body, err) in [
            (
                "fn f(let u:cap Unsafe){let r=mmio_region(8u64,8u64,4,15);}",
                "E0202",
            ),
            (
                "fn f(let u:cap Unsafe){let r=mmio_region(8u64,8u64,ReadWrite,16);}",
                "E0202",
            ),
        ] {
            d.source(body);
            d.run(&["build", "m.sx", mode, "--emit=obj"], "", Some(err));
        }
        d.source(&src);
    }
}

#[test]
fn vendor_cannot_request_windows_at_lock_time() {
    let d = wasi::temp();
    d.source(ROOT);
    fs::write(d.0.join("silex.toml"), "[dependencies]\nb=\"vendor/b\"\n").unwrap();
    let dep = d.0.join("vendor/b");
    fs::create_dir_all(&dep).unwrap();
    fs::write(dep.join("lib.sx"), "module b.lib pub fn value()->u32{1u32}").unwrap();
    for setting in ["mmio=[{base=0x2000000,size=4096}]", "dma_shared_bytes=4096"] {
        fs::write(dep.join("silex.toml"), format!("[boot]\n{setting}\n")).unwrap();
        d.run(&["lock", "."], "", Some("E0506"));
        assert!(!d.0.join("silex.lock").exists());
    }
}

#[test]
fn refined_entry_parameters() {
    let d = wasi::temp();
    for (alias, entry) in [
        (
            "type Small = u64 where self < 4u64;",
            DMA.replace("phys:u64", "phys:Small"),
        ),
        (
            "type Small = u64 where self < 4u64; type Small2 = Small;",
            DMA.replace("phys:u64", "phys:Small2"),
        ),
        (
            "type Large = MutSlice[u8] where self.len > 8192;",
            DMA.replace("MutSlice[u8]", "Large"),
        ),
    ] {
        d.source(&format!("{alias} {entry}"));
        boot(&d, &["--boot-dma-shared=4096"], Some("E0607"));
    }
}

#[test]
fn qemu_pvh_windows() {
    use std::time::{Duration, Instant};
    let qemu = "qemu-system-x86_64";
    match Command::new(qemu).arg("--version").output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping PVH boot because {qemu} is absent from PATH");
            return;
        }
        result => assert!(result.unwrap().status.success()),
    }
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    // With four DMA pages, one guard and twelve preceding table pages,
    // the first MMIO PTE is 17 pages above the DMA base. Read it in place.
    d.source(
        r"
    fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
        let u=cap_unsafe(root);
        let pte=mmio_region(dma_phys+69632u64,8u64,ReadOnly,u64);
        dma_write_pod[u32](inout dma,16380,42u32);
        dma_fence();
        if dma.len!=16384 {pio_out_u8(0xf4u16,2u8);return;}
        if (dma_phys & 4095u64)!=0u64 {pio_out_u8(0xf4u16,3u8);return;}
        if dma_read_pod[u32](dma,16380)!=42u32 {pio_out_u8(0xf4u16,4u8);return;}
        let entry=mmio_read_u64(pte,0u64);
        if entry!=0x80000000d000001bu64 {pio_out_u8(0xf4u16,5u8);return;}
        pio_out_u8(0xf4u16,42u8);
    }",
    );
    boot(
        &d,
        &["--boot-mmio=0xd0000000:16384", "--boot-dma-shared=16384"],
        None,
    );
    let path = d.0.join("out/m");
    let mut child = Command::new(qemu)
        .args([
            "-machine",
            "pc,accel=tcg",
            "-cpu",
            "max",
            "-nodefaults",
            "-display",
            "none",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=4",
            "-kernel",
        ])
        .arg(path)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(2 * 42 + 1), "PVH boot failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().unwrap();
            panic!("PVH boot timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

const QUEUE: &str = r#"
import core.virtq {Virtq, Used, virtq_init, virtq_close};
export "C" fn run(inout d:MutSlice[u8]@dma_shared)->u32{
 let init=virtq_init[16](inout d,4096u64,0u16);
 var q=match sink init{Result::Ok(q)=>sink q,Result::Err(e)=>return e};
 (inout q).submit(inout d,1u16,512,8u32,true);
 let result=(inout q).poll_used(d);
 virtq_close[16](sink q);
 match result{Result::Ok(_)=>0u32,Result::Err(e)=>e}
}
"#;

#[test]
fn queue_cannot_be_copied() {
    let d = wasi::temp();
    d.source(&QUEUE.replace(
        "let result=",
        "var old = q; virtq_close[16](sink old); let result=",
    ));
    let errors = d.run(&["check", "m.sx"], "", Some("E0112"));
    assert!(errors.contains("E0302_LINEAR_USE_AFTER_MOVE"), "{errors}");
}

const VIRTQ: &str = include_str!("../core/virtq.sx");

fn lower(src: &str) -> silex_ir::IrProgram {
    let mut d = silex_diag::DiagBag::new();
    let mut sm = silex_diag::SourceMap::new();
    let mut parse = |name: &str, text: &str| {
        let id = sm.add_file(name.to_owned(), text.to_owned());
        silex_parser::parse_module(id, text, &mut d).unwrap()
    };
    let m = parse("m.sx", &format!("module m {src}"));
    let core = parse("core.virtq", VIRTQ);
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let layout = silex_ast::TargetLayout::from_triple(Some(TARGET)).unwrap();
    let programs = silex_typeck::check_package_with_core(
        &[("m.sx".into(), m)],
        &[core],
        policy,
        false,
        layout,
        &mut d,
    )
    .unwrap_or_else(|| panic!("{}", d.render_human(&sm)));
    silex_ir::lower_program(&programs[0], &mut d)
        .unwrap_or_else(|| panic!("{}", d.render_human(&sm)))
}

#[test]
fn llvm_ports_require_freestanding() {
    use silex_codegen_mlir::{emit_llvm_ir, emit_llvm_ir_with_mode};
    for op in ["pio_in_u8(1u16);", "pio_out_u8(1u16,2u8);"] {
        let ir = lower(&format!(r#"export "C" fn f(let u:cap Unsafe){{{op}}}"#));
        assert!(
            emit_llvm_ir(&ir, Some(TARGET))
                .unwrap_err()
                .contains("E0604")
        );
        emit_llvm_ir_with_mode(&ir, Some(TARGET), true).unwrap();
    }
}

#[test]
fn queue_fence_order() {
    use silex_ir::IrInst as Op;
    let ir = lower(QUEUE);
    // DMA POD operations lower to volatile MMIO loops. Use the source span
    // of each lowered instruction to distinguish the two u16 writes.
    let events = |method: &str| {
        let f = ir
            .functions
            .iter()
            .find(|f| f.source_name.ends_with(method))
            .unwrap();
        f.blocks
            .iter()
            .flat_map(|block| &block.insts)
            .filter_map(|inst| {
                let s = inst.span;
                let src = &VIRTQ[s.start as usize..s.end as usize];
                match inst.kind {
                    Op::MmioWrite(..) if src.starts_with("dma_write_pod[Descriptor]") => {
                        Some("descriptor")
                    }
                    Op::MmioWrite(..) if src.contains("slot") => Some("avail.ring"),
                    Op::MmioWrite(..) if src.contains("self.last_avail_idx") => Some("avail.idx"),
                    Op::Store(..) if src.starts_with("self.in_flight[i] = true") => {
                        Some("in_flight")
                    }
                    Op::MmioRead(..) if src.starts_with("dma_read_pod[u16]") => Some("used.idx"),
                    Op::MmioRead(..) if src.starts_with("dma_read_pod[Used]") => Some("used.ring"),
                    Op::MmioFence => Some("fence"),
                    Op::MmioRead(..) | Op::MmioWrite(..) => {
                        panic!("unexpected DMA operation: {src}")
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        events("$submit"),
        [
            "descriptor",
            "avail.ring",
            "in_flight",
            "fence",
            "avail.idx",
            "fence"
        ]
    );
    assert_eq!(events("$poll_used"), ["used.idx", "fence", "used.ring"]);
}

#[test]
fn queue_sizes() {
    let d = wasi::temp();
    let mut src = String::from("import core.virtq {Virtq, Used, virtq_init, virtq_close};");
    for size in [1, 3, 256, 512] {
        writeln!(
            src,
            r#"
 export "C" fn size{size}(inout d:MutSlice[u8]@dma_shared)->u32{{
 let init=virtq_init[{size}](inout d,4096u64,0u16);
 var q=match sink init{{Result::Ok(q)=>sink q,Result::Err(_)=>return 1u32}};
 let sent=(inout q).submit(inout d,{last}u16,7000,8u32,true);
 virtq_close[{size}](sink q);
 match sent{{Result::Ok(_)=>0u32,Result::Err(_)=>2u32}}
 }}"#,
            last = size - 1
        )
        .unwrap();
    }
    d.source(&src);
    for mode in ["--dev", "--release"] {
        probe(
            &d,
            mode,
            r"
 #include <stdint.h>
 #include <stddef.h>
 extern uint32_t size1(void*,size_t),size3(void*,size_t),size256(void*,size_t),size512(void*,size_t);
 int main(void){
 _Alignas(16) unsigned char d[8192]={0};
 if(size3(d,sizeof d)!=1 || size512(d,sizeof d)!=1)return 1;
 if(size1(d,sizeof d)!=0 || d[18]!=1)return 2;
 if(size256(d,sizeof d)!=0 || d[4098]!=1 || d[4100]!=255)return 3;
 return 0;}",
        );
    }
}
