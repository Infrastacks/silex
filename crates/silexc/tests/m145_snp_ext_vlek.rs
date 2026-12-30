#![forbid(unsafe_code)]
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
#[allow(dead_code)]
mod fixtures {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");
    const REQUEST: &str = "fn request(inout dma:MutSlice[u8]@dma_shared,copy a:usize,copy b:usize,copy c:usize,copy n:usize,inout dst:MutSlice[u64],let u:cap Unsafe)->u64{tee_snp_extended_guest_request(inout dma,a,b,c,n,inout dst)}";

    #[test]
    fn mlir_contract() {
        let (_, ir) = lower(REQUEST);
        let ml = silex_codegen_mlir::emit_mlir_with_mode(&ir, true);
        let args = ir.functions[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .find_map(|i| match i.kind {
                silex_ir::IrInst::TeeSnpExtendedGuestRequest(a) => Some(a),
                _ => None,
            })
            .unwrap();
        let [dma, size, req, resp, cert, count, ptr, len] = args;
        let prefix = ml
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_suffix("symbol = llvm.mlir.addressof @__silex_snp_guest_req : !llvm.ptr")
            })
            .unwrap();
        assert!(prefix.starts_with("%req"));
        let body = ml.replace(prefix, "");
        let lines: Vec<_> = body.lines().map(str::trim).collect();
        let expect = |line: &str| assert!(lines.contains(&line), "missing {line}");
        for n in [
            0,
            1,
            3,
            8,
            12,
            512,
            4095,
            4096,
            2_251_799_813_681_152_u64,
            1 << 51,
            (1 << 61) - 1,
        ] {
            expect(&format!("c{n} = arith.constant {n} : i64"));
        }
        for line in format!(
            "err = arith.constant -1 : i64
short = arith.cmpi ult, {len}, c3 : i64
large = arith.cmpi ugt, {len}, c2305843009213693951 : i64
badlen = arith.ori short, large : i1
under = arith.cmpi ult, base, c4096 : i64
badoff = arith.cmpi ugt, off, span : i64
offbits = arith.andi off, c4095 : i64
unaligned = arith.cmpi ne, offbits, c0 : i64
lastwrap = arith.cmpi ult, last, base : i64
endwrap = arith.cmpi ult, end, last : i64
badspan = arith.ori lastwrap, endwrap : i1
badbase = arith.ori under, badspan : i1
badpage = arith.ori badoff, unaligned : i1
baddesc = arith.ori badbase, badpage : i1
bytes = arith.shli {len}, c3 : i64
past = arith.addi {ptr}, bytes : i64
wrap = arith.cmpi ult, past, {ptr} : i64
left = arith.cmpi ult, {ptr}, end : i64
right = arith.cmpi ugt, past, lo : i64
cross = arith.andi left, right : i1
badout = arith.ori wrap, cross : i1
invalid = arith.ori baddesc, badout : i1
dend = arith.addi {dma}, {size} : i64
dwrap = arith.cmpi ult, dend, {dma} : i64
below = arith.cmpi ult, {ptr}, dend : i64
above = arith.cmpi ugt, past, {dma} : i64
crossdma = arith.andi below, above : i1
nonempty = arith.cmpi ne, {size}, c0 : i64
overlap = arith.andi crossdma, nonempty : i1
unsafe = arith.ori dwrap, overlap : i1
enough = arith.cmpi uge, {size}, c4096 : i64
limit = arith.subi {size}, c4096 : i64
distinct = arith.cmpi ne, reqaddr, respaddr : i64
pair = arith.andi distinct, enough : i1
pages = arith.andi reqvalid, respvalid : i1
ok = arith.andi pair, pages : i1
positive = arith.cmpi uge, {count}, c1 : i64
bounded = arith.cmpi ule, {count}, c512 : i64
countok = arith.andi positive, bounded : i1
certbytes = arith.shli {count}, c12 : i64
capacity = arith.cmpi uge, {size}, certbytes : i64
room = arith.subi {size}, certbytes : i64
fits = arith.cmpi ule, {cert}, room : i64
certfits = arith.andi capacity, fits : i1
certaddr = arith.addi {dma}, {cert} : i64
certbits = arith.andi certaddr, c4095 : i64
aligned = arith.cmpi eq, certbits, c0 : i64
ceiling = arith.subi c2251799813685248, certbytes : i64
low = arith.cmpi ule, certaddr, ceiling : i64
addressok = arith.andi aligned, low : i1
certend = arith.addi certaddr, certbytes : i64
before = arith.cmpi ule, certend, lo : i64
after = arith.cmpi uge, certaddr, end : i64
apart = arith.ori before, after : i1
separate = arith.andi noreq, noresp : i1
isolated = arith.andi separate, apart : i1
rangeok = arith.andi countok, certfits : i1
certok = arith.andi rangeok, addressok : i1
valid = arith.andi certok, isolated : i1
allok = arith.andi ok, valid : i1
v912 = arith.constant 2147483666 : i64
raxbit = arith.constant 128 : i8
rbxbit = arith.constant 8 : i8
v1022 = arith.constant 28 : i8
lo = arith.subi base, c4096 : i64
last = arith.addi base, span : i64
end = arith.addi last, c4096 : i64
third = llvm.getelementptr out[2] : (!llvm.ptr) -> !llvm.ptr, i64
llvm.store volatile certaddr, p504 : i64, !llvm.ptr
llvm.store volatile {count}, p792 : i64, !llvm.ptr
llvm.store volatile reqaddr, p920 : i64, !llvm.ptr
llvm.store volatile respaddr, p928 : i64, !llvm.ptr
llvm.store volatile raxbit, p1015 : i8, !llvm.ptr
llvm.store volatile rbxbit, p1020 : i8, !llvm.ptr
info1 = llvm.load volatile p920 : !llvm.ptr -> i64
info2 = llvm.load volatile p928 : !llvm.ptr -> i64
rbx = llvm.load volatile p792 : !llvm.ptr -> i64
enospace = arith.constant 4294967296 : i64
retry = arith.cmpi eq, info2, enospace : i64
needed = arith.select retry, rbx, c0 : i64"
        )
        .lines()
        {
            expect(line);
        }
        for (n, offset) in [("req", req), ("resp", resp)] {
            for line in format!(
                "{n}fits = arith.cmpi ule, {offset}, limit : i64
{n}addr = arith.addi {dma}, {offset} : i64
{n}bits = arith.andi {n}addr, c4095 : i64
{n}aligned = arith.cmpi eq, {n}bits, c0 : i64
{n}low = arith.cmpi ule, {n}addr, c2251799813681152 : i64
{n}next = arith.addi {n}addr, c4096 : i64
{n}before = arith.cmpi ule, {n}next, lo : i64
{n}after = arith.cmpi uge, {n}addr, end : i64
{n}apart = arith.ori {n}before, {n}after : i1
{n}range = arith.andi {n}fits, {n}low : i1
{n}pageok = arith.andi {n}aligned, {n}apart : i1
{n}valid = arith.andi {n}range, {n}pageok : i1
left{n} = arith.cmpi ule, certend, {n}addr : i64
right{n} = arith.cmpi uge, certaddr, {n}next : i64
no{n} = arith.ori left{n}, right{n} : i1"
            )
            .lines()
            {
                expect(line);
            }
        }
        let control: Vec<_> = lines
            .iter()
            .filter_map(|l| l.split_once("scf.").map(|x| x.1))
            .collect();
        assert_eq!(
            control,
            [
                "if badlen -> (i64) {",
                "yield err : i64",
                "if invalid -> (i64) {",
                "yield err : i64",
                "if unsafe -> (i64) {",
                "yield err : i64",
                "if allok -> (i64) {",
                "yield c0 : i64",
                "yield err : i64",
                "yield status : i64",
                "yield checked : i64",
                "yield window : i64"
            ]
        );
        for (dst, value) in [("out", "info1"), ("second", "info2"), ("third", "needed")] {
            for v in [value, "c0"] {
                expect(&format!(
                    "llvm.store volatile {v}, {dst} {{alignment = 8 : i64}} : i64, !llvm.ptr"
                ));
            }
        }
        let d = wasi::temp();
        fs::write(d.0.join("m.mlir"), ml).unwrap();
        for tool in [
            "mlir-opt",
            "mlir-opt-20",
            "mlir-opt-19",
            "mlir-opt-18",
            "/opt/homebrew/opt/llvm/bin/mlir-opt",
        ] {
            match std::process::Command::new(tool)
                .arg(d.0.join("m.mlir"))
                .output()
            {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("{tool}: {e}"),
                Ok(o) => {
                    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                    return;
                }
            }
        }
        eprintln!("mlir-opt unavailable");
    }

    fn object(src: &str) -> Vec<u8> {
        use silex_codegen_mlir::native_verify::*;
        let (p, mut ir) = lower(src);
        ir.functions[0].linkage = silex_ir::Linkage::ExportC;
        ir.functions[0].name = "silex_main".into();
        let ll = silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, Some(X86), true).unwrap();
        let ml = silex_codegen_mlir::emit_mlir_with_mode(&ir, true);
        for (text, anchor, guard, gs, bitmap) in [
            (
                &ll,
                "asm sideeffect \"\", \"r\"(ptr @__silex_snp_guest_req)",
                "br i1",
                "addrspace(256)",
                "store volatile i8 28",
            ),
            (
                &ml,
                "llvm.inline_asm has_side_effects \"\", \"r\"",
                "scf.if",
                "!llvm.ptr<256>",
                "arith.constant 28 : i8",
            ),
        ] {
            let (_, body) = text.rsplit_once(anchor).unwrap();
            let (before, after) = body.split_once(guard).unwrap();
            assert!(
                before.contains("short")
                    && before.contains("large")
                    && !before.contains(gs)
                    && !before.contains("load")
                    && !before.contains("store")
            );
            let (before, after) = after.split_once(".byte 0xf3, 0x0f, 0x01, 0xd9").unwrap();
            assert!(
                before.contains(gs) && before.contains(bitmap) && before.contains("2147483666")
            );
            assert!(after.contains("r,r,r,~{memory}"));
            for off in [504, 792, 2048, 1008, 1016, 912, 920, 928, 936] {
                assert!(
                    after
                        .lines()
                        .any(|l| l.contains("store volatile") && l.contains(&format!("p{off}")))
                );
            }
        }
        let d = wasi::temp();
        fs::write(d.0.join("m.ll"), ll).unwrap();
        assert!(
            std::process::Command::new("clang")
                .current_dir(&d.0)
                .args([
                    "-target",
                    X86,
                    "-O2",
                    "-ffreestanding",
                    "-c",
                    "m.ll",
                    "-o",
                    "m.o"
                ])
                .status()
                .unwrap()
                .success()
        );
        let obj = fs::read(d.0.join("m.o")).unwrap();
        let expected = checked_expected(&p, &ir, &mut silex_diag::DiagBag::new()).unwrap();
        verify_native_object(&obj, X86, &expected).unwrap();
        let mut bare = expected_from_ir(&ir);
        bare.externs.insert("__silex_snp_guest_req".into());
        assert!(
            verify_native_object(&obj, X86, &bare)
                .unwrap_err()
                .contains("reserved")
        );
        obj
    }

    #[test]
    fn transport() {
        let m = entry();
        let dma = m.r[7];
        let g = m.registered.unwrap();
        let out = m.r[4] - 512;
        let invoke = |args: [u64; 8], info: u64| {
            let mut m = m.clone();
            for i in 0..3 {
                m.store(out + 8 * i, 8, 111 + i);
            }
            m.on_extended = Some(std::sync::Arc::new(move |_, _| {
                ([0; 4096], vec![], info, 7)
            }));
            execute(&mut m, args);
            m
        };
        let valid = [dma, 4 * P, 0, P, 2 * P, 2, out, 3];
        for (off, span) in [(1, P), (2 * P, P), (0, u64::MAX), (0, u64::MAX - g)] {
            let mut guest = m.clone();
            guest.gs = out - 128;
            guest.store(guest.gs, 8, off);
            guest.store(guest.gs + 8, 8, span);
            execute(&mut guest, valid);
            assert_eq!(guest.r[0], u64::MAX);
            assert!(guest.requests.is_empty());
            assert!(
                !guest
                    .writes
                    .iter()
                    .any(|&(a, _, _)| (out..out + 24).contains(&a))
            );
        }
        for (req, resp, cert) in [(2 * P, 3 * P, 0), (0, 3 * P, P), (3 * P, 0, P)] {
            let guest = invoke([dma, 4 * P, req, resp, cert, 2, out, 3], 0);
            assert_eq!(guest.r[0], 0);
            assert_eq!(guest.calls.len(), 1);
        }
        for len in [0, 1, 2, 1 << 61] {
            let mut args = valid;
            args[7] = len;
            let m = invoke(args, 0);
            assert_eq!(m.r[0], u64::MAX);
            assert!(m.requests.is_empty());
            let protected = |a: u64, n: usize| {
                [(m.gs, 16), (out, 24), (dma, 4 * P), (g - P, 3 * P)]
                    .iter()
                    .any(|&(p, size)| a < p + size && a + n as u64 > p)
            };
            assert!(!m.reads.iter().any(|&(a, n)| protected(a, n)));
            assert!(!m.writes.iter().any(|&(a, n, _)| protected(a, n)));
        }
        for (index, value) in [
            (6, g),
            (6, g - P),
            (6, dma),
            (6, dma - 8),
            (6, u64::MAX - 7),
            (0, u64::MAX - P),
        ] {
            let mut args = valid;
            args[index] = value;
            let m = invoke(args, 0);
            assert_eq!(m.r[0], u64::MAX);
            assert!(m.requests.is_empty());
            assert!(!m.writes.iter().any(
                |&(a, _, _)| (g - P..dma + 4 * P).contains(&a) || (out..out + 24).contains(&a)
            ));
        }
        for (index, value) in [
            (5, 0),
            (5, 513),
            (5, 3),
            (4, 2 * P + 1),
            (4, P),
            (4, 0),
            (4, P + 1),
            (2, P),
            (2, 3 * P),
            (3, 3 * P),
            (1, P - 1),
            (0, 1 << 51),
            (4, u64::MAX),
        ] {
            let mut args = valid;
            args[index] = value;
            let m = invoke(args, 0);
            assert_eq!(m.r[0], u64::MAX);
            assert!(m.requests.is_empty());
            assert_eq!([0, 8, 16].map(|i| m.load(out + i, 8)), [0; 3]);
        }
        for args in [
            [dma, 4 * P, 0, P, 2 * P, 5, out, 3],
            [dma, 600 * P, 0, P, 2 * P, 513, out, 3],
            [dma, 5 * P, 0, P, 2 * P + 1, 2, out, 3],
            [(1 << 51) - 3 * P, 4 * P, 0, P, 2 * P, 2, out, 3],
            [g + P, 8 * P, P, 2 * P, 0, 1, out, 3],
        ] {
            let m = invoke(args, 0);
            assert_eq!(m.r[0], u64::MAX);
            assert!(m.requests.is_empty());
            assert_eq!([0, 8, 16].map(|i| m.load(out + i, 8)), [0; 3]);
        }
        for info in [
            0,
            SNP_GUEST_VMM_ERR_INVALID_LEN,
            SNP_GUEST_VMM_ERR_INVALID_LEN | 0x16,
            SNP_GUEST_VMM_ERR_BUSY,
        ] {
            let m = invoke(valid, info);
            assert_eq!(m.r[0], 0);
            assert_eq!(
                [0, 8, 16].map(|i| m.load(out + i, 8)),
                [dma, info, if info == 1 << 32 { 7 } else { 0 }]
            );
            assert_eq!(
                m.calls,
                [[GHCB_SW_EXITCODE_SNP_EXT_GUEST_REQUEST, dma, dma + P, 0, 0]]
            );
            for off in [504, 792, 912, 920, 928, 936, 1008, 1016, 2048] {
                assert_eq!(m.load(g + off, 8), 0);
            }
        }
    }
    fn entry() -> Guest {
        use silex_codegen_mlir::boot_image::*;
        let mut w = Windows::default();
        w.set_dma(16384).unwrap();
        let image = build_with_windows(
            &[("probe".into(), object(REQUEST))],
            Format::IgvmSevSnp,
            16384,
            w,
        )
        .unwrap();
        let mut m = Guest::new(&image);
        assert_eq!(m.run(), Stop::Main);
        m
    }
    fn execute(m: &mut Guest, args: [u64; 8]) {
        // Reserve two stack arguments underneath the original return address.
        let ret = m.load(m.r[4], 8);
        m.r[4] -= 16;
        m.store(m.r[4], 8, ret);
        m.store(m.r[4] + 8, 8, args[6]);
        m.store(m.r[4] + 16, 8, args[7]);
        for (r, v) in [7, 6, 2, 1, 8, 9].into_iter().zip(args) {
            m.r[r] = v;
        }
        m.requests.clear();
        m.writes.clear();
        m.reads.clear();
        assert_eq!(m.run(), Stop::Returned);
    }
    #[test]
    fn frozen_images() {
        check_baseline();
        check_private_images();
    }
    const MAIN: &str = "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){let u=cap_unsafe(root);var words=[0u64;3];let status=tee_snp_extended_guest_request(inout dma,0usize,4096usize,8192usize,1usize,inout words[..]);if status!=0u64{trap();}}";

    #[test]
    fn link_matrix() {
        use silex_codegen_mlir::boot_image::*;

        for len in [0, 1] {
            let short = object(
                &REQUEST
                    .replace("{tee_snp", "{var words=[0u64;3];tee_snp")
                    .replace("inout dst)", "inout words[..LEN])")
                    .replace("LEN", &len.to_string()),
            );
            let msg = build_with_windows(
                &[("short".into(), short)],
                Format::IgvmSevSnp,
                16384,
                Windows::default(),
            )
            .unwrap_err();
            assert!(
                msg.contains("__silex_snp_guest_req: undefined external symbol"),
                "{msg}"
            );
        }
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(MAIN);
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                "--emit=exe",
                "--no-cache",
                "--boot-format=igvm",
                "--boot-tee=sev-snp",
            ],
            X86,
            Some("E0609_BOOT_IMAGE_LINK_FAILED"),
        );
        for src in [
            MAIN.to_string(),
            MAIN.replace("words[..]", "words[..2]"),
            MAIN.replace("let status=", "if false {let status=") + "}",
        ] {
            d.source(&src);
            for format in ["pvh", "multiboot2", "igvm"] {
                let flag = format!("--boot-format={format}");
                let mut args = vec![
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--emit=exe",
                    "--no-cache",
                    "--boot-dma-shared=8192",
                    &flag,
                ];
                if format == "igvm" {
                    args.push("--boot-tee=tdx");
                }
                let msg = d.run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
                assert!(
                    msg.contains("__silex_snp_guest_req: undefined external symbol"),
                    "{msg}"
                );
            }
        }
    }

    #[test]
    fn embedded_firewall() {
        use silex_diag::{DiagBag, ErrorCode, FileId};
        let mut d = DiagBag::new();
        let core = silex_parser::parse_module(
            FileId(0),
            "module core.extra fn f(){tee_snp_extended_guest_request();}",
            &mut d,
        )
        .unwrap();
        let user = silex_parser::parse_module(FileId(1), "module user fn f(){}", &mut d).unwrap();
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
                .any(|e| e.code == ErrorCode::E0503_MANIFEST_CAP_DENIED)
        );
    }

    #[test]
    fn targets_and_spaces() {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        for (src,err) in [(REQUEST.replace(",let u:cap Unsafe",""),"E0502"),(REQUEST.replace("@dma_shared","@host"),"E0401"),(REQUEST.replace("MutSlice[u64]","MutSlice[u64]@enclave"),"E0401"),("kernel fn k(inout dma:MutSlice[u8]@gpu,inout dst:MutSlice[u64]@gpu){tee_snp_extended_guest_request(inout dma,0usize,4096usize,8192usize,1usize,inout dst);}".into(),"E0604")]{
            d.source(&src);
            d.run(&["check","m.sx","--freestanding","--no-cache"],X86,Some(err));
        }
        d.source(REQUEST);
        for (mode, target) in [
            ("--dev", X86),
            ("--release", "x86_64-unknown-linux-gnu"),
            ("--release", "aarch64-unknown-none-elf"),
            ("--release", "wasm32-wasip1"),
        ] {
            let mut args = vec!["build", "m.sx", mode, "--no-cache", "--emit=obj"];
            if target.ends_with("none-elf") {
                args.push("--freestanding");
            }
            d.run(&args, target, Some("E0604"));
        }
    }

    #[test]
    fn worker_effect() {
        // Workers cannot obtain DMA descriptors in source. Inject the effect into
        // an otherwise valid worker graph to exercise the public IR gate.
        let src=format!("{REQUEST} fn helper(let u:cap Unsafe){{tee_vmgexit(2u64);}}
        fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){{helper(u);}}
        fn dispatch(let u:cap Unsafe,let input:Slice[u8],inout chunk:MutSlice[u8]){{tee_smp_run(u,input,inout chunk,worker);}}");
        let (_, ir) = lower(&src);
        silex_ir::verify_ir(&ir).unwrap();
        let request = ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .find(|i| matches!(i.kind, silex_ir::IrInst::TeeSnpExtendedGuestRequest(..)))
            .unwrap();
        for name in ["worker", "helper"] {
            let mut bad = ir.clone();
            bad.functions
                .iter_mut()
                .find(|f| f.source_name == name)
                .unwrap()
                .blocks[0]
                .insts
                .push(request.clone());
            let msg = silex_ir::verify_ir(&bad).unwrap_err().join(" ");
            assert!(
                msg.contains("E0604") && msg.contains("worker effect"),
                "{msg}"
            );
        }
    }
}
const IMPORTS: &str = "import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_retire,snp_channel_drop,snp_channel_has_pending,snp_channel_is_retired,snp_channel_seal_report_request,snp_channel_seal_report_request_ex,snp_channel_open_report_response};";
const MODES: [&str; 2] = ["--dev", "--release"];
#[test]
fn stack() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    for (name, call) in [
        (
            "seal",
            "snp_channel_seal_report_request(inout ch,data[..],0u32,inout page[..],d)",
        ),
        (
            "seal_ex",
            "snp_channel_seal_report_request_ex(inout ch,data[..],0u32,2u8,inout page[..],d)",
        ),
        (
            "open",
            "snp_channel_open_report_response(inout ch,page[..],inout report[..],d)",
        ),
    ] {
        d.source(&format!("{IMPORTS} fn main(sink root:RootCap)->i32{{let d=cap_declassify(root);var ch:SnpGuestChannel@enclave=snp_channel();var page=[0u8;4096];let data=[0u8;64];var report=[0u8;1184];let ok={call};snp_channel_drop(sink ch);if ok{{1i32}}else{{0i32}}}}"));
        for mode in MODES {
            let log = d.run(
                &[
                    "build",
                    "m.sx",
                    mode,
                    "--no-cache",
                    "--emit=exe",
                    "--max-stack-bytes=16384",
                ],
                "",
                None,
            );
            let size = log
                .split_once("\"max_call_chain_bytes\":")
                .unwrap()
                .1
                .split([',', '}'])
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            eprintln!("{name} {mode} {size}");
            assert!((1..=16_384).contains(&size));
        }
    }
}

#[allow(dead_code)]
mod hosted {
    use super::{IMPORTS, tee_abi_ref, wasi};
    include!("common/tdx_quote.rs");

    #[test]
    fn vlek_stack() {
        let f = Fixture::new();
        for mode in MODES {
            f.build(mode,"module m import std.tee {verify_sev_snp_report_with_vlek_chain}; fn main(sink root:RootCap)->i32{let b=[0u8;64]; match verify_sev_snp_report_with_vlek_chain(b[..],b[..],b[..],b[..],b[..],1800000000u64,0u8,b[..],b[..],b[..48],0u64){Option::None=>0i32,Option::Some(id)=>1i32}}",48128);
        }
    }

    fn probes(f: &Fixture, src: &str) {
        fs::write(f.0.join("driver.c"), DRIVER).unwrap();
        for mode in MODES {
            f.build(mode, src, 0);
            assert!(
                Command::new("cc")
                    .current_dir(&f.0)
                    .args(["driver.c", "m.o", "-o", &format!("probe{mode}")])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    fn table(entries: &[([u8; 16], &[u8])]) -> Bytes {
        let mut raw = vec![0; (entries.len() + 1) * SNP_CERT_TABLE_ENTRY_SIZE];
        for (i, (id, data)) in entries.iter().enumerate() {
            let pos = i * SNP_CERT_TABLE_ENTRY_SIZE;
            let offset = u32::try_from(raw.len()).unwrap();
            raw[pos..pos + 16].copy_from_slice(id);
            raw[pos + 16..pos + 20].copy_from_slice(&offset.to_le_bytes());
            raw[pos + 20..pos + 24]
                .copy_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            raw.extend_from_slice(data);
        }
        raw
    }
    #[test]
    fn parser() {
        let f = Fixture::new();
        probes(
            &f,
            r#"module m
import core.tee {parse_snp_cert_table,SnpCertSpan};
fn flag(let s:Option[SnpCertSpan],copy bit:u32)->u32{
 match s {Option::None=>0u32,Option::Some(x)=>{if x.len==2usize && x.offset>=48usize{bit}else{128u32}}}
}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let count:Slice[u8],let a:Slice[u8],let b:Slice[u8],let c:Slice[u8],let d:Slice[u8],let e:Slice[u8],let f:Slice[u8])->u32{
 match parse_snp_cert_table(raw){
 Option::None=>0u32,Option::Some(t)=>{
 let mask=flag(t.vcek,1u32)|flag(t.vlek,2u32)|flag(t.ask,4u32)|flag(t.ark,8u32)|flag(t.crl,16u32);
 if mask==op && t.entry_count==count.len{1u32}else{2u32}
 }}
}"#,
        );
        let check = |raw: &[u8], count: usize, mask, ok| {
            f.check(
                "table",
                mask,
                [raw, &vec![0; count], &[], &[], &[], &[], &[], &[]],
                ok,
            );
        };
        check(&[0; 24], 0, 0, true);
        check(&[0; 23], 0, 0, false);
        let known = [
            SNP_GUID_VCEK,
            SNP_GUID_VLEK,
            SNP_GUID_ASK,
            SNP_GUID_ARK,
            SNP_GUID_CRL,
        ];
        let mut entries: Vec<_> = known.into_iter().map(|id| (id, &b"xy"[..])).collect();
        for id in 6..=16 {
            entries.push(([id; 16], b"xy"));
        }
        check(&table(&entries[..15]), 15, 31, true);
        check(&table(&entries), 16, 31, false);
        let mut mixed = SNP_GUID_VLEK;
        mixed[..4].reverse();
        mixed[4..6].reverse();
        mixed[6..8].reverse();
        check(&table(&[(mixed, b"xy")]), 1, 0, true);
        for id in [mixed, SNP_GUID_ASK] {
            check(&table(&[(id, b"xy"), (id, b"xy")]), 2, 0, false);
        }
        let raw = table(&[(SNP_GUID_VLEK, b"xy"), (mixed, b"zw")]);
        check(&raw, 2, 2, true);
        check(&raw[..48], 2, 2, false);
        for (pos, v) in [
            (16, 71u32),
            (16, u32::MAX),
            (20, 0),
            (40, 73),
            (40, 75),
            (44, u32::MAX),
            (64, 1),
            (68, 1),
        ] {
            let mut bad = raw.clone();
            bad[pos..pos + 4].copy_from_slice(&v.to_le_bytes());
            check(&bad, 2, 2, false);
        }
    }
    // OpenSSL is linked only into this independent fixture process.
    const GCM: &str = r"
#include <openssl/evp.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#if OPENSSL_VERSION_MAJOR < 3
#error OpenSSL 3 required
#endif
int main(int argc, char **argv) {
    unsigned char key[32], iv[12]={0}, page[4096], buf[1216];
    int enc=argc==2, n=0, end=0;
    memset(key,7,sizeof key);
    assert(fread(page,1,sizeof page,stdin)==sizeof page);
    memcpy(iv,page+32,8);
    int len=page[54]+256*page[55];
    assert(len==96 || len==1216);
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    assert(ctx && EVP_CipherInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,iv,enc));
    assert(EVP_CipherUpdate(ctx,NULL,&n,page+48,48));
    assert(EVP_CipherUpdate(ctx,buf,&n,page+96,len) && n==len);
    if(!enc) assert(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,16,page));
    assert(EVP_CipherFinal_ex(ctx,buf+n,&end) && end==0);
    if(enc) assert(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_GET_TAG,16,page));
    EVP_CIPHER_CTX_free(ctx);
    memcpy(page+96,buf,len);
    assert(fwrite(page,1,sizeof page,stdout)==sizeof page);
}";
    fn fixture() -> Fixture {
        let f = Fixture::new();
        fs::write(f.0.join("gcm.c"), GCM).unwrap();
        let mut cmd = Command::new("cc");
        cmd.current_dir(&f.0);
        if cfg!(target_os = "macos") {
            cmd.args([
                "-I/opt/homebrew/opt/openssl@3/include",
                "-L/opt/homebrew/opt/openssl@3/lib",
            ]);
        }
        assert!(
            cmd.args(["gcm.c", "-lcrypto", "-o", "gcm"])
                .status()
                .unwrap()
                .success()
        );
        f
    }
    fn crypt(f: &Fixture, page: &[u8], seal: bool) -> [u8; 4096] {
        let mut cmd = Command::new(f.0.join("gcm"));
        if seal {
            cmd.arg("seal");
        }
        let out = run(cmd, page);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout.try_into().unwrap()
    }
    fn message(seq: u64, report: Option<&[u8]>) -> [u8; 4096] {
        let mut page = [0; 4096];
        page[32..40].copy_from_slice(&seq.to_le_bytes());
        page[48..56].copy_from_slice(&[1, 1, 96, 0, 5, 1, 96, 0]);
        page[60] = 2;
        if let Some(raw) = report {
            page[52] = 6;
            page[54..56].copy_from_slice(&1216u16.to_le_bytes());
            page[100..104].copy_from_slice(&1184u32.to_le_bytes());
            page[128..1312].copy_from_slice(raw);
        } else {
            page[96..160].fill(8);

            page[164] = 1;
        }
        page
    }

    fn certificate(
        f: &Fixture,
        issuer: &str,
        subject: &str,
        serial: u8,
        extensions: &[Bytes],
    ) -> Bytes {
        let (alg, option) = if matches!(subject, "vcek" | "vlek") {
            ("EC", "ec_paramgen_curve:secp384r1")
        } else {
            ("RSA", "rsa_keygen_bits:4096")
        };
        if !f.0.join(subject).exists() {
            f.openssl(
                &[
                    "genpkey",
                    "-algorithm",
                    alg,
                    "-pkeyopt",
                    option,
                    "-out",
                    subject,
                ],
                &[],
            );
        }
        let key = f.openssl(&["pkey", "-in", subject, "-pubout", "-outform", "DER"], &[]);
        let pss = pss();
        let tbs = seq(&[
            der(160, &int(2)),
            int(serial),
            pss.clone(),
            dn(issuer),
            seq(&[der(23, b"240101000000Z"), der(23, b"340101000000Z")]),
            dn(subject),
            key,
            der(163, &seq(extensions)),
        ]);
        signed(f, issuer, tbs)
    }
    fn pss() -> Bytes {
        let hash = seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), der(5, &[])]);
        let mgf = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 8]), hash.clone()]);
        let params = seq(&[
            der(160, &hash),
            der(161, &mgf),
            der(162, &int(48)),
            der(163, &int(1)),
        ]);
        seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 10]), params])
    }
    fn signed(f: &Fixture, issuer: &str, tbs: Bytes) -> Bytes {
        let pss = pss();
        let mut signature = vec![0];
        signature.extend(f.openssl(
            &[
                "dgst",
                "-sha384",
                "-sign",
                issuer,
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:48",
            ],
            &tbs,
        ));
        seq(&[tbs, pss, der(3, &signature)])
    }
    fn signed_report(f: &Fixture, key: &str, flags: u8) -> Bytes {
        signed_report_custom(f, key, flags, 25, 0)
    }
    fn signed_report_custom(
        f: &Fixture,
        key: &str,
        flags: u8,
        family: u8,
        reserved_tcb: u8,
    ) -> Bytes {
        let mut raw = vec![0; 1184];
        raw[0] = 5;
        raw[4] = 5;
        raw[8] = 1;
        raw[SNP_REPORT_OFF_FLAGS] = flags;
        raw[52] = 1;
        raw[80..144].fill(8);
        raw[144..192].fill(9);
        raw[384..392].copy_from_slice(&[1, 2, reserved_tcb, 0, 0, 0, 3, 129]);
        raw[392] = family;
        raw[393] = 1;
        raw[416..480].fill(6);
        let sig = f.openssl(&["dgst", "-sha384", "-sign", key], &raw[..672]);
        let mut p = 2;
        for base in [672, 744] {
            assert_eq!(sig[p], 2);
            let n = usize::from(sig[p + 1]);
            p += 2;
            for i in 0..n.min(48) {
                raw[base + i] = sig[p + n - 1 - i];
            }
            p += n;
        }
        assert_eq!(p, sig.len());
        raw
    }
    fn crl(f: &Fixture, serial: u8) -> Bytes {
        let date = der(23, b"250101000000Z");
        let tbs = seq(&[
            int(1),
            pss(),
            dn("ark"),
            date.clone(),
            der(23, b"320101000000Z"),
            seq(&[seq(&[int(serial), date])]),
            der(160, &seq(&[ext(&[85, 29, 20], false, &int(5))])),
        ]);
        signed(f, "ark", tbs)
    }
    const PROGRAM: &str = r"

import std.tee {SNP_KEY_SEL_VCEK,SNP_KEY_SEL_VLEK};


fn main(sink root:RootCap)->i32{
    let d=cap_declassify(root);
    let c=cap_stdio(root);
    let pair=stdio_take(sink c);
    let handles=match sink pair{Ok(x)=>sink x,Err(e)=>return e};
    let StdioPair{stdin,stdout}=sink handles;
    var input:Stdin=sink stdin;
    var output:Stdout=sink stdout;
    var buf=[0u8;4098];
    var p=0usize;
    while p<buf.len{
        let n=match stdin_read(inout input,inout buf[p..]){Ok(x)=>x,Err(_)=>trap()};
        if n==0usize{trap();}
        p=p+n;
    }
    let _=stdin_close(sink input);
    var ch:SnpGuestChannel@enclave=snp_channel();
    let result=exercise(inout ch,buf[..],inout output,d);
    snp_channel_drop(sink ch);
    let _=stdout_close(sink output);
    result
}

fn exercise(inout ch:SnpGuestChannel@enclave,let buf:Slice[u8],inout output:Stdout,let d:cap Declassify)->i32{
    let data=[8u8;64];
    var key:[u8;32]@enclave=[7u8;32];
    var page=[99u8;4096];
    var report=[88u8;1184];
    let zeros=[0u8;4096];
    if !snp_channel_init(inout ch,inout key[..],2u8,1u32,d){return 1i32;}
    let invalid=[0u8,3u8,255u8];
    for i in 0..3{
        page[0]=1u8;
        if snp_channel_seal_report_request_ex(inout ch,data[..],0u32,invalid[i],inout page[..],d) || ct_eq_bytes(page[..],zeros[..])!=1u8 || snp_channel_is_retired(ch,d) || snp_channel_has_pending(ch,d){return 2i32;}
    }
    let select=if buf[0]==1u8{SNP_KEY_SEL_VCEK}else{SNP_KEY_SEL_VLEK};
    if !snp_channel_seal_report_request_ex(inout ch,data[..],0u32,select,inout page[..],d){return 3i32;}
    match stdout_write(inout output,page[..]){Ok(n)=>{if n!=4096usize{return 4i32;}},Err(_)=>return 5i32}
    let ok=snp_channel_open_report_response(inout ch,buf[2..],inout report[..],d);
    if ok!=(buf[1]==1u8) || snp_channel_has_pending(ch,d) || snp_channel_is_retired(ch,d)==ok{return 6i32;}
    if !ok && ct_eq_bytes(report[..],zeros[..1184])!=1u8{return 7i32;}
    if ok{
        match stdout_write(inout output,report[..]){Ok(n)=>{if n!=1184usize{return 8i32;}},Err(_)=>return 9i32}
    }
    0i32
}";
    #[test]
    fn channel() {
        let f = fixture();
        let d = wasi::temp();
        d.grant("\"Declassify\",\"Stdio\",\"Sandbox\"");
        d.source(&format!("{IMPORTS} {PROGRAM}"));
        for mode in MODES {
            d.run(
                &["build", "m.sx", mode, "--emit=exe", "--no-cache"],
                "",
                None,
            );
            for selection in [SNP_KEY_SEL_VCEK, SNP_KEY_SEL_VLEK] {
                let selection = u8::try_from(selection).unwrap();
                let mut req = message(1, None);
                req[SNP_GUEST_MSG_HDR_SIZE + SNP_MSG_REPORT_REQ_OFF_KEY_SEL] = selection;
                let expected = crypt(&f, &req, true);
                for flags in [SNP_SIGNING_KEY_VCEK, SNP_SIGNING_KEY_VLEK, 8, 28] {
                    let mut raw = [0u8; 1184];
                    raw[80..144].fill(8);
                    raw[SNP_REPORT_OFF_FLAGS] = flags;
                    let resp = crypt(&f, &message(2, Some(&raw)), true);
                    let ok = flags == 4 * (selection - 1);
                    let input = [&[selection, u8::from(ok)][..], &resp].concat();
                    let result = run(Command::new(d.0.join("m")), &input);
                    assert!(
                        result.status.success(),
                        "{mode} {selection} {flags} {:?} {} bytes {}",
                        result.status,
                        result.stdout.len(),
                        String::from_utf8_lossy(&result.stderr)
                    );
                    assert_eq!(&result.stdout[..4096], &expected);
                    if ok {
                        assert_eq!(&result.stdout[4096..], &raw);
                    }
                }
            }
        }
    }
    // A single guest invocation retries without sealing another message. Recover
    // the private copy from the simulated stack, never parse the live DMA window.
    fn capture(f: &Fixture, certs: Bytes, raw: &[u8]) -> Bytes {
        use super::machine::snp::{Guest, Stop};
        let mut req = message(1, None);
        req[164] = 2;
        let request = crypt(f, &req, true);
        let response = crypt(f, &message(2, Some(raw)), true);
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(r"fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
            let u=cap_unsafe(root);
            var words=[99u64;3];
            let first=tee_snp_extended_guest_request(inout dma,0usize,4096usize,8192usize,1usize,inout words[..]);
            if first!=0u64 || words[1]!=4294967296u64 || words[2]!=2u64{trap();}
            let pages=words[2] as usize;
            let second=tee_snp_extended_guest_request(inout dma,0usize,4096usize,8192usize,pages,inout words[..]);
            if second!=0u64 || words[1]!=0u64 || words[2]!=0u64{trap();}
            var snapshot=[0u8;16384];
            copy_from_dma(dma,inout snapshot[..]);
            if snapshot[8192]!=168u8{trap();}
        }");
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                "--no-cache",
                "--emit=exe",
                "--boot-format=igvm",
                "--boot-tee=sev-snp",
                "--boot-dma-shared=16384",
                "--max-stack-bytes=32768",
            ],
            "x86_64-unknown-none-elf",
            None,
        );
        let mut m = Guest::new(&fs::read(d.0.join("m")).unwrap());
        assert_eq!(m.run(), Stop::Main);
        let dma = m.r[7];
        for (i, &v) in request.iter().enumerate() {
            m.store(dma + i as u64, 1, u64::from(v));
        }
        for a in 8192..16384 {
            m.store(dma + a, 1, 0);
        }
        m.writes.clear();
        m.on_extended = Some(std::sync::Arc::new(move |page, pages| {
            assert_eq!(page, &request);
            if pages == 1 {
                ([0; 4096], vec![], SNP_GUEST_VMM_ERR_INVALID_LEN, 2)
            } else {
                assert_eq!(pages, 2);
                (response, certs.clone(), 0, 77)
            }
        }));
        assert_eq!(m.run(), Stop::Returned);
        assert_eq!(m.calls.len(), 2);
        let addr = m
            .writes
            .iter()
            .map(|w| w.0)
            .find(|&a| {
                a < dma
                    && m.load(a, 1) == 168
                    && m.load(a, 8) == u64::from_le_bytes(SNP_GUID_VLEK[..8].try_into().unwrap())
            })
            .unwrap();
        let snapshot: Bytes = (0..8192)
            .map(|i| u8::try_from(m.load(addr + i, 1)).unwrap())
            .collect();
        let sealed: Bytes = (0..4096)
            .map(|i| u8::try_from(m.load(addr - 4096 + i, 1)).unwrap())
            .collect();
        assert_eq!(&crypt(f, &sealed, false)[128..1312], raw);
        snapshot
    }
    const VERIFY: &str = r#"module m
import core.tee {parse_snp_cert_table};
import std.tee {verify_sev_snp_report_with_vlek_chain,verify_sev_snp_report_with_chain,verify_sev_snp_report_with_chain_ex,verified_snp_vlek_version,verified_snp_vlek_report_data,verified_snp_vlek_measurement};
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let certs:Slice[u8],let csp:Slice[u8],let data:Slice[u8],let measurement:Slice[u8],let unused:Slice[u8],let spare:Slice[u8])->u32{
 let t=match parse_snp_cert_table(certs){Option::None=>return 3u32,Option::Some(x)=>x};
 let v=match t.vlek{Option::None=>return 3u32,Option::Some(x)=>x};
 let a=match t.ask{Option::None=>return 3u32,Option::Some(x)=>x};
 let c=match t.crl{Option::None=>return 3u32,Option::Some(x)=>x};
 let leaf=certs[v.offset..v.offset+v.len];
 let ca=certs[a.offset..a.offset+a.len];
 let n=if op==2u32{0usize}else{c.len};
 let crl=certs[c.offset..c.offset+n];
 let now=1800000000u64;
 if op==4u32{return match verify_sev_snp_report_with_chain(raw,leaf,ca,root,crl,now,data,measurement,0u64){Option::None=>0u32,Option::Some(x)=>1u32};}
 if op==5u32{return match verify_sev_snp_report_with_chain_ex(raw,leaf,ca,root,crl,now,0u8,data,measurement,0u64){Option::None=>0u32,Option::Some(x)=>1u32};}
 let generation=if op==1u32{1u8}else{if op==6u32{255u8}else{0u8}};
 let floor=if op==3u32{2u64}else{if op==7u32{65536u64}else{1u64}};
 match verify_sev_snp_report_with_vlek_chain(raw,leaf,ca,root,crl,now,generation,csp,data,measurement,floor){
 Option::None=>0u32,Option::Some(id)=>{
 let r=verified_snp_vlek_report_data(id);
 let m=verified_snp_vlek_measurement(id);
 if verified_snp_vlek_version(id)==5u32 && ct_eq_bytes(r[..],data)==1u8 && ct_eq_bytes(m[..],measurement)==1u8{1u32}else{2u32}
 }}
}"#;
    #[test]
    fn vlek_chain() {
        let f = fixture();
        probes(&f, VERIFY);
        let root = certificate(&f, "ark", "ark", 1, &ca_ext(1));
        let ca = certificate(&f, "ark", "asvk", 2, &ca_ext(0));
        let other = certificate(&f, "other", "other", 1, &ca_ext(1));
        let good = crl(&f, 9);
        let revoked = crl(&f, 2);
        let field = |suffix: &[u8], v: Bytes| {
            ext(
                &[&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat(),
                false,
                &v,
            )
        };
        let mut base = vec![field(&[1], int(0))];
        for (id, n) in [(1, 1), (2, 2), (3, 3), (8, 129)] {
            base.push(field(&[3, id], int(n)));
        }
        let csp = field(&[5], der(22, b"Acme"));
        let hw = field(&[4], vec![6; 64]);
        let issue = |key: &str, extra: Vec<Bytes>| {
            certificate(&f, "asvk", key, 0, &[base.clone(), extra].concat())
        };
        let leaf = issue("vlek", vec![csp.clone()]);
        let chip = issue("vcek", vec![hw.clone()]);
        let raw = signed_report(&f, "vlek", SNP_SIGNING_KEY_VLEK);
        let legacy = signed_report(&f, "vcek", SNP_SIGNING_KEY_VCEK);
        let pack = |v: &[u8], list: &[u8]| {
            table(&[
                (SNP_GUID_VLEK, v),
                (SNP_GUID_ASK, &ca),
                (SNP_GUID_CRL, list),
                (SNP_GUID_ARK, &other),
            ])
        };
        let valid = pack(&leaf, &good);
        let snapshot = capture(&f, valid.clone(), &raw);
        assert_eq!(snapshot[..valid.len()], valid);
        let data = [8; 64];
        let measure = [9; 48];
        let check = |op, report: &[u8], certs: &[u8], ok| {
            f.check(
                "chain",
                op,
                [report, &root, certs, b"Acme", &data, &measure, &[], &[]],
                ok,
            );
        };
        check(0, &raw, &snapshot, true);
        for op in [1, 2, 3, 4, 5, 6, 7] {
            check(op, &raw, &valid, false);
        }
        let mut bad = raw.clone();
        bad[672] ^= 1;
        check(0, &bad, &valid, false);
        check(0, &raw, &pack(&leaf, &revoked), false);
        let mut wrong = good.clone();
        *wrong.last_mut().unwrap() ^= 1;
        check(0, &raw, &pack(&leaf, &wrong), false);
        check(0, &legacy, &valid, false);
        // Isolate VLEK SIGNING_KEY, Milan/Genoa family, and reserved TCB checks with valid VLEK sigs.
        for flags in [SNP_SIGNING_KEY_VCEK, 8, 28] {
            check(0, &signed_report(&f, "vlek", flags), &valid, false);
        }
        check(
            0,
            &signed_report_custom(&f, "vlek", SNP_SIGNING_KEY_VLEK, 26, 0),
            &valid,
            false,
        );
        check(
            0,
            &signed_report_custom(&f, "vlek", SNP_SIGNING_KEY_VLEK, 25, 1),
            &valid,
            false,
        );
        check(0, &raw, &pack(&chip, &good), false);
        for extra in [
            vec![],
            vec![field(&[5], der(12, b"Acme"))],
            vec![csp.clone(), csp.clone()],
            vec![csp.clone(), hw.clone()],
        ] {
            check(0, &raw, &pack(&issue("vlek", extra), &good), false);
        }
        let confused = issue("vcek", vec![hw, csp]);
        for op in [4, 5] {
            check(op, &legacy, &pack(&chip, &good), true);
            check(op, &legacy, &pack(&confused, &good), false);
            check(op, &raw, &pack(&chip, &good), false);
        }
        let mut flipped = data;
        flipped[0] ^= 1;
        let mut changed = measure;
        changed[0] ^= 1;
        let reject = |root: &[u8], csp: &[u8], data: &[u8], measurement: &[u8]| {
            f.check(
                "policy",
                0,
                [&raw, root, &valid, csp, data, measurement, &[], &[]],
                false,
            );
        };
        reject(&other, b"Acme", &data, &measure);
        for id in [&b"Acma"[..], b"", b"Ac\x1fe", &[65; 65]] {
            reject(&root, id, &data, &measure);
        }
        for d in [&flipped[..], &[]] {
            reject(&root, b"Acme", d, &measure);
        }
        for m in [&changed[..], &[]] {
            reject(&root, b"Acme", &data, m);
        }
    }
}
