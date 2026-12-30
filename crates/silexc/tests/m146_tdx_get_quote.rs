#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use machine::{
    P, TAG,
    snp::{Guest, Stop, VpInfo},
};
use std::{fs, sync::Arc};
use tee_abi_ref::*;
const X86: &str = "x86_64-unknown-none-elf";
const REQUEST: &str = "fn request(inout dma:MutSlice[u8]@dma_shared,copy a:usize,copy b:usize,inout dst:MutSlice[u64],let u:cap Unsafe)->u64{tee_tdx_get_quote(inout dma,a,b,inout dst)}";

#[test]
fn embedded_firewall() {
    use silex_diag::{DiagBag, ErrorCode, FileId};
    let mut d = DiagBag::new();
    let core = silex_parser::parse_module(
        FileId(0),
        "module core.extra fn f(){tee_tdx_get_quote();}",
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
    let check = |src: &str, err| {
        d.source(src);
        d.run(
            &["check", "m.sx", "--freestanding", "--no-cache"],
            X86,
            Some(err),
        );
    };
    check(&REQUEST.replace(",let u:cap Unsafe", ""), "E0502");
    check(&REQUEST.replace("b:usize", "b:u32"), "E0202");
    for space in ["host", "enclave", "gpu", "gpu_shared"] {
        check(
            &REQUEST.replace("@dma_shared", &format!("@{space}")),
            "E0401",
        );
    }
    for space in ["enclave", "dma_shared"] {
        check(
            &REQUEST.replace("MutSlice[u64]", &format!("MutSlice[u64]@{space}")),
            "E0401",
        );
    }
    for arg in ["a:usize", "b:usize"] {
        check(&REQUEST.replace(arg, &format!("{arg}@enclave")), "E0401");
    }
    check(
        "kernel fn k(inout dma:MutSlice[u8]@gpu,inout dst:MutSlice[u64]@gpu){tee_tdx_get_quote(inout dma,0usize,4096usize,inout dst);}",
        "E0604",
    );
    d.source(REQUEST);
    for (mode, target) in [
        ("--dev", X86),
        ("--release", "x86_64-unknown-linux-gnu"),
        ("--release", "aarch64-unknown-none-elf"),
        ("--release", "wasm32-wasip1"),
        ("--release", "riscv32imac-unknown-none-elf"),
    ] {
        let mut args = vec!["build", "m.sx", mode, "--no-cache", "--emit=obj"];
        if target.ends_with("none-elf") {
            args.push("--freestanding");
        }
        d.run(&args, target, Some("E0604"));
    }
}

fn lower(src: &str) -> (silex_typeck::TypedProgram, silex_ir::IrProgram) {
    let mut diag = silex_diag::DiagBag::new();
    let module =
        silex_parser::parse_module(silex_diag::FileId(0), &format!("module m {src}"), &mut diag)
            .unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let layout = silex_ast::TargetLayout::from_triple(Some(X86)).unwrap();
    let p = silex_typeck::check_package_with_core(
        &[("m.sx".into(), module)],
        &[],
        policy,
        false,
        layout,
        &mut diag,
    )
    .unwrap()
    .remove(0);
    let ir = silex_ir::lower_program(&p, &mut diag).unwrap();
    (p, ir)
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
        .find(|i| matches!(i.kind, silex_ir::IrInst::TeeTdxGetQuote(..)))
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
fn object(src: &str) -> Vec<u8> {
    use silex_codegen_mlir::native_verify::*;
    let (p, mut ir) = lower(src);
    ir.functions[0].linkage = silex_ir::Linkage::ExportC;
    ir.functions[0].name = "silex_main".into();
    let ll = silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, Some(X86), true).unwrap();
    let ml = silex_codegen_mlir::emit_mlir_with_mode(&ir, true);

    let constraints = "={rax},={rcx},={r10},={r11},={r12},={r13},={r14},0,1,2,3,4,5,6,~{dirflag},~{fpsr},~{flags},~{memory}";
    for (text, guard) in [(&ll, "br i1"), (&ml, "scf.if")] {
        let (_, body) = text.split_once(r#""", "r""#).unwrap();
        let (before, after) = body
            .split_once("short =")
            .unwrap()
            .1
            .split_once(guard)
            .unwrap();
        assert!(
            before.contains("overlap")
                && before.contains("wrapped")
                && !before.contains("load")
                && !before.contains("store")
        );
        assert_eq!(body.matches("store volatile").count(), 2);
        let (pre, post) = after.split_once(".byte 0x66, 0x0f, 0x01, 0xcc").unwrap();
        assert!(pre.contains("aligned") && pre.contains("bounded"));
        assert!(post.contains(constraints) && post.contains("select") && post.contains("r10"));
        for n in [
            TDG_VP_VMCALL_MASK_GET_QUOTE,
            TDG_VP_VMCALL_SUBFUNC_GET_QUOTE,
            TAG,
            2_097_152,
            2_305_843_009_213_693_951,
        ] {
            assert!(body.contains(&n.to_string()));
        }
    }
    assert!(ll.contains(r#"call void asm sideeffect "", "r"(ptr @__silex_tdx_get_quote)"#));
    assert!(ll.contains(&format!(
        "(i64 {TDG_VP_VMCALL_LEAF}, i64 15360, i64 0, i64 65538,"
    )));
    assert!(ml.contains("llvm.mlir.addressof @__silex_tdx_get_quote"));
    assert!(ll.contains("store volatile i64 -1, ptr %quote"));
    assert!(
        ll.lines()
            .any(|l| l.contains("vmm = select i1") && l.ends_with("r10, i64 -1"))
    );
    assert!(ml.lines().any(|l| l.contains("vmm = arith.select")
        && l.contains("r10,")
        && l.ends_with("err : i64")));
    assert!(ml.lines().any(|l| l.contains("llvm.store volatile")
        && l.contains("err,")
        && l.contains("alignment = 8")));
    // Verify exact MLIR guard/bounds/ABI predicates, extractvalue indices, and scf.yield results
    // so broken MLIR mutations cannot slip past variable-name checks.
    for required in [
        "err = arith.constant -1 : i64",
        "bit = arith.constant 140737488355328 : i64",
        "c0 = arith.constant 0 : i64",
        "c3 = arith.constant 3 : i64",
        "c2305843009213693951 = arith.constant 2305843009213693951 : i64",
        "c4096 = arith.constant 4096 : i64",
        "c2097152 = arith.constant 2097152 : i64",
        "c4095 = arith.constant 4095 : i64",
        "short = arith.cmpi eq,",
        "large = arith.cmpi ugt,",
        "badlen = arith.ori",
        "wrap = arith.cmpi ult,",
        "dwrap = arith.cmpi ult,",
        "below = arith.cmpi ult,",
        "above = arith.cmpi ugt,",
        "cross = arith.andi",
        "nonempty = arith.cmpi ne,",
        "overlap = arith.andi",
        "wrapped = arith.ori",
        "invalid = arith.ori",
        "reject = arith.ori",
        "minimum = arith.cmpi uge,",
        "maximum = arith.cmpi ule,",
        "multiple = arith.cmpi eq,",
        "range = arith.andi",
        "pages = arith.andi",
        "enough = arith.cmpi uge,",
        "fits = arith.cmpi ule,",
        "inside = arith.andi",
        "aligned = arith.cmpi eq,",
        "low = arith.cmpi ult,",
        "bounded = arith.cmpi ule,",
        "gpa = arith.andi",
        "address = arith.andi",
        "buffer = arith.andi",
        "valid = arith.andi",
        "shared = arith.ori",
        "mask = arith.constant 15360 : i64",
        "op = arith.constant 65538 : i64",
        "rax = llvm.extractvalue",
        "regs[0] :",
        "r10 = llvm.extractvalue",
        "regs[2] :",
        "ok = arith.cmpi eq,",
    ] {
        assert!(ml.contains(required), "missing MLIR clause `{required}`:\n{ml}");
    }
    assert!(ml.lines().any(|l| l.contains("= scf.if ") && l.contains("reject -> (i64)")));
    assert!(ml.lines().any(|l| l.contains("= scf.if ") && l.contains("valid -> (i64)")));
    assert!(ml.lines().any(|l| l.contains("shared = arith.ori") && l.contains("addr,") && l.contains("bit : i64")));
    assert!(ml.lines().any(|l| l.contains("reject = arith.ori") && l.contains("invalid,") && l.contains("overlap : i1")));
    assert!(ml.lines().any(|l| l.contains("valid = arith.andi") && l.contains("buffer,") && l.contains("address : i1")));
    assert!(ml.lines().any(|l| l.contains("ok = arith.cmpi eq,") && l.contains("rax,") && l.contains("c0 : i64")));
    assert_eq!(
        ml.lines()
            .filter(|l| l.trim().starts_with("scf.yield ") && l.ends_with("err : i64"))
            .count(),
        2
    );
    assert!(
        ml.lines()
            .any(|l| l.trim().starts_with("scf.yield ") && l.ends_with("rax : i64"))
    );
    assert!(
        ml.lines()
            .any(|l| l.trim().starts_with("scf.yield ") && l.ends_with("status : i64"))
    );
    let asm = ml.lines().find(|l| l.contains(constraints)).unwrap();
    let inputs = asm
        .split_once(constraints)
        .unwrap()
        .1
        .trim_start_matches('"')
        .trim()
        .split_once(" : ")
        .unwrap()
        .0
        .split(", ")
        .collect::<Vec<_>>();
    assert_eq!(inputs.len(), 7);
    for (i, suffix) in [
        (0, "c0"),
        (1, "mask"),
        (2, "c0"),
        (3, "op"),
        (4, "shared"),
        (6, "c0"),
    ] {
        assert!(inputs[i].ends_with(suffix), "{asm}");
    }
    assert!(ml.contains(&format!("minimum = arith.cmpi uge, {},", inputs[5])));
    for linkage in [silex_ir::Linkage::ExternC, silex_ir::Linkage::ExportC] {
        let mut raw = ir.clone();
        raw.functions[0].name = TDX_GET_QUOTE.into();
        raw.functions[0].linkage = linkage;
        assert!(
            authorized_expected(&p, &raw)
                .unwrap_err()
                .contains("reserved")
        );
    }
    let mut forged = ir.clone();
    forged.functions[0].source_name = TDX_GET_QUOTE.into();
    assert!(checked_expected(&p, &forged, &mut silex_diag::DiagBag::new()).is_none());
    let d = wasi::temp();
    fs::write(d.0.join("m.ll"), ll).unwrap();
    fs::write(d.0.join("m.mlir"), &ml).unwrap();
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
                break;
            }
        }
    }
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
    bare.externs.insert("__silex_tdx_get_quote".into());
    assert!(
        verify_native_object(&obj, X86, &bare)
            .unwrap_err()
            .contains("reserved")
    );
    obj
}

fn boot(bytes: &[u8]) -> Guest {
    let mut g = Guest::vp(
        bytes,
        VpInfo {
            count: 1,
            index: 0,
            status: 0,
            rcx: 48,
            rdx: 1 << 28,
        },
    );
    assert_eq!(g.run(), Stop::Main);
    g
}

#[test]
fn guards_and_status() {
    use silex_codegen_mlir::boot_image::*;
    let mut w = Windows::default();
    w.set_dma(8192).unwrap();
    let objects = [("probe".into(), object(REQUEST))];
    let bytes = build_with_windows(&objects, Format::IgvmTdx, 16384, w).unwrap();
    let entry = boot(&bytes);
    let dma = entry.r[7];
    let out = entry.r[4] - 512;
    let invoke = |args: [u64; 6], rax, r10| {
        let mut m = entry.clone();
        m.store(out, 8, 111);
        m.store(out + 8, 8, 222);
        m.writes.clear();
        m.reads.clear();
        for (r, v) in [7, 6, 2, 1, 8, 9].into_iter().zip(args) {
            m.r[r] = v;
        }
        m.on_quote = Some(Arc::new(move |_| (rax, r10, None)));
        assert_eq!(m.run(), Stop::Returned);
        m
    };
    for (p, size, dst, len) in [
        (dma, 8192, out, 0),
        (dma, 8192, out, 1 << 61),
        (dma, 8192, dma + P, 1),
        (dma, 8192, dma - 8, 2),
        (dma, 8192, u64::MAX - 7, 1),
        (u64::MAX - 4095, 8192, out, 1),
    ] {
        let m = invoke([p, size, 0, P, dst, len], 0, 0);
        assert_eq!(m.r[0], u64::MAX);
        assert!(m.quotes.is_empty());
        let protected = |a: u64| (dma..dma + 8192).contains(&a) || a == out || a == dst;
        assert!(!m.writes.iter().any(|&(a, _, _)| protected(a)));
        assert!(!m.reads.iter().any(|&(a, _)| protected(a)));
    }
    for (p, size, off, count) in [
        (dma, 8192, 0, 0),
        (dma, 8192, 0, 4095),
        (dma, 8192, 0, 4097),
        (dma, 2_097_152 + P, 0, 2_097_152 + P),
        (dma, 8192, 1, P),
        (dma, 8192, P, 8192),
        (dma, 8192, u64::MAX, P),
        (dma, 4095, 0, P),
        (out, 0, 0, P),
        (TAG, 8192, 0, P),
        (TAG - P, 8192, 0, 8192),
    ] {
        let m = invoke([p, size, off, count, out, 2], 0, 0);
        assert!(m.quotes.is_empty());
        assert_eq!(
            (m.r[0], m.load(out, 8), m.load(out + 8, 8)),
            (u64::MAX, u64::MAX, 222)
        );
    }
    for (rax, r10) in [(0, 0), (0, 1), (0, 1 << 63), (7, 0), (7, 42)] {
        let m = invoke([dma, 8192, P, P, out, 2], rax, r10);
        assert_eq!(m.quotes, [(dma + P, P)]);
        assert_eq!(
            (m.r[0], m.load(out, 8), m.load(out + 8, 8)),
            (rax, if rax == 0 { r10 } else { u64::MAX }, 222)
        );
    }
}

#[test]
fn link_matrix() {
    use silex_codegen_mlir::boot_image::*;
    for src in [
        REQUEST.to_string(),
        REQUEST
            .replace("{tee_tdx", "{var w=[0u64;1];tee_tdx")
            .replace("inout dst)", "inout w[..0])"),
    ] {
        let objs = [("quote".into(), object(&src))];
        for format in [
            Format::Pvh,
            Format::Multiboot2,
            Format::IgvmSevSnp,
            Format::IgvmTdx,
        ] {
            let mut w = Windows::default();
            if !matches!(format, Format::IgvmTdx) {
                w.set_dma(8192).unwrap();
            }
            let err = build_with_windows(&objs, format, 16384, w).unwrap_err();
            assert!(
                err.contains("__silex_tdx_get_quote: undefined external symbol"),
                "{err}"
            );
        }
    }
}

const GUEST: &str = r"
import core.tee {encode_tdx_get_quote_header,parse_tdx_get_quote_header,TDX_GET_QUOTE_STATUS_IN_FLIGHT,TDX_GET_QUOTE_STATUS_SUCCESS}
fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
 let u=cap_unsafe(root);
 let data=[8u8;64];
 var buf=[0u8;8192];
 if tee_tdx_get_report(data[..],inout buf[24..1048])!=0u64 {trap();}
 if !encode_tdx_get_quote_header(1024u32,inout buf[..24]) {trap();}
 copy_to_dma(buf[..],inout dma);
 var words=[99u64;1];
 if tee_tdx_get_quote(inout dma,0usize,8192usize,inout words[..])!=0u64 || words[0]!=0u64 {trap();}
 for i in 0..3 {
   let hdr=dma_read_pod[[u8;24]](dma,0usize);
   let pending=match parse_tdx_get_quote_header(hdr[..]){
     Option::None=>false,Option::Some(h)=>h.status==TDX_GET_QUOTE_STATUS_IN_FLIGHT
   };
   if !pending {
     copy_from_dma(dma,inout buf[..]);
     match parse_tdx_get_quote_header(buf[..]){
       Option::None=>{return;},
       Option::Some(h)=>{
         if h.status==TDX_GET_QUOTE_STATUS_SUCCESS {
           let payload=buf[24..24+(h.out_len as usize)];
           for j in 0..payload.len {dma_write_pod[u8](inout dma,j,payload[j]);}
           dma_write_u32(inout dma,8188usize,h.out_len);
         }
       }
     };
     return;
   }
 }
}";
fn transport() -> Guest {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(GUEST);
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--no-cache",
            "--emit=exe",
            "--boot-format=igvm",
            "--boot-tee=tdx",
            "--boot-dma-shared=8192",
        ],
        X86,
        None,
    );
    boot(&fs::read(d.0.join("m")).unwrap())
}

fn reply(status: u64, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; TDX_GET_QUOTE_HDR_SIZE];
    bytes[..8].copy_from_slice(&TDX_GET_QUOTE_VERSION.to_le_bytes());
    bytes[8..16].copy_from_slice(&status.to_le_bytes());
    bytes[16..20].copy_from_slice(&u32::try_from(TDREPORT_SIZE).unwrap().to_le_bytes());
    bytes[20..24].copy_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    bytes.extend(payload);
    bytes
}
fn submit(
    mut m: Guest,
    first: Vec<u8>,
    polls: Vec<Vec<u8>>,
    polls_expected: usize,
    snapshot: bool,
    success: bool,
) -> Vec<u8> {
    let start = m.r[7];
    m.on_quote = Some(Arc::new(move |buf| {
        assert_eq!(&buf[..24], reply(0, &[]));
        let report = &buf[TDX_GET_QUOTE_HDR_SIZE..][..TDREPORT_SIZE];
        assert_eq!(report[0], 0x81);
        assert_eq!(&report[TDREPORT_OFF_REPORTDATA..][..64], &[8; 64]);
        (0, 0, Some(first.clone()))
    }));
    m.quote_polls = polls.into();
    m.reads.clear();
    m.writes.clear();
    assert_eq!(m.run(), Stop::Returned);
    assert_eq!(m.reports.len(), 1);
    assert_eq!(m.quotes, [(start, 8192)]);
    assert_eq!(m.quote_reads, polls_expected + usize::from(snapshot));
    let shared = |a: u64| (start..start + 8192).contains(&a);
    let mut writes: Vec<_> = m.writes.iter().filter(|&&(a, _, _)| shared(a)).collect();
    // Capture the guest's private snapshot through its output trace. Do not
    // read shared memory again to recover the quote or its length.
    let bytes_read: usize = m
        .reads
        .iter()
        .filter(|&&(a, _)| shared(a))
        .map(|&(_, n)| n)
        .sum();
    assert_eq!(
        bytes_read,
        polls_expected * TDX_GET_QUOTE_HDR_SIZE + if snapshot { 8192 } else { 0 }
    );
    if !success {
        assert_eq!(writes.len(), 8192, "quarantined range was written again");
        return vec![];
    }
    let &(addr, width, n) = writes.pop().unwrap();
    assert_eq!((addr, width), (start + 8188, 4));
    assert_eq!(writes.len(), 8192 + usize::try_from(n).unwrap());
    writes[8192..]
        .iter()
        .enumerate()
        .map(|(i, &&(a, w, b))| {
            assert_eq!((a, w), (start + i as u64, 1));
            u8::try_from(b).unwrap()
        })
        .collect()
}
#[test]
fn polling_and_quarantine() {
    let g = transport();
    let pending = reply(TDX_GET_QUOTE_STATUS_IN_FLIGHT, &[42]);
    let done = reply(TDX_GET_QUOTE_STATUS_SUCCESS, &[1, 2, 3]);
    assert_eq!(
        submit(
            g.clone(),
            pending.clone(),
            vec![done.clone()],
            2,
            true,
            true
        ),
        [1, 2, 3]
    );
    assert_eq!(
        submit(
            g.clone(),
            pending.clone(),
            vec![pending.clone(), done.clone()],
            3,
            true,
            true
        ),
        [1, 2, 3]
    );
    let mut version = done.clone();
    version[0] = 2;
    let mut oversized = done.clone();
    oversized[20..24].copy_from_slice(&8169u32.to_le_bytes());
    for bad in [version, oversized, reply(0, &[]), reply(77, &[1])] {
        submit(g.clone(), pending.clone(), vec![bad], 2, true, false);
    }
    submit(g.clone(), done, vec![pending.clone()], 1, true, false);
    submit(g, pending, vec![], 3, false, false);
}

#[test]
fn dead_branch_still_requires_tdx_dma() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source("fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){let u=cap_unsafe(root);var w=[0u64;1];if false {tee_tdx_get_quote(inout dma,0usize,4096usize,inout w[..]);}}");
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
            args.push("--boot-tee=sev-snp");
        }
        let err = d.run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
        assert!(
            err.contains("__silex_tdx_get_quote: undefined external symbol"),
            "{err}"
        );
    }
}

#[test]
fn tdx_without_dma_reports_link_failure() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(GUEST);
    let err = d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--emit=exe",
            "--no-cache",
            "--boot-format=igvm",
            "--boot-tee=tdx",
        ],
        X86,
        Some("E0609_BOOT_IMAGE_LINK_FAILED"),
    );
    assert!(err.contains("__silex_tdx_get_quote"), "{err}");
}

#[allow(dead_code)]
mod signed {
    use super::tee_abi_ref;
    include!("common/tdx_quote.rs");

    #[test]
    fn private_snapshot_with_pcs() {
        let f = Fixture::new();
        f.probes();
        let e = evidence(&f);
        let quote = f.quote(&e.key, &e.certs, false, 0);
        let qe = f.envelope("enclaveIdentity", &e.qe_body);
        let info = f.envelope("tcbInfo", &tcb_body(1, &module_identity(1, &levels(3))));
        let mut captured = super::submit(
            super::transport(),
            super::reply(TDX_GET_QUOTE_STATUS_SUCCESS, &quote),
            vec![],
            1,
            true,
            true,
        );
        assert_eq!(captured, quote);
        for valid in [true, false] {
            f.check(
                "guest snapshot",
                0,
                [
                    &captured,
                    &e.root,
                    &e.pck_crl,
                    &e.signing,
                    &e.crl,
                    info.as_bytes(),
                    qe.as_bytes(),
                    &[],
                ],
                valid,
            );
            captured[TDX_QUOTE_V5_TD10_SIGNED_LEN] ^= 1;
        }
    }
}

#[test]
fn framing_without_capabilities() {
    let d = wasi::temp();
    d.source(
        r#"
import core.tee {encode_tdx_get_quote_header,parse_tdx_get_quote_header}
export "C" fn encode(copy n:u32,inout b:MutSlice[u8])->u32{
 if encode_tdx_get_quote_header(n,inout b){1u32}else{0u32}
}
export "C" fn parse(let b:Slice[u8],copy expected:u64,copy size:u32)->u32{
 match parse_tdx_get_quote_header(b){
  Option::None=>0u32,
  Option::Some(h)=>if h.status==expected && h.in_len==1024u32 && h.out_len==size {1u32}else{2u32}
 }
}"#,
    );
    fs::write(
        d.0.join("driver.c"),
        r"
#include <stdint.h>
#include <string.h>
#include <assert.h>
extern uint32_t encode(uint32_t,uint8_t*,size_t);
extern uint32_t parse(const uint8_t*,size_t,uint64_t,uint32_t);
static uint8_t buf[2097153];
int main(void) {
  memset(buf,0xa5,25);
  assert(!encode(1024,buf,23));
  for(int i=0;i<25;i++) assert(buf[i]==0xa5);
  uint32_t bad[]={1023,2097129,UINT32_MAX};
  for(int j=0;j<3;j++){
    memset(buf,0xa5,25);
    assert(!encode(bad[j],buf,25));
    for(int i=0;i<24;i++) assert(buf[i]==0);
    assert(buf[24]==0xa5);
  }
  assert(encode(2097128,buf,25));
  assert(buf[16]==232 && buf[17]==255 && buf[18]==31 && buf[19]==0 && buf[24]==0xa5);
  assert(encode(1024,buf,24));
  assert(!parse(buf,25,0,0));
  buf[20]=1;
  assert(!parse(buf,23,0,1) && !parse(buf,24,0,1));
  assert(parse(buf,25,0,1)==1 && parse(buf,2097152,0,1)==1);
  assert(!parse(buf,2097153,0,1));
  buf[7]=1;
  assert(!parse(buf,25,0,1));
  buf[7]=0;
  memset(buf+20,255,4);
  assert(!parse(buf,25,0,0));
  uint64_t statuses[]={UINT64_MAX,UINT64_C(0x8000000000000000),UINT64_C(0x8000000000000001),42};
  for(int i=0;i<4;i++){
    memcpy(buf+8,&statuses[i],8);
    assert(parse(buf,24,statuses[i],0)==1);
  }
}
",
    )
    .unwrap();
    for mode in ["--dev", "--release"] {
        d.run(
            &["build", "m.sx", mode, "--emit=obj", "--no-cache"],
            "",
            None,
        );
        for (exe, args) in [
            ("cc", &["driver.c", "m.o", "-o", "probe"][..]),
            ("./probe", &[][..]),
        ] {
            assert!(
                std::process::Command::new(exe)
                    .current_dir(&d.0)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
}
