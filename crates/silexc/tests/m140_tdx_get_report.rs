#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod abi;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
const X86: &str = "x86_64-unknown-none-elf";
fn guest(src: &str) -> wasi::Temp {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(src);
    d
}
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
use abi::*;
use machine::snp::{Guest, Stop, VpInfo};
use std::{fs, process::Command};

fn image(src: &str, tee: &str, n: u32) -> Vec<u8> {
    let d = guest(src);
    d.run(
        &[
            "build",
            "m.sx",
            "--freestanding",
            "--release",
            "--emit=exe",
            "--boot-format=igvm",
            &format!("--boot-tee={tee}"),
            &format!("--boot-vcpus={n}"),
            "--no-cache",
        ],
        X86,
        None,
    );
    fs::read(d.0.join("m")).unwrap()
}
fn vp(count: u32, index: u32) -> VpInfo {
    VpInfo {
        count,
        index,
        status: 0,
        rcx: 48,
        rdx: 1 << 28,
    }
}
const SRC: &str = r#"export "C" fn report(let u:cap Unsafe,let d:Slice[u8]@host,inout o:MutSlice[u8]@host)->u64{tee_tdx_get_report(d,inout o)}"#;
#[test]
fn object_contract() {
    let d = guest(SRC);
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--no-cache",
            "--emit=obj,llvm-ir,mlir",
        ],
        X86,
        None,
    );
    // Listing the reserved name as a user import must not authorize it.
    let mut expected = silex_codegen_mlir::native_verify::NativeExpected::default();
    expected.exports.insert("report".into());
    expected.externs.insert("__silex_tdx_report".into());
    let error = silex_codegen_mlir::native_verify::verify_native_object(
        &fs::read(d.0.join("m.o")).unwrap(),
        "x86_64-unknown-linux-gnu",
        &expected,
    )
    .unwrap_err();
    assert!(error.contains("unknown reserved native helper"), "{error}");
    let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
    let ml = fs::read_to_string(d.0.join("m.mlir")).unwrap();
    let opcode = ".byte 0x66, 0x0f, 0x01, 0xcc";
    let constraints = "={rax},={rcx},={rdx},={r8},={r9},={r10},={r11},0,1,2,3,4,5,6,~{dirflag},~{fpsr},~{flags},~{memory}";
    for ir in [&ll, &ml] {
        assert_eq!(ir.matches(opcode).count(), 1);
        assert!(ir.contains(constraints));
        assert!(ir.contains("__silex_tdx_report"));
    }
    assert!(ll.contains(r#"call void asm sideeffect "", "r"(ptr @__silex_tdx_report)"#));
    assert!(ml.contains(r#"llvm.inline_asm has_side_effects "", "r""#));
    for size in [2032, 112] {
        assert!(ll.contains(&format!("alloca [{size} x i8], align 16")));
        assert!(ml.contains(&format!("size = arith.constant {size} : i64")));
    }
    let (before, after) = ml.split_once(opcode).unwrap();
    assert!(before.ends_with("llvm.inline_asm has_side_effects \""));
    assert_eq!(
        before
            .lines()
            .filter(|l| l.contains("llvm.load %rep") && l.contains("alignment = 1 :"))
            .count(),
        8
    );
    assert_eq!(
        before
            .lines()
            .filter(|l| l.contains("llvm.store %rep") && l.contains("alignment = 8 :"))
            .count(),
        136
    );
    assert_eq!(
        after
            .lines()
            .filter(|l| l.contains("llvm.store volatile") && l.contains("alignment = 1 :"))
            .count(),
        256
    );
    assert_eq!(
        after
            .lines()
            .filter(|l| l.contains("llvm.store volatile") && l.contains("alignment = 8 :"))
            .count(),
        136
    );
    assert_eq!(
        after
            .lines()
            .filter(|l| l.contains("llvm.store %rep") && l.contains("alignment = 1 :"))
            .count(),
        128
    );
    assert!(after.find("llvm.load").unwrap() < after.find("llvm.store volatile").unwrap());
    for tool in [
        "mlir-opt",
        "mlir-opt-20",
        "mlir-opt-19",
        "mlir-opt-18",
        "/opt/homebrew/opt/llvm/bin/mlir-opt",
    ] {
        match Command::new(tool).arg(d.0.join("m.mlir")).output() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("{tool}: {e}"),
            Ok(o) => {
                assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                break;
            }
        }
    }
    let tool = |name: &str, args: &[&str]| {
        let o = Command::new(name)
            .current_dir(&d.0)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let opt = tool(
        "clang",
        &[
            "-target",
            X86,
            "-O2",
            "-S",
            "-emit-llvm",
            "-x",
            "ir",
            "m.ll",
            "-o",
            "-",
        ],
    );
    let (pre, post) = opt.split_once(opcode).unwrap();
    assert!(pre.contains("@llvm.memset") && pre.contains("__silex_tdx_report"));
    assert!(pre.contains("load i64") && pre.contains("store i64"));
    assert!(post.contains(&format!("{constraints}\"(i64 {TDCALL_LEAF_MR_REPORT},")));
    assert!(post.contains("load i64") && post.contains("store i64"));
    let clears = |ir: &str, host: bool| {
        ir.lines()
            .filter(|l| {
                l.contains("store volatile i64 0,")
                    && l.split(", align ")
                        .nth(1)
                        .is_some_and(|a| a.split_whitespace().next() == Some("1"))
                        == host
            })
            .count()
    };
    assert_eq!(clears(&opt, true), 256);
    assert_eq!(clears(post, false), 136);
    let asm = tool("objdump", &["-dr", "m.o"]);
    let (pre, post) = asm.split_once("66 0f 01 cc").unwrap();
    assert!(pre.contains("__silex_tdx_report") && pre.contains("memset"));
    assert!(pre.contains("b8 04 00 00 00"));
    assert!(!post.contains("66 0f 01 cc"));
    assert!(
        post.lines()
            .filter(|l| l.contains("mov") && l.contains("$0") && l.contains('('))
            .count()
            >= 136
    );
    let sizes = tool("objdump", &["-s", "-j", ".stack_sizes", "m.o"]);
    let record = sizes
        .lines()
        .find(|l| l.trim_start().starts_with("0000 "))
        .unwrap();
    let size = record.split_whitespace().nth(3).unwrap();
    let lo = u16::from_str_radix(&size[..2], 16).unwrap();
    let hi = u16::from_str_radix(&size[2..4], 16).unwrap();
    assert!(lo >= 128 && hi < 128 && (2144..=4096).contains(&((lo & 127) + (hi << 7))));
}
fn run(bytes: &[u8], status: u64, calls: usize) -> Guest {
    let mut g = Guest::vp(bytes, vp(1, 0));
    g.report_status = status;
    assert_eq!(g.run(), Stop::Main);
    g.writes.clear();
    assert_eq!(g.run(), Stop::Returned);
    assert_eq!(g.reports.len(), calls);
    for &(r, d) in &g.reports {
        for (a, n) in [(r, TDREPORT_SIZE), (d, TD_REPORTDATA_SIZE)] {
            for i in (0..n).step_by(8) {
                assert!(
                    g.writes
                        .iter()
                        .rev()
                        .any(|&(addr, width, value)| addr == a + i as u64
                            && width == 8
                            && value == 0)
                );
            }
        }
    }
    g
}

#[test]
fn success() {
    let bytes = image(
        r"import core.tee {parse_tdx_tdreport}
fn main(sink root:RootCap){
 let u=cap_unsafe(root);
 var d=[0u8;64];
 for i in 0..64 {d[i]=i as u8;}
 var o=[1u8;1040];
 let s=tee_tdx_get_report(d[..],inout o[1..1025]);
 if s!=0u64 || o[0]!=1u8 || o[1025]!=1u8 {trap();}
 match parse_tdx_tdreport(o[1..1025]){
  Option::None=>{trap();},
  Option::Some(t)=>{
   for i in 0..64 {if t.report_data[i]!=d[i]{trap();}}
   for i in 0..48 {if t.mrtd[i]!=(i+1usize) as u8 {trap();}}
  }
 };
}",
        "tdx",
        1,
    );
    let g = run(&bytes, TDX_SUCCESS, 1);
    // The first word copied to the host slice contains REPORTTYPE.
    assert!(
        g.writes
            .iter()
            .any(|&(a, n, v)| a % 2 == 1 && n == 8 && v == 0x81)
    );
    let (r, d) = g.reports[0];
    assert_eq!(r % TDREPORT_ALIGN, 0);
    assert_eq!(d % TD_REPORTDATA_ALIGN, 0);
}

fn runtime(dl: usize, ol: usize, status: u64) {
    let calls = usize::from(dl == TD_REPORTDATA_SIZE && ol == TDREPORT_SIZE);
    let expected = if calls == 0 { u64::MAX } else { status };
    let fill = if ol == TDREPORT_SIZE { 0 } else { 93 };
    let bytes = image(
        &format!(
            "fn main(sink root:RootCap){{
 let u=cap_unsafe(root);let d=[7u8;{dl}];var o=[93u8;1040];
 let s=tee_tdx_get_report(d[..],inout o[1..{}]);
 if s!={expected}u64 || o[0]!=93u8 || o[1025]!=93u8 || o[1026]!=93u8 {{trap();}}
 for i in 1..1025 {{if o[i]!={fill}u8 {{trap();}}}}
 }}",
            ol + 1
        ),
        "tdx",
        1,
    );
    run(&bytes, status, calls);
}

#[test]
fn invalid_lengths() {
    for dl in [63, 65] {
        runtime(dl, 1024, 0);
    }
    for ol in [0, 1023, 1025] {
        runtime(64, ol, 0);
    }
}
#[test]
fn hardware_errors() {
    for status in [TDX_OPERAND_BUSY_CLASS, TDX_OPERAND_INVALID_CLASS] {
        runtime(64, 1024, status);
    }
}

const SMP: &str = "fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){
 let s=tee_tdx_get_report(input,inout chunk);if s!=0u64 {trap();}}
 fn main(sink root:RootCap){let u=cap_unsafe(root);let a=[17u8;64];var b=[0u8;2048];let input:Slice[u8]=a[..];let out:MutSlice[u8]=b[..];tee_smp_run(u,input,inout out,worker);}";
fn dispatch(src: &str, status: u64) -> (Guest, Guest, u64) {
    let bytes = image(src, "tdx", 2);
    let mut bsp = Guest::vp(&bytes, vp(2, 0));
    assert_eq!(bsp.run(), Stop::Main);
    let state = bsp.claims[0].target;
    let mut ap = Guest::vp(&bytes, vp(2, 1));
    for _ in 0..20000 {
        if bsp.load(state + SMP_STATE_OFF_EPOCH as u64, 8) == 1 {
            break;
        }
        assert_eq!(bsp.step(), None);
    }
    let out = bsp.load(state + SMP_STATE_OFF_OUT_PTR as u64, 8);
    ap.share_memory(&mut bsp);
    ap.report_status = status;
    for _ in 0..20000 {
        if ap.load(state + SMP_STATE_OFF_DONE_EPOCH as u64 + 8, 8) == 1 {
            break;
        }
        assert_eq!(ap.step(), None);
    }
    assert_eq!(ap.load(state + SMP_STATE_OFF_DONE_EPOCH as u64 + 8, 8), 1);
    ap.share_memory(&mut bsp);
    assert_eq!(bsp.run(), Stop::Returned);
    (bsp, ap, out)
}

#[test]
fn ap_worker() {
    let (bsp, ap, out) = dispatch(SMP, TDX_SUCCESS);
    assert_eq!(ap.reports.len(), 1);
    assert_eq!(bsp.reports.len(), 1);
    for base in [out, out + TDREPORT_SIZE as u64] {
        assert_eq!(bsp.load(base + TDREPORT_OFF_REPORTDATA as u64, 1), 17);
        assert_eq!(bsp.load(base + TDREPORT_OFF_MRTD as u64, 1), 1);
    }
}

#[test]
fn static_checks() {
    let local = SRC.replace("export \"C\" ", "");
    let check = |src: &str, code: &str| {
        guest(src).run(
            &["check", "m.sx", "--freestanding", "--no-cache"],
            X86,
            Some(code),
        );
    };
    check(&local.replace("let u:cap Unsafe,", ""), "E0502_MISSING_CAP");
    check(
        "kernel fn k(let d:Slice[u8]@gpu,inout o:MutSlice[u8]@gpu){let s=tee_tdx_get_report(d,inout o);}",
        "E0604",
    );
    check(&local.replace("(d,inout o)", "(o[..],inout o)"), "E0203");
    for (space, code) in [("enclave", "E0412"), ("dma_shared", "E0414")] {
        for name in ["d:Slice", "o:MutSlice"] {
            let param = format!("{name}[u8]@host");
            let bad = format!("{name}[u8]@{space}");
            check(&local.replace(&param, &bad), "E0401");
            let caller = local
                .replace("fn report", "fn caller")
                .replace("tee_tdx_get_report(d", "report(u,d")
                .replace(&param, &bad);
            check(&format!("{local} {caller}"), code);
        }
    }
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
        guest(SRC).run(&args, target, Some("E0604"));
    }
}

#[test]
fn transitive_stack() {
    let src = SMP.replace(
        "let s=tee_tdx_get_report(input,inout chunk);",
        "var a=[0u8;5100];a[0]=1u8;let s=helper(u,input,inout chunk);",
    );
    let src = format!(
        "{src} fn helper(let u:cap Unsafe,let d:Slice[u8],inout o:MutSlice[u8])->u64{{var a=[0u8;5100];a[0]=1u8;tee_tdx_get_report(d,inout o)}}"
    );
    let text = guest(&src).run(
        &[
            "build",
            "m.sx",
            "--release",
            "--no-cache",
            "--freestanding",
            "--emit=obj",
            "--max-stack-bytes=1048576",
        ],
        X86,
        Some("E0606"),
    );
    assert!(
        text.contains("AP call chain") && text.contains(&SMP_AP_STACK_BUDGET.to_string()),
        "{text}"
    );
}
#[test]
fn link_gate() {
    let src = format!(
        "{} fn main(sink root:RootCap){{let u=cap_unsafe(root);let d=[0u8;64];var o=[0u8;1024];let s=report(u,d[..],inout o[..]);}}",
        SRC.replace("export \"C\" ", "")
    );
    for format in ["pvh", "multiboot2", "igvm"] {
        let flag = format!("--boot-format={format}");
        let mut args = vec![
            "build",
            "m.sx",
            "--release",
            "--no-cache",
            "--freestanding",
            "--emit=exe",
            &flag,
        ];
        if format == "igvm" {
            args.push("--boot-tee=sev-snp");
        }
        let text = guest(&src).run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
        assert!(
            text.contains("__silex_tdx_report: undefined external symbol"),
            "{text}"
        );
    }
}
#[test]
fn embedded_firewall() {
    use silex_diag::{DiagBag, ErrorCode, FileId};
    let mut d = DiagBag::new();
    let core = silex_parser::parse_module(
        FileId(0),
        &format!("module core.extra {}", SRC.replace("export \"C\" ", "")),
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
            .any(|e| e.code == ErrorCode::E0604_UNSUPPORTED_TARGET)
    );
}

// The AP receives a dynamic length and a private, prefilled chunk. Its
// instruction trace excludes the BSP's initialization of the output.
#[test]
fn odd_output_accesses() {
    for (dl, ol, status) in [
        (64, 0, 0),
        (64, 1023, 0),
        (64, 1025, 0),
        (63, 1024, 0),
        (65, 1024, 0),
        (64, 1024, TDX_OPERAND_INVALID_CLASS),
        (64, 1024, TDX_OPERAND_BUSY_CLASS),
    ] {
        let stride = ol + 1;
        let size = 2 * stride + stride % 2;
        let expected = if status == 0 { u64::MAX } else { status };
        let src=SMP.replace("let s=tee_tdx_get_report(input,inout chunk);if s!=0u64 {trap();}",&format!("if id==1u32 {{let s=tee_tdx_get_report(input,inout chunk[1..]);if s!={expected}u64 {{trap();}}}}"))
            .replace("[17u8;64]",&format!("[17u8;{dl}]"))
            .replace("[0u8;2048]","[93u8;2080]").replace("=b[..]",&format!("=b[..{size}]"));
        let (_, ap, _) = dispatch(&src, status);
        assert_eq!(ap.reports.len(), usize::from(status != 0));
        let [_, _, _, _, chunk, len] = ap.worker_calls[0];
        assert_eq!(len, stride);
        let start = chunk + 1;
        assert_eq!(start % 2, 1);
        let in_output = |a: u64, n: usize| a < start + 1025 && a + n as u64 > start;
        assert!(!ap.reads.iter().any(|&(a, n)| in_output(a, n)));
        let writes: Vec<_> = ap
            .writes
            .iter()
            .copied()
            .filter(|&(a, n, _)| in_output(a, n))
            .collect();
        if ol == 1024 {
            assert_eq!(writes.len(), 128);
            for i in 0..128 {
                assert!(writes.contains(&(start + i * 8, 8, 0)));
            }
        } else {
            assert!(writes.is_empty());
        }
    }
}
