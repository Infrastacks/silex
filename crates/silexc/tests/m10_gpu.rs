use std::{fs, process::Command};
fn run(name: &str, src: &str, emit: &str) -> std::process::Output {
    let dir = std::env::temp_dir().join(format!("silex-m10-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[policy]\ncapabilities = [\"Gpu\",\"Gpu[Confidential]\",\"Declassify\"]\n",
    )
    .unwrap();
    fs::write(dir.join("vector.sx"), src).unwrap();
    Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(dir)
        .args([
            "build",
            "vector.sx",
            "--diag=json",
            &format!("--emit={emit}"),
        ])
        .output()
        .unwrap()
}
const VECTOR: &str = include_str!("fixtures/vector.sx");
#[test]
fn device_artifacts() {
    let out = run("artifacts", VECTOR, "mlir,ptx,spv,ir,caps");
    assert!(out.status.success(), "{out:?}");
    let dir = std::env::temp_dir().join(format!("silex-m10-{}-artifacts", std::process::id()));
    assert!(!dir.join("vector.o").exists());
    for (ext, needles) in [
        (
            "mlir",
            &[
                "gpu.module @silex_kernels",
                "gpu.func @add",
                "kernel {",
                "gpu.return",
                "gpu.launch_func",
                "gpu.memcpy",
                "silex.confidential = true",
                "!llvm.ptr<1>",
                "gpu.thread_id x",
            ][..],
        ),
        (
            "ptx",
            &[
                ".version 8.0",
                ".visible .entry add",
                "%tid.x",
                "ld.global",
                "st.global",
                "trap;",
            ],
        ),
        (
            "spv.mlir",
            &[
                "spirv.module Logical GLSL450",
                "spirv.EntryPoint \"GLCompute\"",
                "LocalSize",
                "WorkgroupSize = spirv.Constant",
                "spirv.Store \"StorageBuffer\"",
                "spirv.IAdd",
                "spirv.BranchConditional",
                "spirv.AccessChain",
            ],
        ),
        (
            "sx.ir",
            &[
                "GpuLaunch",
                "GpuCopyTo",
                "GpuCopyFrom",
                "elidable: true",
                "elidable: false",
            ],
        ),
        ("caps.json", &["Gpu[Confidential]"]),
    ] {
        let text = fs::read_to_string(dir.join(format!("vector.{ext}"))).unwrap();
        for n in needles {
            assert!(text.contains(n), "{n}: {text}");
        }
    }
    let host = VECTOR
        .replace("@enclave", "@host")
        .replace("[Confidential]", "");
    let out = run("plain", &host, "mlir,ir");
    assert!(out.status.success(), "{out:?}");
}
#[test]
fn fails_closed() {
    for (src, code) in [
        (
            "kernel fn k(){} fn f(let g:cap Gpu,let n:usize@enclave){gpu_launch(k,n,1,g);}",
            "E0412",
        ),
        (
            "kernel fn k(){} fn f(let g:cap Gpu,let n:usize@enclave){if n>0{gpu_launch(k,1,1,g);}}",
            "E0412",
        ),
        ("kernel fn k(){let x:u8@enclave=0;}", "E0416"),
        ("kernel fn k(let g:cap Gpu){}", "E0416"),
        (
            "fn f(let a:Slice[u8]@gpu,inout b:MutSlice[u8]@dma_shared,let g:cap Gpu){copy_from_gpu(a,inout b,g);}",
            "E0414",
        ),
        ("fn f(let a:Slice[u8]@gpu)->u8{a[0]}", "E0415"),
        ("fn f(let a:Slice[u8]@gpu)->usize{a.len()}", "E0415"),
        ("fn f(let x:u8@gpu)->bool{x==0}", "E0415"),
        (
            "fn f(let a:Slice[u8]@enclave,inout b:MutSlice[u8]@gpu,let g:cap Gpu){copy_to_gpu(a,inout b,g);}",
            "E0417",
        ),
        (
            "fn f(let a:Slice[u8]@gpu,inout b:MutSlice[u8]@enclave,let g:cap Gpu){copy_from_gpu(a,inout b,g);}",
            "E0417",
        ),
        (
            "fn f(let a:Slice[u8]@dma_shared,inout b:MutSlice[u8]@gpu,let g:cap Gpu){copy_to_gpu(a,inout b,g);}",
            "E0414",
        ),
        (
            "fn f(let a:u8@enclave,inout b:MutSlice[u8]@gpu){b[0]=a;}",
            "E0412",
        ),
        ("kernel fn k(let a:Slice[u8]){}", "E0416"),
        ("kernel fn k(let a:Slice[u8]@enclave){}", "E0416"),
        ("kernel fn k(inout a:u8){}", "E0416"),
        ("kernel fn k()->u8{1}", "E0416"),
        ("fn f(){} kernel fn k(){f();}", "E0416"),
        ("kernel fn k(){declassify(1u8,1u8);}", "E0416"),
        ("fn f(){let i=gpu_thread_id_x();}", "E0416"),
        ("kernel fn k(){} fn f(){k();}", "E0416"),
        (
            "kernel fn k(inout a:MutSlice[u8]@gpu,inout b:MutSlice[u8]@gpu){} fn f(inout x:MutSlice[u8]@gpu,let g:cap Gpu){gpu_launch(k,1,1,g,inout x,inout x);}",
            "E0218",
        ),
        ("export \"C\" fn f(let a:Slice[u8]@gpu){}", "E0601"),
        ("fn f(){var a:Arena[64]@gpu=Arena::new();}", "E0401"),
    ] {
        let out = run("errors", &format!("module vector\n{src}"), "ir");
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success() && report.contains(code),
            "{src}: {report}"
        );
        if code == "E0417" {
            assert!(report.contains("Gpu[Confidential] | Declassify"));
        }
    }
}
#[test]
fn cpu_dispatch_and_empty_device_fail() {
    for (src, emit) in [
        (VECTOR, "obj"),
        (VECTOR, "lib"),
        ("module vector\nfn f(){}", "ptx"),
    ] {
        let out = run("cpu", src, emit);
        assert!(
            !out.status.success() && format!("{out:?}").contains("E0605_CODEGEN_ERROR"),
            "{out:?}"
        );
    }
}

#[test]
fn confidential_program_boundaries() {
    let mixed = VECTOR.replace("dst:MutSlice[u8]@enclave", "dst:MutSlice[u8]@host");
    let cross = format!(
        "{VECTOR}\nfn leak(let a:Slice[u8]@gpu,inout b:MutSlice[u8],let g:cap Gpu){{copy_from_gpu(a,inout b,g);}}"
    );
    let launch = VECTOR
        .replace("let g:cap", "let plain:cap Gpu,let g:cap")
        .replace("64usize,g", "64usize,plain");
    for (src, code, cap) in [
        (mixed, "E0412", "Declassify"),
        (cross, "E0412", "Declassify"),
        (launch, "E0417", "Gpu[Confidential]"),
    ] {
        let out = run("boundary", &src, "ir");
        let report = format!("{out:?}");
        assert!(
            !out.status.success() && report.contains(code) && report.contains(cap),
            "{report}"
        );
    }
}

#[test]
fn forbidden_kernel_values() {
    for src in [
        "let f:Slice[bool]@gpu){}",
        "inout f:MutSlice[bool]@gpu){}",
        "let a:Slice[u8]@gpu){let s=a;}",
        "let a:Slice[u8]@gpu){let x=(a[0..1])[0];}",
        "){let x=[1u8,2u8];}",
        "){let x=[1u8;2];}",
    ] {
        let out = run(
            "forbidden",
            &format!("module vector\nkernel fn k({src}"),
            "ir",
        );
        assert!(format!("{out:?}").contains("E0416"), "{src} {out:?}");
    }
}

#[test]
fn kernel_scalar_slots_and_templates() {
    let src="module vector
    kernel fn choose(inout out:MutSlice[u64]@gpu,copy flag:bool){
        let v:u64=if flag {10u64} else {20u64};
        out[gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x()]=v;
    }
    fn wrapper[T](let x:T,let g:cap Gpu,inout a:MutSlice[u64]@gpu){gpu_launch(choose,1,128,g,inout a,true);}";
    let out = run("choose", src, "mlir,ptx,spv");
    assert!(out.status.success(), "{out:?}");
    let src = "module vector kernel fn choose(copy flag:bool){let v:u64=match flag {true=>10u64,false=>20u64,};}";
    let out = run("match", src, "mlir,ptx");
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn inline_authority_and_declassification() {
    let src = VECTOR
        .replace(
            "let g:cap Gpu[Confidential]",
            "let root:RootCap,let d:cap Declassify",
        )
        .replace(",g)", ",cap_gpu_confidential(root))")
        .replace(",g,a", ",cap_gpu_confidential(root),a")
        .replace(
            "dst,cap_gpu_confidential(root));",
            "dst,cap_gpu_confidential(root)); let public=declassify(dst[0],d);",
        );
    let out = run("inline", &src, "ir,caps");
    assert!(out.status.success(), "{out:?}");
    let dir = std::env::temp_dir().join(format!("silex-m10-{}-inline", std::process::id()));
    assert!(
        fs::read_to_string(dir.join("vector.caps.json"))
            .unwrap()
            .contains("Gpu[Confidential]")
    );
    assert!(
        fs::read_to_string(dir.join("vector.sx.ir"))
            .unwrap()
            .contains("DeclassifyBarrier")
    );
}

#[test]
fn kernel_aggregates() {
    for src in [
        "struct S{x:u8} kernel fn k(){let s=S{x:1u8};}",
        "enum C{Red,Blue} kernel fn k(){let c=C::Red;}",
        "const X:[u8;2]=[1u8,2u8]; kernel fn k(){let x=X;}",
    ] {
        let out = run("aggregate", &format!("module vector {src}"), "ir");
        assert!(format!("{out:?}").contains("E0416"), "{src} {out:?}");
    }
}

#[test]
fn spirv_rejects_ambiguous_workgroup_sizes() {
    for body in [
        "gpu_launch(k,1,n,g);",
        "gpu_launch(k,1,64,g);gpu_launch(k,1,128,g);",
        "gpu_launch(k,1,0,g);",
    ] {
        let src =
            format!("module vector kernel fn k(){{}} fn run(let n:usize,let g:cap Gpu){{{body}}}");
        let out = run("sizes", &src, "spv");
        assert!(format!("{out:?}").contains("E0605"), "{out:?}");
        assert!(run("dynamic", &src, "ptx").status.success());
    }
}

#[test]
fn package_device_outputs() {
    let dir = std::env::temp_dir().join(format!("silex-m10-package-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    fs::write(dir.join("cpu.sx"), "module cpu fn f(){}").unwrap();
    let build = || {
        Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(["build", ".", "--emit=ptx,spv", "--diag=json"])
            .output()
            .unwrap()
    };
    assert!(format!("{:?}", build()).contains("E0605"));
    fs::write(
        dir.join("device.sx"),
        "module device kernel fn WorkgroupId(){} kernel fn vec_add(){} kernel fn mov(){}",
    )
    .unwrap();
    let out = build();
    assert!(out.status.success(), "{out:?}");
    for ext in ["ptx", "spv.mlir"] {
        assert!(!dir.join(format!("cpu.{ext}")).exists());
        let text = fs::read_to_string(dir.join(format!("device.{ext}"))).unwrap();
        assert!(
            text.contains("WorkgroupId_sx") && text.contains("vec_add(") && text.contains("mov_sx"),
            "{text}"
        );
    }
}

#[test]
fn enclave_public_return_and_kernel_regressions() {
    let ok_enclave = "module enc
fn check(let k: Slice[u8]@enclave) -> u32 { 0u32 }
fn h(let x: u32) -> u32 { x }
fn f(let k: Slice[u8]@enclave) -> u32 { let rc: u32 = check(k); h(rc) }";
    let out = run("enc_pub", ok_enclave, "ir,mlir");
    assert!(out.status.success(), "{out:?}");

    let bad_if_slice = "module bad_k
kernel fn k(let a: Slice[u8]@gpu, let b: Slice[u8]@gpu, copy c: bool, inout o: MutSlice[u8]@gpu) {
    if a.len() > 0 && b.len() > 0 && o.len() > 0 {
        o[0] = (if c { a } else { b })[0];
    }
}";
    let out = run("bad_if_slice", bad_if_slice, "ir");
    assert!(
        !out.status.success() && format!("{out:?}").contains("E0416_KERNEL_FORBIDDEN_OP"),
        "{out:?}"
    );

    let ok_short_circuit = "module sc_k
kernel fn k(let a: Slice[u8]@gpu, inout o: MutSlice[u8]@gpu, copy n: usize) {
    let i = gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();
    if i < n && i < a.len() && i < o.len() && a[i] > 1u8 {
        o[i] = a[i];
    }
}";
    let out = run("sc_k", ok_short_circuit, "ir,mlir,ptx");
    assert!(out.status.success(), "{out:?}");
}
