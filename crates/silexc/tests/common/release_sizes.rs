// Shared lockfile, size and stack pins for the M131 and M135 suites.
fn check_release_sizes() {
    let lock = include_str!("../../../../Cargo.lock");
    assert_eq!(lock.matches("[[package]]").count(), 54);
    assert_eq!(
        lock.lines().filter(|l| l.starts_with("source = ")).count(),
        44
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let d = wasi::temp();
    d.run(
        &[
            "build",
            root.join("benchmarks/par_q4_matmul").to_str().unwrap(),
            "--release",
            "--no-cache",
            "--emit=exe",
            "--out",
            "out",
        ],
        "",
        None,
    );
    let size = fs::metadata(d.0.join("out/par_q4_matmul")).unwrap().len();
    eprintln!("par_q4_matmul {size} B");
    // ELF and Mach-O use different linkers and alignment.
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        assert!((65_536..=70_392).contains(&size), "par_q4_matmul {size} B");
    }
    d.source("import std.tls {TlsWireBuf} fn main(sink root:RootCap)->i32{if size_of[TlsWireBuf]()!=108808usize{return 1i32;}0i32}");
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ],
            "",
            None,
        );
        assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
        for (limit, error) in [
            ("57728", None),
            ("57727", Some("E0606_STACK_BUDGET_EXCEEDED")),
        ] {
            let result = d.run(
                &[
                    "build",
                    root.join("runtime/silex_gpu_cc_verifier.sx")
                        .to_str()
                        .unwrap(),
                    mode,
                    "--emit=obj,header",
                    "--no-cache",
                    &format!("--max-stack-bytes={limit}"),
                    "--out",
                    "out",
                ],
                "",
                error,
            );
            if error.is_some() {
                assert!(result.contains("requires 57728 bytes"), "{result}");
            }
        }
    }
}
