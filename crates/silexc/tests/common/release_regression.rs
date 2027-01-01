/// The stack budget must see the sum of a call chain, not only each frame.
mod stack {
    use super::{Command, Seed, X86, each, fs, typed, wasi};
    use std::{
        collections::{BTreeMap, BTreeSet},
        fmt::Write,
    };

    const ERROR: &str = "E0606_STACK_BUDGET_EXCEEDED";
    /// The label, the mode and if the target is freestanding.
    type Target = (&'static str, &'static str, bool);
    const TARGETS: [Target; 3] = [
        ("--dev", "--dev", false),
        ("--release", "--release", false),
        ("freestanding --release", "--release", true),
    ];
    /// Build an object with a stack limit and return the output.
    fn object(d: &wasi::Temp, target: Target, limit: u64, error: Option<&str>) -> String {
        let limit = format!("--max-stack-bytes={limit}");
        let mut args = vec![
            "build",
            "m.sx",
            target.1,
            "--no-cache",
            "--emit=obj",
            &limit,
        ];
        if target.2 {
            args.push("--freestanding");
        }
        d.run(&args, if target.2 { X86 } else { "" }, error)
    }
    pub(super) fn number(text: &str, before: &str) -> u64 {
        let (_, tail) = text
            .split_once(before)
            .unwrap_or_else(|| panic!("{before}: {text}"));
        let end = tail.find(|c: char| !c.is_ascii_digit()).unwrap();
        tail[..end].parse().unwrap()
    }
    /// A function with one large frame. The two calls of a long callee keep
    /// `clang` from inlining it, so its frame stays separate.
    fn large(name: &str, calls: &str) -> String {
        let mut steps = String::new();
        for i in 0..40 {
            let (a, b, c) = (i * 37 % 2_000, i * 91 % 2_000, i * 53 % 2_000);
            let shift = i % 20;
            write!(
                steps,
                "b[{a}]=b[{a}]^b[{b}];x=x^((b[{c}] as u32)<<{shift}u32);"
            )
            .unwrap();
        }
        format!(
            "fn {name}(let s:Slice[u8])->u32{{var b=[1u8;2000];var x=1u32;for i in 0..2000{{b[i]=s[i%s.len];}}{steps}{calls}x}}"
        )
    }
    /// The frame of each function from `silexc inspect`. The report has no mode,
    /// because both host backends use the same estimate for the budget.
    fn inspected(d: &wasi::Temp, name: &str) -> u64 {
        let text = d.run(&["inspect", "--json", "m.sx", "--no-cache"], "", None);
        let (_, functions) = text.split_once("\"functions\":").unwrap();
        let head = format!("{{\"name\":\"{name}\",");
        assert_eq!(functions.matches(&head).count(), 1, "{name}");
        number(functions.split_once(&head).unwrap().1, "\"frame_bytes\":")
    }
    /// The frames that `clang` wrote to `.stack_sizes` of an x86-64 ELF object.
    /// This decoder does not use the one in the compiler.
    pub(super) fn stack_sizes(elf: &[u8]) -> BTreeMap<String, u64> {
        let get = |at: usize, len: usize| {
            let bytes = elf[at..at + len].iter().rev();
            let n = bytes.fold(0u64, |n, b| n << 8 | u64::from(*b));
            usize::try_from(n).unwrap()
        };
        assert_eq!(elf[..6], *b"\x7fELF\x02\x01");
        assert_eq!((get(18, 2), get(58, 2)), (62, 64));
        let headers = (0..get(60, 2)).map(|i| get(40, 8) + 64 * i);
        let headers: Vec<_> = headers.collect();
        let string = |table: usize, at: usize| {
            let text = &elf[get(headers[table] + 24, 8) + at..];
            let end = text.iter().position(|b| *b == 0).unwrap();
            String::from_utf8(text[..end].to_vec()).unwrap()
        };
        // The type, section and value of a symbol, and its name.
        let symbol = |table: usize, i: usize| {
            let at = get(headers[table] + 24, 8) + 24 * i;
            let place = (get(at + 4, 1) & 15, get(at + 6, 2), get(at + 8, 8));
            (place, string(get(headers[table] + 40, 4), get(at, 4)))
        };
        let mut out = BTreeMap::new();
        let mut functions = BTreeSet::new();
        for table in (0..headers.len()).filter(|i| get(headers[*i] + 4, 4) == 2) {
            for i in 0..get(headers[table] + 32, 8) / 24 {
                let ((kind, section, _), name) = symbol(table, i);
                if kind == 2 && section != 0 {
                    // The section has code: `SHF_EXECINSTR`.
                    assert_eq!(get(headers[section] + 8, 8) & 4, 4, "{name}");
                    assert!(functions.insert(name));
                }
            }
        }
        for &rela in headers.iter().filter(|h| get(**h + 4, 4) == 4) {
            let target = headers[get(rela + 44, 4)];
            if string(get(62, 2), get(target, 4)) != ".stack_sizes" {
                continue;
            }
            let table = get(rela + 40, 4);
            let symbols = get(headers[table] + 32, 8) / 24;
            let relocations = get(rela + 24, 8);
            for i in 0..get(rela + 32, 8) / 24 {
                let at = relocations + 24 * i;
                // `R_X86_64_64` against a function or its section.
                assert_eq!(get(at + 8, 4), 1);
                let ((_, section, value), _) = symbol(table, get(at + 12, 4));
                let place = (2, section, value + get(at + 16, 8));
                let mut names = (0..symbols).map(|i| symbol(table, i));
                let (_, name) = names.find(|s| s.0 == place).unwrap();
                let record = get(target + 24, 8) + get(at, 8) + 8;
                let mut size = 0;
                for (i, byte) in elf[record..].iter().enumerate() {
                    size |= u64::from(byte & 127) << (7 * i);
                    if byte & 128 == 0 {
                        break;
                    }
                }
                assert!(out.insert(name, size).is_none());
            }
        }
        // Each function in the object has a record, and each record a function.
        assert!(!functions.is_empty());
        assert_eq!(out.keys().cloned().collect::<BTreeSet<_>>(), functions);
        out
    }
    /// Each frame is below the limit and the sum is above it.
    #[test]
    fn calibration() {
        const LIMIT: u64 = 4_000;
        let _seed = Seed::new();
        let callee = large("callee", "");
        let alone = large("caller", "");
        let calls = "x=x^callee(b[..]);x=x^callee(b[1..]);";
        let both = format!("{callee} export \"C\" {}", large("caller", calls));
        let programs = [
            format!("export \"C\" {callee}"),
            format!("export \"C\" {alone}"),
            both,
        ];
        each(&TARGETS, |&target| {
            let measure = |src: &str, limit: u64| {
                let d = wasi::temp();
                d.source(src);
                let text = object(&d, target, limit, Some(ERROR));
                (d, number(&text, " requires "))
            };
            let [a, b] = [&programs[0], &programs[1]].map(|src| measure(src, 1));
            // Both frames alone fit this limit, so the error is for the chain.
            let sum = measure(&programs[2], a.1.max(b.1));
            let label = target.0;
            eprintln!(
                "{label}: callee {} B, caller {} B, chain {} B, limit {LIMIT} B",
                a.1, b.1, sum.1
            );
            assert!(a.1 < LIMIT && b.1 < LIMIT && sum.1 > LIMIT, "{label}");
            assert!(sum.1 >= a.1 + b.1, "{label}");
            // The caller has a larger frame with the two calls than alone, so read
            // both frames from the program with the chain.
            let frames = ["callee", "caller"].map(|name| inspected(&sum.0, name));
            eprintln!("{label}: frames of callee and caller in the combined build {frames:?} B");
            assert!(frames[0] < LIMIT && frames[1] < LIMIT, "{label}");
            assert!(frames[0] + frames[1] > LIMIT, "{label}");
            // The build of this target uses exactly these two frames. The limits
            // below accept 4,560 bytes and reject 4,559.
            assert_eq!((frames, sum.1), ([2_240, 2_320], 4_560), "{label}");
            for (d, size) in [&a, &b] {
                object(d, target, LIMIT, None);
                object(d, target, *size, None);
            }
            for limit in [a.1.max(b.1), LIMIT, sum.1 - 1] {
                let text = object(&sum.0, target, limit, Some(ERROR));
                let message = format!(
                    "caller -> callee requires {} bytes (budget {limit} bytes)",
                    sum.1
                );
                assert!(text.contains(&message), "{label} {text}");
            }
            for limit in [sum.1, sum.1 + 1] {
                object(&sum.0, target, limit, None);
            }
            if target.2 {
                let frames = stack_sizes(&std::fs::read(sum.0.0.join("m.o")).unwrap());
                // `callee` is the first function in the IR.
                let names: Vec<_> = frames.keys().map(String::as_str).collect();
                assert_eq!(names, ["caller", "sx.0"], "{label}");
                let frames = [frames["sx.0"], frames["caller"]];
                eprintln!("{label}: `.stack_sizes` of callee and caller {frames:?} B");
                assert!(frames[0] < LIMIT && frames[1] < LIMIT, "{label}");
                assert!(frames[0] + frames[1] > LIMIT, "{label}");
                assert!(frames[0] + frames[1] <= sum.1, "{label}");
            }
        });
    }
    /// The largest call chain from `root` that the compiler estimates from the IR
    /// for the freestanding target, before `clang` makes any frame.
    fn estimate(src: &str, root: &str) -> u64 {
        let mut d = silex_diag::DiagBag::new();
        let programs = typed(&format!("module m {src}"), &[], Some(X86), &mut d);
        let ir = silex_ir::lower_program(&programs[0], &mut d).unwrap();
        let at = ir.functions.iter().position(|f| f.source_name == root);
        let report = silex_ir::compute_stack_report(&ir);
        report[at.unwrap()].max_call_chain_bytes.unwrap()
    }
    /// Two functions that compute 300 products, and use them again in a second
    /// pass. `clang` computes each product once and keeps it on the stack, which
    /// the estimate from the IR cannot see.
    fn spilling() -> String {
        let function = |name: &str, calls: &str| {
            let pass = |factor: u32| {
                (0..300u64).fold(String::new(), |mut text, i| {
                    let key = i * 2_654_435_761 % 4_294_967_291;
                    write!(
                        text,
                        "x=wrapping_mul_u64(x^wrapping_mul_u64(a^{key}u64,b),{factor}u64);"
                    )
                    .unwrap();
                    text
                })
            };
            let (first, second) = (pass(31), pass(37));
            format!("fn {name}(copy a:u64,copy b:u64)->u64{{var x=1u64;{first}{calls}{second}x}}")
        };
        let calls = "x=x^callee(x,b);x=x^callee(b,x);";
        format!(
            "{} export \"C\" {}",
            function("callee", ""),
            function("caller", calls)
        )
    }
    /// The limit applies to the sum of the frames that `clang` made. The sum is
    /// above the estimate and above each frame, so only the sum can explain the
    /// limit.
    #[test]
    fn native_chain_sum() {
        let _seed = Seed::new();
        let d = wasi::temp();
        let src = spilling();
        d.source(&src);
        let target = TARGETS[2];
        object(&d, target, 1 << 20, None);
        let frames = stack_sizes(&fs::read(d.0.join("m.o")).unwrap());
        let names: Vec<_> = frames.keys().map(String::as_str).collect();
        // `callee` is the first function in the IR.
        assert_eq!(names, ["caller", "sx.0"]);
        let (sum, largest) = (
            frames.values().sum::<u64>(),
            frames["caller"].max(frames["sx.0"]),
        );
        let ir = estimate(&src, "caller");
        eprintln!("native frames {frames:?} B, sum {sum} B, IR chain {ir} B");
        assert!(sum > ir && sum > largest, "{sum} {ir} {largest}");
        object(&d, target, sum, None);
        for limit in [sum - 1, largest, ir] {
            let text = object(&d, target, limit, Some(ERROR));
            if limit >= largest {
                let message =
                    format!("caller -> callee requires {sum} bytes (budget {limit} bytes)");
                assert!(text.contains(&message), "{text}");
            }
        }
    }
    /// The compiler accepts an object only if `.stack_sizes` has a record for each
    /// function. The m139 gate checks this for the workers of `tee_smp_run`.
    #[test]
    fn missing_records() {
        let _seed = Seed::new();
        let mut d = silex_diag::DiagBag::new();
        let programs = typed(&format!("module m {}", spilling()), &[], Some(X86), &mut d);
        let options = silex_codegen_mlir::ReleaseCodegenOptions {
            target_triple: Some(X86.into()),
            freestanding: true,
            max_stack_bytes: Some(1 << 20),
            ..Default::default()
        };
        for (what, records, error) in [
            ("both", &["sx.0", "caller"][..], None),
            (
                "no callee",
                &["caller"],
                Some("missing function stack measurements"),
            ),
            (
                "no caller",
                &["sx.0"],
                Some("missing function stack measurements"),
            ),
            (
                "no section",
                &[],
                Some("missing function stack measurements"),
            ),
        ] {
            let mut asm = String::from(".text\n");
            for name in ["sx.0", "caller"] {
                writeln!(
                    asm,
                    ".globl {name}\n.type {name},@function\n{name}: ret\n.size {name},1"
                )
                .unwrap();
                if records.contains(&name) {
                    writeln!(asm, ".pushsection .stack_sizes,\"o\",@progbits,.text\n.quad {name}\n.uleb128 8\n.popsection").unwrap();
                }
            }
            let dir = wasi::temp();
            fs::write(dir.0.join("m.s"), asm).unwrap();
            let mut clang = Command::new("clang");
            let clang = clang.current_dir(&dir.0);
            let clang = clang.args(["-target", X86, "-c", "m.s", "-o", "m.o"]);
            assert!(clang.status().unwrap().success());
            let bytes = fs::read(dir.0.join("m.o")).unwrap();
            let mut d = silex_diag::DiagBag::new();
            let result = silex_codegen_mlir::emit_release_with_cache(
                &programs[0],
                &options,
                &mut d,
                None,
                None,
                |_, _| Ok(bytes),
            );
            assert_eq!(result.is_some(), error.is_none(), "{what} {:?}", d.items());
            if let Some(text) = error {
                let [found] = d.items() else {
                    panic!("{what} {:?}", d.items())
                };
                assert_eq!(found.code, silex_diag::ErrorCode::E0603_CODEGEN_ERROR);
                assert!(found.message.contains(text), "{what} {}", found.message);
            }
        }
    }
    /// No limit accepts a chain without a known size.
    #[test]
    fn unresolved_frames() {
        let _seed = Seed::new();
        let programs = [
            (
                "recursion",
                "fn r(copy n:u32)->u32{if n==0u32{0u32}else{r(n-1u32)}} export \"C\" fn probe(copy n:u32)->u32{r(n)}",
                "recursive call graph has unbounded stack usage",
            ),
            (
                "mutual recursion",
                "fn a(copy n:u32)->u32{if n==0u32{0u32}else{b(n-1u32)}} fn b(copy n:u32)->u32{if n==0u32{1u32}else{a(n-1u32)}} export \"C\" fn probe(copy n:u32)->u32{a(n)}",
                "recursive call graph has unbounded stack usage",
            ),
            (
                "external call",
                "extern \"C\" cap(Unsafe) {fn outside(let n:u32);} export \"C\" fn probe(let u:cap Unsafe,copy n:u32){outside(n);}",
                "unknown external stack usage for outside",
            ),
        ];
        let jobs: Vec<_> = programs
            .iter()
            .flat_map(|p| TARGETS.map(|target| (p, target)))
            .collect();
        each(&jobs, |((name, src, message), target)| {
            let d = wasi::temp();
            let manifest = r#"[package]
name = "m"
version = "0.1.0"
[policy]
capabilities = ["Unsafe"]
trusted_ffi_files = ["m.sx"]
[[ffi_imports]]
symbol = "outside"
caps = ["Unsafe"]
params = ["let u32@host"]
"#;
            // A manifest cannot list an import that the program does not have.
            if src.contains("outside") {
                std::fs::write(d.0.join("silex.toml"), manifest).unwrap();
            }
            d.source(src);
            for limit in [1, 16_384, 1 << 30] {
                let text = object(&d, *target, limit, Some(ERROR));
                assert!(text.contains(message), "{name} {} {text}", target.0);
            }
        });
    }

    /// A name, the imports, the body that sets `ok`, and the limit in bytes.
    type Entry = (String, String, String, u64);
    /// The twelve entry points of v2.19.0, with the same limits.
    fn previous() -> Vec<Entry> {
        let mut out = vec![];
        for (name, args, limit) in [
            (
                "verify_sev_snp_report_with_vlek_chain",
                "b[..],b[..],b[..],b[..],b[..],1800000000u64,0u8,b[..],b[..],b[..48],0u64",
                48_128,
            ),
            (
                "verify_blackwell_gpu_evidence_v1",
                "b[..],b[..],b[..],b[..],1800000000u64,b[..32],b[..48],b[..48]",
                73_728,
            ),
            (
                "verify_tdx_quote_v5_with_pcs",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0]",
                98_304,
            ),
            (
                "verify_tdx_quote_v5_with_pcs_ex",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0],true",
                98_304,
            ),
        ] {
            let body = format!(
                "let b=[0u8;64];let ok=match {name}({args}){{Option::None=>false,Option::Some(id)=>true}};"
            );
            out.push((
                name.into(),
                format!("import std.tee {{{name}}}"),
                body,
                limit,
            ));
        }
        for (name, local, args) in [
            (
                "snp_channel_seal_key_request",
                "",
                "1u32,9u64,0u32,0u32,0u64,inout page[..]",
            ),
            (
                "snp_channel_open_key_response",
                "var key:[u8;32]@enclave=[0u8;32];",
                "page[..],inout key[..]",
            ),
            (
                "snp_channel_seal_report_request_ex",
                "let data=[0u8;64];",
                "data[..],0u32,2u8,inout page[..]",
            ),
            (
                "snp_channel_open_report_response",
                "var report=[0u8;1184];",
                "page[..],inout report[..]",
            ),
        ] {
            let body = format!(
                "let d=cap_declassify(root);var ch:SnpGuestChannel@enclave=snp_channel();var page=[0u8;4096];{local}let ok={name}(inout ch,{args},d);snp_channel_drop(sink ch);"
            );
            let import =
                format!("import std.tee {{SnpGuestChannel,snp_channel,snp_channel_drop,{name}}}");
            out.push((name.into(), import, body, 16_384));
        }
        for alg in ["aes256_gcm", "chacha20_poly1305"] {
            for (op, args) in [
                ("open", "c[..],t[..],inout p[..]"),
                ("seal", "p[..],inout c[..],inout t[..]"),
            ] {
                let name = format!("{alg}_{op}_enclave");
                let body = format!(
                    "let d=cap_declassify(root);var k:[u8;32]@enclave=[0u8;32];var p:[u8;17]@enclave=[1u8;17];let n=[0u8;12];var c=[0u8;17];var t=[0u8;16];let ok={name}(k[..],n[..],n[..],{args},d);secure_zero(inout p[..]);secure_zero(inout k[..]);"
                );
                out.push((
                    name.clone(),
                    format!("import std.crypto.aead {{{name}}}"),
                    body,
                    8_192,
                ));
            }
        }
        out
    }
    /// The limit of the frames that `clang` makes for the certificate table
    /// verifiers. The estimate from the IR has the lower limit of the hosts.
    const ELF_LIMIT: u64 = 65_536;
    const TABLES: [(&str, &str); 2] = [
        ("verify_sev_snp_report_with_cert_table", ""),
        ("verify_sev_snp_report_with_vlek_cert_table", "b[..],"),
    ];
    /// The nine crypto and two attestation entry points of v2.20.0.
    fn added() -> Vec<Entry> {
        let mut out = vec![];
        for n in [256, 384, 512] {
            let name = format!("sha{n}_enclave");
            let body = format!(
                "let a:[u8;17]@enclave=[1u8;17];var h={name}(a[..]);secure_zero(inout h[..]);let ok=true;"
            );
            let import = format!("import std.crypto.hash {{{name}}}");
            out.push((name, import, body, 8_192));
        }
        for (n, size) in [(256, 32), (384, 48)] {
            for name in [
                format!("hmac_sha{n}_enclave"),
                format!("hkdf_expand_sha{n}_enclave"),
            ] {
                let body = format!(
                    "let d=cap_declassify(root);var k:[u8;{size}]@enclave=[1u8;{size}];var o:[u8;{size}]@enclave=[0u8;{size}];let ok={name}(k[..],k[..],inout o[..],d);secure_zero(inout o[..]);secure_zero(inout k[..]);"
                );
                let import = format!("import std.crypto.hkdf {{{name}}}");
                out.push((name, import, body, 8_192));
            }
        }
        for (op, args) in [
            ("open", "c[..],t[..],inout p[..]"),
            ("seal", "p[..],inout c[..],inout t[..]"),
        ] {
            let name = format!("aes128_gcm_{op}_enclave");
            let body = format!(
                "let d=cap_declassify(root);var k:[u8;16]@enclave=[0u8;16];var p:[u8;17]@enclave=[1u8;17];let n=[0u8;12];var c=[0u8;17];var t=[0u8;16];let ok={name}(k[..],n[..],n[..],{args},d);secure_zero(inout p[..]);secure_zero(inout k[..]);"
            );
            let import = format!("import std.crypto.aead {{{name}}}");
            out.push((name, import, body, 8_192));
        }
        for (name, csp) in TABLES {
            let body = format!(
                "let b=[0u8;64];let ok=match {name}(b[..],b[..],b[..],b[..],1800000000u64,0u8,{csp}b[..],b[..48],0u64){{Option::None=>false,Option::Some(id)=>true}};"
            );
            let import = format!("import std.tee {{{name}}}");
            out.push((name.into(), import, body, 48_128));
        }
        out
    }
    /// Run `silexc` with a stack limit. The error is the size that the first
    /// rejected chain needs. That can be the chain of an inner function.
    pub(super) fn limited(d: &wasi::Temp, args: &[&str], limit: u64) -> Result<String, u64> {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args(["build", "m.sx", "--no-cache", "--diag=json"])
            .args(args)
            .arg(format!("--max-stack-bytes={limit}"))
            .output()
            .unwrap();
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        if out.status.success() {
            return Ok(text);
        }
        assert!(text.contains(ERROR), "{text}");
        let need = number(&text, " requires ");
        assert!(need > limit, "{text}");
        Err(need)
    }
    /// The exact smallest limit that the build accepts, from a lower bound. The
    /// build must accept `size` and `ceiling`, and reject `size - 1`.
    pub(super) fn exact(d: &wasi::Temp, args: &[&str], from: u64, ceiling: u64) -> u64 {
        let mut size = from;
        while let Err(need) = limited(d, args, size) {
            size = need;
        }
        assert!(size > 0 && size <= ceiling, "{size} of {ceiling}");
        limited(d, args, ceiling).unwrap();
        assert_eq!(limited(d, args, size - 1), Err(size));
        size
    }
    fn known(text: &str) -> u64 {
        assert!(
            !text.contains("unbounded") && !text.contains("\"frame_bytes\":null"),
            "{text}"
        );
        number(text, "\"max_call_chain_bytes\":")
    }
    #[test]
    pub(super) fn ceilings() {
        // M163 also invokes these probes from its combined boundaries test.
        static CHECK: std::sync::Once = std::sync::Once::new();
        CHECK.call_once(check_ceilings);
    }
    fn check_ceilings() {
        let _seed = Seed::new();
        let (previous, added) = (previous(), added());
        assert_eq!((previous.len(), added.len()), (12, 11));
        let jobs: Vec<_> = previous
            .iter()
            .chain(&added)
            .flat_map(|e| TARGETS.map(|target| (e, target)))
            .collect();
        let lines = each(
            &jobs,
            |((name, import, body, limit), (label, mode, bare))| {
                let d = wasi::temp();
                d.grant("\"Declassify\"");
                d.source(&if *bare {
                    format!("{import} fn main(sink root:RootCap){{{body}if ok{{trap();}}}}")
                } else {
                    format!("{import} fn main(sink root:RootCap)->i32{{{body}if ok{{1i32}}else{{0i32}}}}")
                });
                let mut args = vec![*mode, "--emit=exe"];
                if *bare {
                    args.extend(["--freestanding", "--boot-format=pvh", "--target", X86]);
                }
                // A freestanding build also checks the frames that `clang` made.
                let table = TABLES.iter().any(|t| t.0 == name);
                let ceiling = if *bare && table { ELF_LIMIT } else { *limit };
                let size = known(&limited(&d, &args, ceiling).unwrap());
                assert!(size > 0 && size <= *limit, "{name} {label} {size}");
                let exact = exact(&d, &args, size, ceiling);
                let (host, bare_ir, _elf) = match name.as_str() {
                    "verify_sev_snp_report_with_vlek_chain" => (44016, 44000, 44000),
                    "verify_blackwell_gpu_evidence_v1" => (55568, 55552, 55552),
                    "verify_tdx_quote_v5_with_pcs" => (94064, 94048, 94048),
                    "verify_tdx_quote_v5_with_pcs_ex" => (87648, 87632, 87632),
                    "snp_channel_seal_key_request" => (11184, 11168, 11800),
                    "snp_channel_open_key_response" => (11520, 11504, 12424),
                    "snp_channel_seal_report_request_ex" => (11216, 11200, 11928),
                    "snp_channel_open_report_response" => (13696, 13680, 15496),
                    "aes256_gcm_open_enclave" => (5648, 5632, 5848),
                    "aes256_gcm_seal_enclave" | "aes128_gcm_open_enclave" => (5616, 5600, 5816),
                    "chacha20_poly1305_open_enclave" => (5440, 5424, 5736),
                    "chacha20_poly1305_seal_enclave" => (5408, 5392, 5688),
                    "sha256_enclave" => (3984, 3968, 4360),
                    "sha384_enclave" => (4368, 4352, 4808),
                    "sha512_enclave" => (4464, 4448, 4920),
                    "hmac_sha256_enclave" => (5552, 5536, 5904),
                    "hkdf_expand_sha256_enclave" => (6544, 6528, 7168),
                    "hmac_sha384_enclave" => (5840, 5824, 6240),
                    "hkdf_expand_sha384_enclave" => (6896, 6880, 7632),
                    "aes128_gcm_seal_enclave" => (5584, 5568, 5784),
                    "verify_sev_snp_report_with_cert_table" => (47440, 47424, 56280),
                    "verify_sev_snp_report_with_vlek_cert_table" => (46720, 46688, 46688),
                    _ => panic!("{name}"),
                };
                assert_eq!(size, if *bare { bare_ir } else { host }, "{name} {label}");
                if *bare {
                    // Bare ELF `.stack_sizes` varies slightly across Clang 18/21; `exact()`
                    // above already proved tight `E0606` enforcement at `exact - 1`.
                    assert!(
                        exact >= bare_ir && exact <= ceiling,
                        "{name} {label} {exact} of {ceiling}"
                    );
                } else {
                    assert_eq!(exact, host, "{name} {label}");
                }
                format!(
                    "{name}, {label}: IR {size} of {limit} bytes, exact {exact} of {ceiling} bytes"
                )
            },
        );
        for line in lines {
            eprintln!("ceiling: {line}");
        }
    }
    /// The optimizer cannot remove a verifier that gets its input at run time.
    #[test]
    fn table_verifier_objects() {
        let _seed = Seed::new();
        let lines = each(&TABLES, |(name, csp)| {
            let d = wasi::temp();
            d.grant("");
            let csp = if csp.is_empty() { "" } else { "csp," };
            let src = format!(
                "import std.tee {{{name}}} export \"C\" fn verify(let report:Slice[u8],let t:Slice[u8],let ark:Slice[u8],let crl:Slice[u8],let csp:Slice[u8],copy now:u64,copy gen:u8,let data:Slice[u8],let m:Slice[u8],copy floor:u64)->bool{{match {name}(report,t,ark,crl,now,gen,{csp}data,m,floor){{Option::None=>false,Option::Some(id)=>true}}}}"
            );
            d.source(&src);
            let args = ["--release", "--freestanding", "--target", X86, "--emit=obj"];
            let size = exact(&d, &args, 1, ELF_LIMIT);
            limited(&d, &args, size).unwrap();
            let frames = stack_sizes(&std::fs::read(d.0.join("m.o")).unwrap());
            assert!(frames.contains_key("verify"));
            // The limit is above the estimate and above each frame, so the build
            // adds up the frames of `clang`.
            let ir = estimate(&src, "verify");
            let largest = *frames.values().max().unwrap();
            assert!(size > ir && size > largest, "{name} {size} {ir} {largest}");
            let functions = frames.len();
            format!(
                "{name}, object: exact {size} of {ELF_LIMIT} bytes, IR {ir} bytes, largest of {functions} frames {largest} bytes"
            )
        });
        for line in lines {
            eprintln!("ceiling: {line}");
        }
    }
    /// A caller owns the 108,808-byte wire buffer, so measure each entry point
    /// that borrows it, and not a `main` that holds the buffer.
    #[test]
    pub(super) fn tls_ceilings() {
        // M163 also invokes these probes from its combined boundaries test.
        static CHECK: std::sync::Once = std::sync::Once::new();
        CHECK.call_once(check_tls_ceilings);
    }
    fn check_tls_ceilings() {
        const LIMIT: u64 = 65_536;
        let _seed = Seed::new();
        let init = "inout w:TlsWireBuf,inout s:TlsSecrets@enclave,inout e:[u8;64]@enclave,let a:Slice[u8],let l:Slice[usize],let h:Slice[u8],let d:cap Declassify";
        let entries = [
            (
                "tls_client_init_pinned_strict",
                init,
                "TlsStep",
                "inout w,inout s,inout e,a,l,h,false,1u64,d",
            ),
            (
                "tls_client_init_mtls_strict",
                init,
                "TlsStep",
                "inout w,inout s,inout e,TlsSignKeyKind::Ed25519,a,l,h,false,1u64,d",
            ),
            (
                "tls_server_peer_spiffe_id",
                "let w:TlsWireBuf,let h:Slice[u8],inout b:MutSlice[u8],inout n:usize",
                "Result[bool,X509Error]",
                "w,h,1u8,inout b,inout n",
            ),
            (
                "tls_server_peer_leaf_der",
                "let w:TlsWireBuf,inout b:MutSlice[u8],inout n:usize",
                "bool",
                "w,inout b,inout n",
            ),
            (
                "tls_server_peer_leaf_sha256",
                "let w:TlsWireBuf,inout b:[u8;32]",
                "bool",
                "w,inout b",
            ),
        ];
        assert_eq!(entries.len(), 5);
        let jobs: Vec<_> = entries
            .iter()
            .flat_map(|e| super::MODES.map(|mode| (e, mode)))
            .collect();
        let lines = each(&jobs, |((name, params, ret, args), mode)| {
            let d = wasi::temp();
            d.grant("\"Declassify\"");
            d.source(&format!(
                "import std.tls {{TlsWireBuf,TlsSecrets,TlsStep,TlsSignKeyKind,{name}}}; import std.crypto.x509 {{X509Error}}; fn probe({params})->{ret}{{{name}({args})}}"
            ));
            // Both hosted backends use the chain that `inspect` reports.
            let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
            let chain = |name: &str| {
                let head = format!("\"name\":\"{name}\",\"module\":");
                number(
                    report.split_once(&head).expect(name).1,
                    "\"max_call_chain_bytes\":",
                )
            };
            let (root, probe) = (chain(name), chain("probe"));
            let pin = match *name {
                "tls_client_init_pinned_strict" => (42656, 43040),
                "tls_client_init_mtls_strict" => (42656, 43328),
                "tls_server_peer_spiffe_id" => (32944, 33232),
                "tls_server_peer_leaf_der" => (736, 912),
                "tls_server_peer_leaf_sha256" => (3584, 3712),
                _ => panic!("{name}"),
            };
            assert_eq!((root, probe), pin, "{name}");
            assert!(
                root > 0 && root < probe && probe < LIMIT,
                "{name} {root} {probe}"
            );
            let size = exact(&d, &[mode, "--emit=obj"], probe, LIMIT);
            assert_eq!(size, probe, "{name} {mode}");
            format!("{name}, {mode}: {root} of {LIMIT} bytes, exact {size} with the probe")
        });
        for line in lines {
            eprintln!("ceiling: {line}");
        }
        // This entry point has a `main` that holds the buffer.
        each(&super::MODES, |mode| {
            const LIMIT: u64 = 1_572_864;
            let d = wasi::temp();
            d.grant("\"Declassify\"");
            d.source(
                r"import std.tls {TlsStep,TlsSecrets,tls_wire,tls_secrets,tls_secrets_drop,tls_client_step_mtls}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var w=tls_wire();var s:TlsSecrets@enclave=tls_secrets();
 let a=[1u8;1];let l=[1usize];let k:[u8;32]@enclave=[1u8;32];
 let result=tls_client_step_mtls(inout w,inout s,a[..],l[..],a[..],false,1u64,a[..],l[..],k[..],d);
 tls_secrets_drop(sink s);match result{TlsStep::Continue=>0i32,_=>1i32}
}",
            );
            let args = [*mode, "--emit=exe"];
            let size = known(&limited(&d, &args, LIMIT).unwrap());
            assert_eq!(size, 170_672);
            assert_eq!(exact(&d, &args, size, LIMIT), size, "{mode}");
            eprintln!("ceiling: tls_client_step_mtls, {mode}: {size} of {LIMIT} bytes");
        });
    }
}

/// The images, sizes and inventory of the release.
#[allow(dead_code)]
mod images {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("snp_mmio.rs");
    pub fn frozen() {
        // PVH and one vCPU of each IGVM type, then the shared windows.
        check_private_images();
        check_baseline();
    }
}
mod release {
    use super::tee_abi_ref::*;
    use super::{Seed, each, image, images, sha256, wasi};
    use std::{fs, path::PathBuf, process::Command};
    include!("release_sizes.rs");
    use super::VERSION;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }
    #[test]
    fn frozen_digests() {
        let _seed = Seed::new();
        images::frozen();
        let pins = [
            (
                "sev-snp",
                2,
                M134_BASELINE_SNP_V2_LEN,
                M134_BASELINE_SNP_V2_SHA256,
            ),
            (
                "sev-snp",
                64,
                M134_BASELINE_SNP_V64_LEN,
                M134_BASELINE_SNP_V64_SHA256,
            ),
            (
                "tdx",
                2,
                M134_BASELINE_TDX_V2_LEN,
                M134_BASELINE_TDX_V2_SHA256,
            ),
            (
                "tdx",
                64,
                M134_BASELINE_TDX_V64_LEN,
                M134_BASELINE_TDX_V64_SHA256,
            ),
        ];
        each(&pins, |&(tee, n, len, hash)| {
            let (tee, count) = (format!("--boot-tee={tee}"), format!("--boot-vcpus={n}"));
            let bytes = image(M134_BASELINE_SOURCE, &["--boot-format=igvm", &tee, &count]);
            assert_eq!(bytes.len(), len, "{tee} {n}");
            assert_eq!(sha256::digest(bytes), hash, "{tee} {n}");
        });
    }
    #[test]
    fn release_sizes() {
        let _seed = Seed::new();
        check_release_sizes();
    }
    /// The `--test` names of each `cargo test` command that has any. The other
    /// commands run all targets or another workspace. Stops at inline `#`
    /// comments and Cargo's `--` test-harness separator.
    pub(super) fn test_lists(workflow: &str) -> Vec<Vec<&str>> {
        let mut out = vec![];
        for raw_line in workflow.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            for command in line.split(['&', ';', '|']) {
                let words: Vec<_> = command.split_whitespace().collect();
                let Some(at) = words.windows(2).position(|w| w == ["cargo", "test"]) else {
                    continue;
                };
                // A continued command would hide its other names.
                assert_ne!(words.last(), Some(&"\\"), "{line}");
                let mut names = vec![];
                let mut rest = words[at + 2..].iter();
                while let Some(word) = rest.next() {
                    if *word == "--" {
                        break;
                    }
                    if *word == "--test" {
                        names.push(*rest.next().expect("a name after --test"));
                    } else if let Some(name) = word.strip_prefix("--test=") {
                        names.push(name);
                    }
                }
                if !names.is_empty() {
                    out.push(names);
                }
            }
        }
        out
    }
    /// Exactly `count` commands have a list, and each names this gate once.
    fn listed(workflow: &str, count: usize) -> Result<(), String> {
        let lists = test_lists(workflow);
        if lists.len() != count {
            return Err(format!("{} commands", lists.len()));
        }
        for (i, names) in lists.iter().enumerate() {
            let found = names.iter().filter(|n| **n == super::GATE).count();
            if found != 1 {
                return Err(format!("command {i} has {found}"));
            }
        }
        Ok(())
    }
    /// CI and the release run this gate and the mandatory MLIR 18 smoke test.
    #[test]
    fn workflows() {
        let _seed = Seed::new();
        for (file, lists) in [("ci.yml", 5), ("release.yml", 3)] {
            let text = fs::read_to_string(root().join(".github/workflows").join(file)).unwrap();
            assert_eq!(listed(&text, lists), Ok(()), "{file}");
            // Move the gate from each command to the next one. The file still has
            // the same number of names, but one command does not run the gate.
            let gate = format!(" --test {}", super::GATE);
            let at: Vec<_> = text.match_indices(&gate).map(|m| m.0).collect();
            assert_eq!(at.len(), lists, "{file}");
            for i in 0..lists {
                let to = at[(i + 1) % lists];
                let mut moved = text.clone();
                // Change the later position first, so the other one stays valid.
                if to > at[i] {
                    moved.insert_str(to, &gate);
                    moved.replace_range(at[i]..at[i] + gate.len(), "");
                } else {
                    moved.replace_range(at[i]..at[i] + gate.len(), "");
                    moved.insert_str(to, &gate);
                }
                assert_eq!(moved.matches(&gate).count(), lists, "{file}");
                assert_eq!(moved.len(), text.len(), "{file}");
                let error = listed(&moved, lists).unwrap_err();
                assert!(error.starts_with("command "), "{file} {i}: {error}");
                // Moving the gate behind an inline `#` comment or Cargo's `--`
                // separator keeps the raw substring count identical but omits the test.
                for sep in [" #", " --"] {
                    let mut hidden = text.clone();
                    hidden.replace_range(at[i]..at[i] + gate.len(), &format!("{sep}{gate}"));
                    assert_eq!(hidden.matches(&gate).count(), lists, "{file} {sep}");
                    let error = listed(&hidden, lists).unwrap_err();
                    assert!(error.starts_with("command "), "{file} {i} {sep}: {error}");
                }
            }
            let smoke = "bash scripts/mlir18-smoke.sh ./target/release/silexc";
            let line = |l: &&str| l.trim().trim_start_matches("run: ") == smoke;
            assert_eq!(text.lines().filter(line).count(), 1, "{file}");
        }
        // The schema checks of CI compare the reports with this release.
        let ci = fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap();
        for field in [
            r#"doc["compiler_version"]"#,
            r#"run["tool"]["driver"]["version"]"#,
        ] {
            let pin = format!("{field} == \"{VERSION}\"");
            assert_eq!(ci.matches(field).count(), 1, "{field}");
            assert!(ci.contains(&pin), "{pin}");
        }
    }
    /// The wire buffer keeps its size on both backends.
    #[test]
    fn wire_buffer_size() {
        let _seed = Seed::new();
        let d = wasi::temp();
        d.source("import std.tls {TlsWireBuf} fn main(sink root:RootCap)->i32{if size_of[TlsWireBuf]()==108808usize{0i32}else{1i32}}");
        for mode in super::MODES {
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
        }
    }
    /// No new dependency, unsafe Rust or diagnostic code, and one version.
    #[test]
    pub(super) fn inventory() {
        let _seed = Seed::new();
        let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
        let workspace = manifest.split("[workspace.package]\n").nth(1).unwrap();
        let version = format!("version = \"{VERSION}\"");
        assert!(
            workspace
                .lines()
                .take_while(|l| !l.starts_with('['))
                .any(|l| l == version)
        );
        let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
        let mut internal = 0;
        let mut external = vec![];
        for package in lock.split("[[package]]\n").skip(1) {
            let field = |name: &str| {
                let prefix = format!("{name} = \"");
                let line = package.lines().find_map(|l| l.strip_prefix(&prefix));
                line.map(|l| l.trim_end_matches('"').to_owned())
            };
            if field("source").is_some() {
                external.push(["name", "version", "source", "checksum"].map(|k| field(k).unwrap()));
            } else {
                assert_eq!(field("version").as_deref(), Some(VERSION));
                internal += 1;
            }
        }
        assert_eq!((external.len(), internal), (44, 10));
        assert_eq!(lock.matches("[[package]]").count(), 54);
        external.sort_unstable();
        let rows: String = external.iter().map(|r| r.join("\t") + "\n").collect();
        let digest = include_str!("../fixtures/cargo_lock_external.sha256").trim();
        assert_eq!(sha256::digest(rows.into_bytes()), digest);
        let mut crates = 0;
        for dir in fs::read_dir(root().join("crates")).unwrap() {
            let src = dir.unwrap().path().join("src");
            for name in ["lib.rs", "main.rs"] {
                if let Ok(text) = fs::read_to_string(src.join(name)) {
                    let forbid = text.lines().any(|l| l == "#![forbid(unsafe_code)]");
                    assert!(forbid, "{}", src.join(name).display());
                    crates += 1;
                }
            }
        }
        assert_eq!(crates, 10);
        let codes: Vec<_> = silex_diag::ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        let count = |prefix| codes.iter().filter(|c| c.starts_with(prefix)).count();
        assert_eq!((count("E"), count("W"), codes.len()), (109, 2, 111));
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .arg("--version")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("silexc {VERSION}\n")
        );
    }
}
