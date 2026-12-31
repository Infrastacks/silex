fn carried_boundaries() {
    let _seed = Seed::new();
    let mut jobs = Vec::new();
    let label = "let k:Slice[u8]@enclave,let a:Slice[u8]@enclave,let d:cap Declassify";
    for (module, name, params, args, limit) in [
        (
            "std.crypto.hkdf",
            "hkdf_expand_label_sha256_enclave",
            label,
            "k,a,a,inout o,d",
            10240,
        ),
        (
            "std.crypto.hkdf",
            "hkdf_expand_label_sha384_enclave",
            label,
            "k,a,a,inout o,d",
            10240,
        ),
        (
            "core.tee",
            "encode_sealed_blob_header_v1",
            "let a:Slice[u8],let b:Slice[u8],let c:Slice[u8],inout o:MutSlice[u8]",
            "1u16,a,b,c,inout o",
            2048,
        ),
        (
            "core.tee",
            "parse_sealed_blob_header_v1",
            "let a:Slice[u8]",
            "a",
            2048,
        ),
        (
            "std.tee",
            "tee_seal_enclave_blob_v1",
            "let k:Slice[u8]@enclave,let a:Slice[u8],let b:Slice[u8],let c:Slice[u8],let p:Slice[u8]@enclave,inout o:MutSlice[u8],let d:cap Declassify",
            "k,a,b,c,p,inout o,inout n,d",
            12288,
        ),
        (
            "std.tee",
            "tee_open_enclave_blob_v1",
            "let k:Slice[u8]@enclave,let a:Slice[u8],let b:Slice[u8],let d:cap Declassify",
            "k,a,b,inout o,inout n,d",
            12288,
        ),
    ] {
        let mut body = format!("{name}({args})");
        if name.starts_with("parse") {
            body = format!(
                "match {body}{{Option::Some(h)=>h.ciphertext_len>0usize,Option::None=>false}}"
            );
        }
        if name.starts_with("tee_") {
            body = format!("var n=0usize;{body}");
        }
        if name.starts_with("hkdf") || name.starts_with("tee_open") {
            body = format!(
                "var o:[u8;32]@enclave=[0u8;32];{}",
                body.replace("inout o,", "inout o[..],")
            );
        }
        // A second call site keeps LLVM from folding the smaller functions
        // into the exported probe. Require the actual function symbol below.
        let other = if name.starts_with("tee_") {
            String::new()
        } else {
            format!(
                "export \"C\" fn secondary({params})->bool{{{body}}}",
                body = body
                    .replace(">0usize", ">1usize")
                    .replace("1u16,a", "2u16,a")
                    .replace("k,a,a", "a,k,a")
            )
        };
        jobs.push((
            name,
            format!(
                "import {module} {{{name}}};export \"C\" fn probe({params})->bool{{{body}}}{other}"
            ),
            true,
            limit,
        ));
    }
    let chain = "let a:Slice[u8],let l:Slice[usize]";
    let wire = "inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify";
    for (name, params, ret, args, limit) in [
        (
            "x509_valid_trust_domain",
            "let a:Slice[u8]".into(),
            "bool",
            "a",
            2048,
        ),
        (
            "x509_verify_chain_server_spiffe",
            chain.into(),
            "Result[X509LeafKey,X509Error]",
            "a,l,a,l,a,a,1u64",
            48128,
        ),
        (
            "x509_verify_step_server_spiffe",
            format!("inout v:X509ChainVerifier,{chain}"),
            "X509Step",
            "inout v,a,l,a,l,a,a,1u64",
            48128,
        ),
        (
            "tls_client_init_spiffe_strict",
            format!("inout e:[u8;64]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,inout e,a,l,a,a,1u8,1u64,d",
            65536,
        ),
        (
            "tls_client_init_mtls_spiffe_strict",
            format!("inout e:[u8;64]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,inout e,TlsSignKeyKind::Ed25519,a,l,a,a,1u8,1u64,d",
            65536,
        ),
        (
            "tls_client_step_spiffe",
            wire.into(),
            "TlsStep",
            "inout w,inout s,a,l,a,a,1u8,1u64,d",
            65_536,
        ),
        (
            "tls_client_step_mtls_spiffe",
            format!("let k:Slice[u8]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,a,l,a,a,1u8,1u64,a,l,k,d",
            65_536,
        ),
    ] {
        let x = name.starts_with("x509");
        let imports = if x {
            "std.crypto.x509 {X509ChainVerifier,X509Step,X509LeafKey,X509Error"
        } else {
            "std.tls {TlsSecrets,TlsWireBuf,TlsStep,TlsSignKeyKind"
        };
        let host = format!("import {imports},{name}}};fn probe({params})->{ret}{{{name}({args})}}");
        jobs.push((name, host, false, limit));
        if x {
            let body = match ret {
                "bool" => format!("{name}(a)"),
                "X509Step" => format!(
                    "var v=x509_verify_init();match {name}({args}){{X509Step::Verified(_)=>true,_=>false}}"
                ),
                _ => format!("match {name}({args}){{Ok(_)=>true,_=>false}}"),
            };
            jobs.push((name,format!("import {imports},x509_verify_init,{name}}}; export \"C\" fn probe({chain})->bool{{{body}}}"),true,limit));
        }
    }
    for (name, args) in [
        ("tls_server_step_with_key", "a,l,k"),
        ("tls_server_step_mtls", "a,l,k,a,l,1u64"),
        ("tls_client_step_mtls", "a,l,a,false,1u64,a,l,k"),
    ] {
        jobs.push((name,format!("import std.tls {{TlsWireBuf,TlsSecrets,TlsStep,{name}}};
 fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let k:Slice[u8]@enclave,let d:cap Declassify)->TlsStep{{{name}(inout w,inout s,{args},d)}}"),false,65536));
    }
    for name in ["ecdsa_p384_public_key", "ecdsa_p384_sign_rfc6979"] {
        let (hash, call) = if name.ends_with("key") {
            ("", format!("{name}(k,inout o,d)"))
        } else {
            (
                "let h:Slice[u8],",
                format!("var n=0usize;{name}(k,h,inout o,inout n,d)"),
            )
        };
        jobs.push((name,format!(r#"import std.crypto.ecdsa {{{name}}};export "C" fn probe(let k:Slice[u8]@enclave,{hash}inout o:MutSlice[u8],let d:cap Declassify)->bool{{{call}}}"#),true,16384));
    }
    assert_eq!(
        jobs.iter()
            .map(|job| job.0)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        18
    );
    each(&jobs, |(name, src, native, limit)| {
        let d = wasi::temp();
        d.grant("\"Declassify\"");
        d.source(src);
        for (mode, bare) in [("--dev", false), ("--release", false), ("--release", true)] {
            if bare != *native && (bare || name.starts_with("x509")) {
                continue;
            }
            let mut flags = vec![mode, "--emit=obj"];
            if bare {
                flags.extend(["--target", X86, "--freestanding", "-g"]);
            }
            let report = d.run(
                &[
                    "inspect",
                    "m.sx",
                    "--json",
                    "--no-cache",
                    "--max-stack-bytes=65536",
                ],
                if bare { X86 } else { "" },
                None,
            );
            let chain = |id: &str| {
                stack::number(
                    report
                        .split_once(&format!("\"name\":\"{id}\",\"module\":"))
                        .unwrap()
                        .1,
                    "\"max_call_chain_bytes\":",
                )
            };
            let root = chain(name);
            let wrapper = chain("probe");
            // Pin IR and the smallest accepted budget including the caller.
            let (ir, host, elf) = match *name {
                "ecdsa_p384_public_key" => (9296, 9792, 13208),
                "ecdsa_p384_sign_rfc6979" => (11040, 11648, 16152),
                "encode_sealed_blob_header_v1" => (960, 1376, 1376),
                "hkdf_expand_label_sha256_enclave" => (7040, 7728, 8176),
                "hkdf_expand_label_sha384_enclave" => (7328, 8016, 8576),
                "parse_sealed_blob_header_v1" => (1696, 2320, 2320),
                "tee_open_enclave_blob_v1" => (8992, 9744, 10176),
                "tee_seal_enclave_blob_v1" => (9312, 10160, 10296),
                "tls_client_init_mtls_spiffe_strict" => (42720, 43376, 0),
                "tls_client_init_spiffe_strict" => (42720, 43088, 0),
                "tls_client_step_mtls" => (60368, 61088, 0),
                "tls_client_step_mtls_spiffe" => (60368, 61120, 0),
                "tls_client_step_spiffe" => (60336, 60688, 0),
                "tls_server_step_mtls" => (60384, 61056, 0),
                "tls_server_step_with_key" => (60336, 60928, 0),
                "x509_valid_trust_domain" => (448, 592, 656),
                "x509_verify_chain_server_spiffe" => (41152, 41520, 46616),
                "x509_verify_step_server_spiffe" => (39648, 40032, 44072),
                _ => panic!("{name}"),
            };
            assert_eq!(root, ir, "{name}");
            let total = if bare { elf } else { host };
            if !bare {
                assert_eq!(wrapper, total, "{name} {mode}");
            }
            assert!(total >= wrapper);
            stack::limited(&d, &flags, total).unwrap();
            assert_eq!(stack::limited(&d, &flags, total - 1), Err(total), "{name}");
            let overhead = if bare {
                let frames = stack::stack_sizes(&fs::read(d.0.join("m.o")).unwrap());
                eprintln!("frame {name} {}", frames["probe"]);
                (wrapper - root).max(frames["probe"])
            } else {
                wrapper - root
            };
            let size = total - overhead;
            eprintln!(
                "M159 {name} {mode} bare={bare} IR={root} chain={size} total={total} overhead={overhead}"
            );
            assert!(size <= *limit);
            if name.starts_with("tls_") {
                assert!(total < 65536);
            }
            if bare {
                let expected = match *name {
                    "hkdf_expand_label_sha256_enclave" => 7488,
                    "hkdf_expand_label_sha384_enclave" => 7888,
                    "tee_seal_enclave_blob_v1" => 9448,
                    "tee_open_enclave_blob_v1" => 9424,
                    _ => root,
                };
                if name.starts_with("tee_") || name.starts_with("hkdf") || name.contains("header") {
                    assert_eq!(size, expected, "{name}");
                } else {
                    assert!(total <= *limit);
                }
            }
        }
    });
}
