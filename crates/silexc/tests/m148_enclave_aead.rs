#![forbid(unsafe_code)]
mod common {
    pub mod tee_abi_ref;
    #[allow(dead_code)]
    pub mod wasi;
}
use common::{tee_abi_ref::*, wasi};
use std::{fmt::Write, process::Command};

const MODES: [&str; 2] = ["--dev", "--release"];

fn invoke(dir: &wasi::Temp, args: &[&str], success: bool) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir.0)
        .env("TMPDIR", &dir.0)
        .env("SILEX_CACHE_DIR", "")
        .args(args)
        .args(["--no-cache", "--diag=json"])
        .output()
        .unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.status.success(), success, "{args:?} {msg}");
    msg
}

fn compile(dir: &wasi::Temp, args: &[&str], error: Option<&str>) -> String {
    let msg = invoke(dir, args, error.is_none());
    if let Some(code) = error {
        assert!(msg.contains(&format!(r#""code":"{code}""#)), "{msg}");
    }
    msg
}
fn run(src: &str) {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    dir.source(src);
    for mode in MODES {
        compile(
            &dir,
            &["build", "m.sx", mode, "--emit=exe", "--out", "out"],
            None,
        );
        let status = Command::new(dir.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
#[test]
fn bounds() {
    let mut s = String::from(
        "import std.crypto.aead {aead_gcm_bounds_ok,aead_chacha_bounds_ok,aead_block_len_ok}; fn main(sink root:RootCap)->i32{",
    );
    for (alg, max) in [
        ("gcm", AES_GCM_MAX_PT_BYTES),
        ("chacha", CHACHA20_POLY1305_MAX_PT_BYTES),
    ] {
        let aad = AEAD_MAX_AAD_BYTES;
        writeln!(s,"if !aead_{alg}_bounds_ok({max}u64,{aad}u64)||aead_{alg}_bounds_ok({}u64,0u64)||aead_{alg}_bounds_ok(0u64,{}u64){{return 1i32;}}",max+1,aad+1).unwrap();
    }
    let last = usize::MAX - AEAD_BLOCK_LEN_GUARD_MARGIN;
    write!(
        s,
        "if !aead_block_len_ok({last}usize)||aead_block_len_ok({}usize){{return 2i32;}} 0i32}}",
        last + 1
    )
    .unwrap();
    run(&s);
}

const ALGS: [&str; 2] = ["aes256_gcm", "chacha20_poly1305"];
#[test]
fn audit() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    let mut s = String::new();
    for a in ALGS {
        writeln!(
            s,
            "import std.crypto.aead {{{a}_seal_enclave,{a}_open_enclave}};"
        )
        .unwrap();
    }
    s.push_str("fn main(sink root:RootCap)->i32{let d=cap_declassify(root);var k:[u8;32]@enclave=[0u8;32];var p:[u8;17]@enclave=[1u8;17];let n=[0u8;12];var c=[0u8;17];var t=[0u8;16];");
    for a in ALGS {
        writeln!(s,"if !{a}_seal_enclave(k[..],n[..],n[..],p[..],inout c[..],inout t[..],d)||!{a}_open_enclave(k[..],n[..],n[..],c[..],t[..],inout p[..],d){{return 1i32;}}").unwrap();
    }
    s.push_str("secure_zero(inout p[..]);secure_zero(inout k[..]);0i32}");
    dir.source(&s);
    let inspect = compile(
        &dir,
        &["inspect", "m.sx", "--json", "--max-stack-bytes=8192"],
        None,
    );
    assert!(
        !inspect.contains(":null,\"max_call_chain_bytes\":")
            && !inspect.contains("\"max_call_chain_bytes\":null")
    );
    eprintln!("host IR estimate main {}", function_stack(&inspect, "main"));
    for a in ALGS {
        for op in ["open", "seal"] {
            let name = format!("{a}_{op}_enclave");
            eprintln!(
                "host IR estimate {name} {}",
                function_stack(&inspect, &name)
            );
        }
    }
    for mode in MODES {
        let report = compile(
            &dir,
            &[
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--max-stack-bytes=8192",
                "--out",
                "out",
            ],
            None,
        );
        assert!(report.contains(r#""host_stack":[{"entry":"main""#));
        assert_eq!(stack(&report), function_stack(&inspect, "main"));
        assert!(
            Command::new(dir.0.join("out/m"))
                .status()
                .unwrap()
                .success()
        );
    }
    compile(
        &dir,
        &["build", "m.sx", "--dev", "--emit=obj,ir", "--out", "dev"],
        None,
    );
    compile(
        &dir,
        &[
            "build",
            "m.sx",
            "--release",
            "-g",
            "--emit=obj,llvm-ir",
            "--out",
            "release",
        ],
        None,
    );
    let ir = std::fs::read_to_string(dir.0.join("dev/m.sx.ir")).unwrap();
    let llvm = std::fs::read_to_string(dir.0.join("release/m.ll")).unwrap();

    let (host, dev) = disassemble(&dir, "dev/m.o");
    audit_code(&ir, &llvm, &dev, &inspect, host);
    if host == Arch::Arm64 {
        // Bare metal is release-only. Exercise x86 Cranelift on hosted ELF too.
        compile(
            &dir,
            &[
                "build",
                "m.sx",
                "--dev",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--emit=obj",
                "--out",
                "linux",
            ],
            None,
        );
        let (arch, dump) = disassemble(&dir, "linux/m.o");
        assert_eq!(arch, Arch::X86_64);
        audit_code(&ir, &llvm, &dump, &inspect, arch);
    }

    // Link the original entry point as well. Bare objects can reference
    // compiler-generated memory helpers supplied by the PVH runtime.
    let boot = compile(
        &dir,
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--target",
            "x86_64-unknown-none-elf",
            "--emit=exe",
            "--boot-format=pvh",
            "--max-stack-bytes=8192",
            "--out",
            "boot",
        ],
        None,
    );
    assert!(boot.contains(r#""error_count":0"#));
    assert!(dir.0.join("boot/m").metadata().unwrap().len() > 0);

    // Object emission drops an internal main. Export the same workload so
    // the stack verifier sees real frames and the optimizer retains the calls.
    dir.source(&s.replace(
        "fn main(sink root:RootCap)->i32{let d=cap_declassify(root);",
        r#"export "C" fn probe(let d:cap Declassify)->i32{"#,
    ));
    for out in ["host", "bare"] {
        let mut args = vec![
            "build",
            "m.sx",
            "--release",
            "-g",
            "--emit=obj,llvm-ir",
            "--max-stack-bytes=8192",
            "--out",
            out,
        ];
        if out == "bare" {
            args.extend(["--freestanding", "--target", "x86_64-unknown-none-elf"]);
            let report = compile(
                &dir,
                &[
                    "inspect",
                    "m.sx",
                    "--json",
                    "--target",
                    "x86_64-unknown-none-elf",
                ],
                None,
            );
            assert!(
                !report.contains("\"frame_bytes\":null")
                    && !report.contains("\"max_call_chain_bytes\":null")
            );
            eprintln!("bare IR estimate {}", function_stack(&report, "probe"));
        }
        let report = compile(&dir, &args, None);
        assert!(report.contains(r#""error_count":0"#));
        audit_release(&dir, out, if out == "bare" { Arch::X86_64 } else { host });
    }
}

#[test]
fn space_and_authority() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    for a in ALGS {
        for (op, params, args) in [
            (
                "open",
                "let c:Slice[u8]@host,let t:Slice[u8]@host,inout p:MutSlice[u8]@enclave",
                "c,t,inout p",
            ),
            (
                "seal",
                "let p:Slice[u8]@enclave,inout c:MutSlice[u8]@host,inout t:MutSlice[u8]@host",
                "p,inout c,inout t",
            ),
        ] {
            let f = format!("{a}_{op}_enclave");
            let check = |signature: &str, cap: bool, code: Option<&str>| {
                let (decl, arg) = if cap {
                    (",let d:cap Declassify", ",d")
                } else {
                    ("", "")
                };
                dir.source(&format!("import std.crypto.aead {{{f}}}; fn test(let k:Slice[u8]@enclave,let n:Slice[u8],{signature}{decl})->bool{{{f}(k,n,n,{args}{arg})}}"));
                compile(&dir, &["check", "m.sx"], code);
            };
            check(params, true, None);
            check(params, false, Some("E0502_MISSING_CAP"));
            if op == "open" {
                check(
                    &params.replace("@enclave", "@host"),
                    true,
                    Some("E0401_SPACE_MISMATCH"),
                );
            }
            for output in ["c", "t"] {
                let ty = if op == "seal" { "MutSlice" } else { "Slice" };
                let param = format!("{output}:{ty}[u8]");
                check(
                    &params.replace(&format!("{param}@host"), &format!("{param}@enclave")),
                    true,
                    Some(if op == "open" {
                        "E0412_SPACE_LEAK"
                    } else {
                        "E0401_SPACE_MISMATCH"
                    }),
                );
            }
        }
    }
}

#[test]
fn dma_rejections() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    let mut missing = Vec::new();
    for alg in ALGS {
        let code = "E0414_DMA_DIRECT_ACCESS";
        for (op, args, params) in [
            (
                "open",
                "c,t,inout p",
                "let c:Slice[u8],let t:Slice[u8],inout p:MutSlice[u8]@dma_shared",
            ),
            (
                "seal",
                "p,inout c,inout t",
                "let p:Slice[u8]@dma_shared,inout c:MutSlice[u8],inout t:MutSlice[u8]",
            ),
        ] {
            let f = format!("{alg}_{op}_enclave");
            let source = format!(
                "import std.crypto.aead {{{f}}}; fn test(let k:Slice[u8]@enclave,let n:Slice[u8],{params},let d:cap Declassify)->bool{{{f}(k,n,n,{args},d)}}"
            );
            dir.source(&source.replace("@dma_shared", "@enclave"));
            compile(&dir, &["check", "m.sx"], None);
            dir.source(&source);
            let msg = invoke(&dir, &["check", "m.sx"], false);
            if !msg.contains(&format!(r#""code":"{code}""#)) {
                missing.push(format!("{f} expected {code}, got {msg}"));
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

// The fixture uses OpenSSL 3 EVP only in the Python process.
const EVP: &str = r"
import ctypes as c
from ctypes.util import find_library
import sys
lib = c.CDLL('/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib' if sys.platform == 'darwin' else find_library('crypto'))
assert lib.OPENSSL_version_major() == 3
lib.EVP_CIPHER_CTX_new.restype = c.c_void_p
for alg in ('aes_256_gcm','chacha20_poly1305'):
    cipher = getattr(lib,'EVP_'+alg)
    cipher.restype = c.c_void_p
    for n in (0,1,15,16,17,32,63,64,65,1024):
        for aad in (b'',bytes(range(19))):
            key, nonce = bytes(range(32)), bytes(range(12))
            pt = bytes((17*i+3)%256 for i in range(n))
            ctx = c.c_void_p(lib.EVP_CIPHER_CTX_new())
            assert ctx.value
            buf, tag = c.create_string_buffer(n+16), c.create_string_buffer(16)
            size = c.c_int()
            assert lib.EVP_EncryptInit_ex(ctx,c.c_void_p(cipher()),None,key,nonce)==1
            assert lib.EVP_EncryptUpdate(ctx,None,c.byref(size),aad,len(aad))==1
            assert lib.EVP_EncryptUpdate(ctx,buf,c.byref(size),pt,n)==1 and size.value==n
            assert lib.EVP_EncryptFinal_ex(ctx,c.byref(buf,n),c.byref(size))==1 and size.value==0
            assert lib.EVP_CIPHER_CTX_ctrl(ctx,0x10,16,tag)==1
            lib.EVP_CIPHER_CTX_free(ctx)
            print(':'.join(x.hex() for x in (key,nonce,aad,pt,buf.raw[:n],tag.raw)))
";

fn array(hex: &str) -> String {
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| format!("{}u8", u8::from_str_radix(&hex[i..i + 2], 16).unwrap()))
        .collect::<Vec<_>>();
    if bytes.is_empty() {
        "[0u8;1]".into()
    } else {
        format!("[{}]", bytes.join(","))
    }
}
#[test]
fn vectors() {
    let out = Command::new("python3")
        .args(["-I", "-c", EVP])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let output = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<_> = output.lines().collect();
    assert_eq!(rows.len(), 40);
    for (a, group) in ALGS.into_iter().zip(rows.chunks_exact(20)) {
        let mut cases = group.to_vec();
        // GCM test cases 13 through 16, RFC 8439 section 2.8.2.
        if a == "aes256_gcm" {
            cases.extend([
                concat!(
                    "0000000000000000000000000000000000000000000000000000000000000000:",
                    "000000000000000000000000:",
                    ":",
                    ":",
                    ":",
                    "530f8afbc74536b9a963b4f1c4cb738b",
                ),
                concat!(
                    "0000000000000000000000000000000000000000000000000000000000000000:",
                    "000000000000000000000000:",
                    ":",
                    "00000000000000000000000000000000:",
                    "cea7403d4d606b6e074ec5d3baf39d18:",
                    "d0d1c8a799996bf0265b98b5d48ab919",
                ),
                concat!(
                    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308:",
                    "cafebabefacedbaddecaf888:",
                    ":",
                    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255:",
                    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad:",
                    "b094dac5d93471bdec1a502270e3cc6c",
                ),
                concat!(
                    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308:",
                    "cafebabefacedbaddecaf888:",
                    "feedfacedeadbeeffeedfacedeadbeefabaddad2:",
                    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39:",
                    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662:",
                    "76fc6ece0f4e1768cddf8853bb2d551b",
                ),
            ]);
        } else {
            cases.push(concat!(
                    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f:",
                    "070000004041424344454647:",
                    "50515253c0c1c2c3c4c5c6c7:",
                    "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e:",
                    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116:",
                    "1ae10b594f09e26a7e902ecbd0600691",
                ));
        }
        let mut s = format!(
            r"
 import std.crypto.aead {{{a}_open_enclave,{a}_seal_enclave}};
 import std.crypto.hash {{ct_eq,ct_eq_enclave}};
 fn verify(let k:Slice[u8]@enclave,let n:Slice[u8],let a:Slice[u8],let p:Slice[u8]@host,let c:Slice[u8],let t:Slice[u8],let d:cap Declassify)->bool{{
 let count=p.len;var dst=[90u8;1024];var tag=[90u8;16];var secret:[u8;1024]@enclave=[165u8;1024];
 if !{a}_seal_enclave(k,n,a,p,inout dst[..count],inout tag[..],d)||!ct_eq(dst[..count],c)||!ct_eq(tag[..],t){{return false;}}
 if !{a}_open_enclave(k,n,a,c,t,inout secret[..count],d)||!ct_eq_enclave(secret[..count],p,d){{return false;}}
 secure_zero(inout dst[..]);secure_zero(inout tag[..]);
 let ok={a}_seal_enclave(k,n,a,secret[..count],inout dst[..count],inout tag[..],d);
 secure_zero(inout secret[..]);
 ok && ct_eq(dst[..count],c) && ct_eq(tag[..],t)
 }}
 "
        );
        let mut main = String::from("fn main(sink root:RootCap)->i32{let d=cap_declassify(root);");
        for (i, row) in cases.into_iter().enumerate() {
            let fields: [&str; 6] = row.split(':').collect::<Vec<_>>().try_into().unwrap();
            let len = fields[3].len() / 2;
            let alen = fields[2].len() / 2;
            let [key, nonce, aad, plain, cipher, tag] = fields.map(array);
            writeln!(s,"fn v{i}(let d:cap Declassify)->bool{{var k:[u8;32]@enclave={key};let n={nonce};let a={aad};let p={plain};let c={cipher};let t={tag};let ok=verify(k[..],n[..],a[..{alen}],p[..{len}],c[..{len}],t[..],d);secure_zero(inout k[..]);ok}}").unwrap();
            writeln!(main, "if !v{i}(d){{return {}i32;}}", i + 1).unwrap();
        }
        run(&format!("{s}{main}0i32}}"));
    }
}

#[test]
fn failures_wipe_entire_outputs() {
    for a in ALGS {
        run(&format!(
            r"
 import std.crypto.aead {{{a}_open_enclave,{a}_seal_enclave}};
 import std.crypto.hash {{ct_is_zero_enclave}};
 fn main(sink root:RootCap)->i32{{
 let d=cap_declassify(root);
 for j in 0..13{{
 var k:[u8;33]@enclave=[42u8;33];var iv=[2u8;13];var aad=[3u8;19];
 var p:[u8;66]@enclave=[165u8;66];var c=[90u8;65];var t=[90u8;17];
 var kl=32usize;var nl=12usize;var tl=16usize;var pl=65usize;
 if j<5usize{{
 if !{a}_seal_enclave(k[..32],iv[..12],aad[..],p[..65],inout c[..],inout t[..16],d){{return 1i32;}}
 if j==0usize{{t[15]=t[15]^1u8;}}
 if j==1usize{{c[64]=c[64]^1u8;}}
 if j==2usize{{aad[18]=aad[18]^1u8;}}
 if j==3usize{{iv[11]=iv[11]^1u8;}}
 if j==4usize{{k[31]=k[31]^1u8;}}
 }}else{{
 if j==5usize{{kl=31usize;}}
 if j==6usize{{kl=33usize;}}
 if j==7usize{{nl=11usize;}}
 if j==8usize{{nl=13usize;}}
 if j==9usize{{tl=15usize;}}
 if j==10usize{{tl=17usize;}}
 if j==11usize{{pl=64usize;}}
 if j==12usize{{pl=66usize;}}
 if {a}_seal_enclave(k[..kl],iv[..nl],aad[..],p[..pl],inout c[..],inout t[..tl],d){{return 2i32;}}
 for i in 0..65{{if c[i]!=0u8{{return 3i32;}}}}
 for i in 0..tl{{if t[i]!=0u8{{return 4i32;}}}}
 }}
 for i in 0..66{{p[i]=165u8;}}
 if {a}_open_enclave(k[..kl],iv[..nl],aad[..],c[..],t[..tl],inout p[..pl],d){{return 5i32;}}
 if !ct_is_zero_enclave(p[..pl],d){{return 6i32;}}
 secure_zero(inout k[..]);secure_zero(inout p[..]);
 }}
 0i32}}"
        ));
    }
}

fn stack(json: &str) -> usize {
    let n = json
        .split_once("\"max_call_chain_bytes\":")
        .unwrap()
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=8192).contains(&n));
    n
}
fn function_stack(json: &str, name: &str) -> usize {
    let f = json
        .split_once(&format!(r#""name":"{name}","module":"#))
        .unwrap()
        .1
        .split_once("\"frame_bytes\":")
        .unwrap()
        .1;
    assert!(!f.starts_with("null"));
    stack(f)
}
fn symbol<'a>(text: &'a str, marker: &str, end: &str) -> &'a str {
    text.split_once(marker)
        .unwrap_or_else(|| panic!("missing {marker}"))
        .1
        .split(end)
        .next()
        .unwrap()
}
fn audit_code(ir: &str, ll: &str, dump: &str, inspect: &str, arch: Arch) {
    // Debug linkage names identify the numbered functions. Cranelift reserves
    // the first three local IDs for the constant-time runtime.
    let names: Vec<_> = ll
        .lines()
        .filter(|l| {
            l.contains("!DISubprogram(")
                && l.contains("linkageName: \"sx.")
                && !l.contains("sx.dma")
        })
        .map(|l| l.split('"').nth(1).unwrap())
        .collect();
    for name in [
        "aes256_gcm_open_enclave",
        "aes256_gcm_seal_enclave",
        "chacha20_poly1305_open_enclave",
        "chacha20_poly1305_seal_enclave",
        "gcrypt_to_enclave",
        "gcrypt_from_enclave",
        "ccrypt_to_enclave",
        "ccrypt_from_enclave",
        "ct_eq_enclave",
        "gtag",
        "ctag",
        "aes",
        "chacha",
        "poly",
        "gmul",
    ] {
        assert!(names.contains(&name), "missing {name}");
    }
    assert_eq!(names.len(), ir.matches("InternalFast fn ").count());
    for (id, &name) in names.iter().enumerate() {
        assert!(ll.contains(&format!(
            "!DISubprogram(name: \"{name}\", linkageName: \"sx.{id}\""
        )));
        function_stack(inspect, name);
        let typed = symbol(ir, &format!("InternalFast fn sx.{id}("), "InternalFast fn ");
        let def = ll
            .lines()
            .find(|l| l.starts_with("define ") && l.contains(&format!("@sx.{id}(")))
            .unwrap();
        let body = symbol(ll, def, "\n}");
        let asm = asm_body(dump, &format!(".Lfn{:x}", id + 3));
        assert!(arch.has_return(asm) && body.contains("  ret "), "{name}");
        if name == "main" {
            continue;
        }
        audit_bounds(name, typed, &names);
        audit_flow(name, typed, body, asm, arch);
        let locals = typed
            .lines()
            .filter(|l| l.contains("alloca ") && l.ends_with("@enclave"))
            .count();
        audit_paths(name, body, None, &names, locals);
        audit_paths(name, asm, Some(arch), &names, locals);
    }
    let eq = symbol(ll, "define internal i8 @__silex_ct_eq_bytes(", "\n}");
    assert_eq!(eq.matches("br i1").count(), 2);
    for op in [
        "br i1 %same,",
        "br i1 %done,",
        "xor i8 %l, %r",
        "or i64 %acc, %wide",
    ] {
        assert!(eq.contains(op));
    }

    let cmp = asm_body(dump, "__silex_ct_eq_bytes");
    let expected = match arch {
        Arch::Arm64 => ["b.ne", "b.lo", "eor", "orr"],
        Arch::X86_64 => ["jne", "jb", "xorl", "orq"],
    };
    assert!(arch.has_return(cmp));
    assert_eq!(arch.branches(cmp), 2);
    for op in expected {
        assert!(cmp.contains(&format!("\t{op}\t")), "{op}");
    }
}

fn audit_flow(name: &str, ir: &str, ll: &str, asm: &str, arch: Arch) {
    audit_guards(ir);
    let dynamic = ir.matches("SecureZero {").count();
    let fixed = ir.matches("VolatileZeroize {").count();
    // Dynamic wipes have a constant-size and a byte-at-a-time path. The
    // final i1 argument on llvm.memset is the volatile flag.
    assert_eq!(
        ll.lines()
            .filter(|l| l.contains("@llvm.memset.")
                && l.contains(", i8 0,")
                && l.contains("i1 true)"))
            .count(),
        2 * dynamic + fixed,
        "{name}"
    );
    assert_eq!(
        asm.matches(match arch {
            Arch::Arm64 => "\tstlrb\t",
            Arch::X86_64 => "\tmfence",
        })
        .count(),
        dynamic + fixed,
        "{name}"
    );
    let guards = ir.matches("Some(Branch(").count() + ir.matches("TrapIf {").count();
    assert_eq!(ll.matches("br i1 ").count(), guards + 3 * dynamic, "{name}");
    // Each descending wipe loop has an empty guard and a termination test.
    // schedule also checks the two public divisors.
    assert_eq!(
        arch.branches(asm),
        guards
            + 2 * (fixed + dynamic)
            + if arch == Arch::Arm64 && name == "schedule" {
                2
            } else {
                0
            },
        "{name}"
    );
    let seal = name.ends_with("_seal_enclave");
    let open = name.ends_with("_open_enclave");
    let from = name.ends_with("_from_enclave");
    let stream = from || name.ends_with("_to_enclave");
    let releases = if seal {
        3
    } else if open {
        2
    } else {
        usize::from(from || name == "ct_eq_enclave")
    };
    assert_eq!(ir.matches("DeclassifyBarrier").count(), releases, "{name}");
    assert_eq!(
        ll.matches("call i8 asm sideeffect \"\", \"=r,0,~{memory}\"")
            .count(),
        releases,
        "{name}"
    );
    if open || seal || stream {
        audit_outputs(name, ir, ll, asm, arch);
    }
}

// Check the byte-producing instruction and its consumer, including the
// no-op barrier that disappears during Cranelift instruction selection.
fn audit_outputs(name: &str, ir: &str, ll: &str, asm: &str, arch: Arch) {
    let open = name.ends_with("_open_enclave");
    let seal = name.ends_with("_seal_enclave");
    let stream = !open && !seal;
    let local = if stream {
        usize::from(name.starts_with('c'))
    } else if name.starts_with("aes") {
        2
    } else {
        1
    };
    let stores: Vec<_> = ir
        .lines()
        .filter(|l| l.contains("Store(") && l.contains(":i8@"))
        .collect();
    assert_eq!(stores.len(), local + 1, "{name}");
    for store in &stores[..local] {
        let v = symbol(store, "Store(", ",");
        assert!(ir.contains(&format!("{v} =  Const(0)")), "{store}");
    }
    let store = stores[local];
    let dest = if name.ends_with("_to_enclave") {
        "@enclave"
    } else {
        "@host"
    };
    assert!(store.contains(&format!(":i64{dest}, 0)")));
    let value = symbol(store, "Store(", ":");
    assert_eq!(ll.matches("store i8 ").count(), local + 1);
    assert!(ll.contains(&format!("store i8 {value},")));
    let def = |v: &str| {
        ll.lines()
            .find(|l| l.trim_start().starts_with(&format!("{v} = ")))
            .unwrap()
    };
    let producer = if seal || name.ends_with("_from_enclave") {
        let barrier = def(value);
        assert!(barrier.contains("call i8 asm sideeffect"));
        def(symbol(barrier, "(i8 ", ")"))
    } else {
        def(value)
    };
    let output = if stream {
        "xor i8 "
    } else if seal {
        "load i8,"
    } else {
        "call fastcc zeroext i8 "
    };
    assert!(producer.contains(output), "{name} {producer}");
    if stream {
        for operand in producer
            .split_once("xor i8 ")
            .unwrap()
            .1
            .split(", ")
            .take(2)
        {
            assert!(def(operand).contains("load i8,"));
        }
    }
    let ops: Vec<_> = asm
        .lines()
        .filter_map(|l| l.split_once('\t').map(|(_, x)| x))
        .collect();
    if arch == Arch::X86_64 {
        audit_x86_outputs(&ops, local, stream, seal);
        return;
    }
    let bytes: Vec<_> = ops.iter().filter(|x| x.starts_with("strb\t")).collect();
    assert_eq!(bytes.len(), local + 1);
    let reg = |op: &str| {
        op.split_whitespace()
            .nth(1)
            .unwrap()
            .trim_end_matches(',')
            .to_owned()
    };
    for st in &bytes[..local] {
        assert!(asm.contains(&format!("mov\t{}, #0x0", reg(st))));
    }
    let last = ops.iter().rposition(|x| x.starts_with("strb\t")).unwrap();
    let loads: Vec<_> = ops.iter().filter(|x| x.starts_with("ldrb\t")).collect();
    if stream {
        assert_eq!(loads.len(), 2);
        assert_eq!(
            ops[last - 1],
            format!(
                "eor\t{}, {}, {}",
                reg(ops[last]),
                reg(loads[0]),
                reg(loads[1])
            )
        );
    } else if seal {
        assert_eq!(loads, [&ops[last - 1]]);
        assert_eq!(reg(ops[last]), reg(ops[last - 1]));
    } else {
        // Only the Boolean result is spilled and reloaded.
        assert_eq!(reg(ops[last]), "w0");
        assert_eq!(loads.len(), 1);
        assert_eq!(
            loads[0].split_once('[').unwrap().1,
            ops[last].split_once('[').unwrap().1
        );
    }
}

// Check every conditional on a protected value. Silex inserts bounds checks
// on the already matched slice lengths and shift-width checks on constants.
fn audit_guards(ir: &str) {
    let lines: Vec<_> = ir.lines().map(str::trim).collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("TrapIf {") {
            assert!(symbol(line, "cond: ", ",").ends_with("@host"), "{line}");
        }
        if !line.starts_with("Some(Branch(")
            || !line.split_once(',').unwrap().0.contains("@enclave")
        {
            continue;
        }
        let cmp = lines[i - 1];
        let lhs = symbol(line, "Branch(", ",");
        assert!(cmp.starts_with(lhs));
        if cmp.contains("Compare(\"uge\"") {
            let (_, args) = cmp.split_once("uge\", ").unwrap();
            let (index, bound) = args.trim_end_matches(')').split_once(", ").unwrap();
            assert!(index.ends_with("@host"));
            let def = lines
                .iter()
                .find(|l| l.starts_with(&format!("{bound} =")))
                .unwrap();
            assert!(
                def.contains("Const(")
                    || (def.ends_with(", 8)")
                        && lines[i - 2]
                            .contains(&format!("BoundsCheck {{ index: {index}, len: {bound},"))),
                "{def}"
            );
        } else {
            // Widening a byte masked with 255 after truncation is lossless.
            assert!(
                cmp.contains("Compare(\"ne\"")
                    && lines[i - 2].contains("Cast(\"zext\"")
                    && lines[i - 3].contains("Cast(\"trunc\"")
                    && lines[i - 4].contains("Binary(\"and\"")
                    && lines[i - 5].contains("Const(255)")
            );
        }
    }
}

// Follow both edges of each branch. Collapse the zero-length guard and
// the wipe loop into a single event. Count each site once per path so
// that loops reach a fixed point. Track authentication and decryption
// separately to distinguish the two exits that return the tag verdict.
fn audit_paths(name: &str, code: &str, arch: Option<Arch>, names: &[&str], locals: usize) {
    use std::collections::{HashMap, HashSet};
    let mut labels = HashMap::new();
    let mut ops = Vec::new();
    for line in code.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(arch) = arch {
            let (addr, inst) = line.split_once(':').unwrap();
            if arch.relocation(inst.trim()) {
                *ops.last_mut().unwrap() = inst.trim();
            } else {
                labels.insert(addr, ops.len());
                ops.push(inst.split_once('\t').unwrap().1);
            }
        } else if let Some(label) = line.strip_suffix(':') {
            labels.insert(label, ops.len());
        } else {
            ops.push(line);
        }
    }
    let mut wipes = HashMap::new();
    for (i, op) in ops.iter().enumerate() {
        let site = if arch == Some(Arch::Arm64) && op.starts_with("stlrb\t") {
            let guard = ops[..i]
                .iter()
                .rposition(|l| !l.starts_with("mov\t"))
                .unwrap();
            assert!(
                ops[guard].starts_with("cbnz") || ops[guard].starts_with("b.eq"),
                "{name} {}",
                ops[guard]
            );
            let reg = op.split_whitespace().nth(1).unwrap();
            assert!(
                ops[..i]
                    .iter()
                    .any(|l| l.starts_with(&format!("mov\t{reg} #0x0"))),
                "{op}"
            );
            guard
        } else if arch == Some(Arch::X86_64) && op.starts_with("mfence") {
            let store = ops[i - 1].strip_prefix("movb\t").unwrap();
            let reg = x86_reg(store.split_once(',').unwrap().0);
            assert!(
                ops[..i - 1]
                    .iter()
                    .any(|l| l == &format!("xorl\t{reg}, {reg}")),
                "{name} {store}"
            );
            let guard = ops[..i - 1]
                .iter()
                .rposition(|op| Arch::X86_64.conditional(mnemonic(op)))
                .unwrap();
            assert!(
                matches!(mnemonic(ops[guard]), "je" | "jne") && i - guard <= 6,
                "{name} {}",
                ops[guard]
            );
            guard
        } else if op.starts_with("br i1") && op.contains("empty,")
            || op.contains("@llvm.memset.") && op.contains("ptr align 1") && op.contains("i1 true)")
        {
            i
        } else {
            continue;
        };
        wipes.insert(site, 1u64 << wipes.len());
    }
    let stream = name.contains("crypt_");
    let mut todo = vec![(0usize, 0u64, false, false, false)];
    let mut seen = HashSet::new();
    let mut exits = HashSet::new();
    while let Some((i, mut mask, mut compared, mut crypt, mut dirty)) = todo.pop() {
        if !seen.insert((i, mask, compared, crypt, dirty)) {
            continue;
        }
        let op = ops[i];
        if let Some(bit) = wipes.get(&i) {
            mask |= bit;
            dirty = false;
        }
        if op.starts_with("ret") {
            assert!(!dirty, "{name} unwiped block");
            exits.insert((mask.count_ones() as usize, compared, crypt));
            continue;
        }
        if op.starts_with("brk")
            || op.starts_with("udf")
            || op.starts_with("ud2")
            || op == "unreachable"
            || op.starts_with("unreachable,")
        {
            continue;
        }
        let callee = if let Some((_, id)) = op
            .split_once(".Lfn")
            .filter(|_| arch.is_some_and(|a| a.relocation(op)))
        {
            Some(usize::from_str_radix(id.split(['-', '+']).next().unwrap(), 16).unwrap() - 3)
        } else if let Some((_, id)) = op.split_once("@sx.").filter(|_| op.contains("call ")) {
            Some(id.split_once('(').unwrap().0.parse().unwrap())
        } else {
            None
        };
        if let Some(id) = callee {
            let f = names[id];
            if stream && matches!(f, "aes" | "chacha") {
                assert!(!dirty, "{name} reused an unwiped block");
                dirty = true;
                crypt = true;
            }
            compared |= f == "ct_eq_enclave";
            if f.ends_with("_to_enclave") {
                assert!(compared, "{name}");
                crypt = true;
            }
            if f.ends_with("_from_enclave") {
                crypt = true;
            }
        }
        let mut push = |j| todo.push((j, mask, compared, crypt, dirty));
        let mnemonic = op.split_whitespace().next().unwrap();
        if arch.is_none() && mnemonic == "br" {
            for target in op.split("label %").skip(1) {
                push(labels[target.split(',').next().unwrap()]);
                if wipes.contains_key(&i) {
                    break;
                }
            }
        } else if arch.is_some_and(|a| a.conditional(mnemonic) || a.jump(mnemonic)) {
            let addr = op.split_whitespace().nth(1).unwrap();
            let addr = if addr.ends_with(',') {
                op.split_whitespace()
                    .skip(2)
                    .find(|s| !s.ends_with(','))
                    .unwrap()
            } else {
                addr
            };
            let addr = addr.trim_start_matches("0x");
            push(labels[addr]);
            if arch.unwrap().conditional(mnemonic) && !wipes.contains_key(&i) {
                push(i + 1);
            }
        } else {
            push(i + 1);
        }
    }
    assert!(!exits.is_empty(), "{name}");
    let temps = 1 + usize::from(name.starts_with("aes256"));
    if name.ends_with("_open_enclave") {
        assert_eq!(
            exits,
            HashSet::from([
                (locals + 1, false, false),
                (locals + temps + 1, true, false),
                (locals + temps, true, true)
            ]),
            "{name}"
        );
    } else if name.ends_with("_seal_enclave") {
        assert_eq!(
            exits,
            HashSet::from([(locals + 2, false, false), (locals + temps, false, true)]),
            "{name}"
        );
    } else if stream {
        assert_eq!(
            exits,
            HashSet::from([(locals, false, false), (locals + 1, false, true)]),
            "{name}"
        );
    } else {
        assert!(
            exits.iter().all(|(n, _, _)| *n >= locals),
            "{name} {locals} {exits:?}"
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arch {
    Arm64,
    X86_64,
}

fn mnemonic(op: &str) -> &str {
    op.split_whitespace().next().unwrap()
}

impl Arch {
    fn conditional(self, op: &str) -> bool {
        match self {
            Self::Arm64 => op.starts_with("b.") || matches!(op, "cbz" | "cbnz" | "tbz" | "tbnz"),
            Self::X86_64 => op.starts_with('j') && !self.jump(op) || op.starts_with("loop"),
        }
    }
    fn jump(self, op: &str) -> bool {
        match self {
            Self::Arm64 => op == "b",
            Self::X86_64 => matches!(op, "jmp" | "jmpq"),
        }
    }
    fn relocation(self, op: &str) -> bool {
        match self {
            Self::Arm64 => op.starts_with("ARM64_RELOC_") || op.starts_with("R_AARCH64_"),
            Self::X86_64 => op.starts_with("R_X86_64_") || op.starts_with("X86_64_RELOC_"),
        }
    }
    fn branches(self, asm: &str) -> usize {
        instructions(asm)
            .filter(|op| self.conditional(mnemonic(op)))
            .count()
    }
    fn has_return(self, asm: &str) -> bool {
        instructions(asm).any(|op| match self {
            Self::Arm64 => mnemonic(op) == "ret",
            Self::X86_64 => matches!(mnemonic(op), "ret" | "retq"),
        })
    }
}

fn instructions(asm: &str) -> impl Iterator<Item = &str> {
    asm.lines()
        .filter_map(|l| l.split_once(':').map(|(_, op)| op.trim()))
}
fn asm_body<'a>(dump: &'a str, name: &str) -> &'a str {
    dump.split_once(&format!("<{name}>:"))
        .or_else(|| dump.split_once(&format!("<_{name}>:")))
        .unwrap_or_else(|| panic!("missing {name}"))
        .1
        .split("\n\n")
        .next()
        .unwrap()
}

fn disassemble(dir: &wasi::Temp, path: &str) -> (Arch, String) {
    let bytes = std::fs::read(dir.0.join(path)).unwrap();
    let arch = if bytes.starts_with(b"\x7fELF") {
        match bytes[18] {
            62 => Arch::X86_64,
            183 => Arch::Arm64,
            _ => panic!("unknown ELF architecture"),
        }
    } else {
        assert!(bytes.starts_with(b"\xcf\xfa\xed\xfe"));
        match bytes[4] {
            12 => Arch::Arm64,
            7 => Arch::X86_64,
            _ => panic!("unknown Mach-O architecture"),
        }
    };
    for tool in ["llvm-objdump", "llvm-objdump-18", "objdump"] {
        let mut cmd = Command::new(tool);
        cmd.current_dir(&dir.0).args(["-dr", "--no-show-raw-insn"]);
        let gnu = tool == "objdump" && cfg!(target_os = "linux");
        if gnu && arch == Arch::X86_64 {
            cmd.args(["-M", "suffix"]);
        }
        let Ok(o) = cmd.arg(path).output() else {
            continue;
        };
        let text = String::from_utf8(o.stdout).unwrap();
        if !o.status.success() || !text.contains(">:") {
            continue;
        }
        // GNU and LLVM use different whitespace, hex prefixes and operand spacing.
        let mut dump = String::new();
        for line in text.lines() {
            if line.trim() == "..." {
                continue;
            }
            if let Some((addr, inst)) = line.trim().split_once(':')
                && !addr.is_empty()
                && addr.bytes().all(|c| c.is_ascii_hexdigit())
            {
                let mut fields = inst.split_whitespace();
                let op = fields.next().unwrap().trim_end_matches(".s");
                let mut args = fields.collect::<Vec<_>>().join(" ");
                if arch == Arch::X86_64 {
                    args = args
                        .replace(",%", ", %")
                        .replace(",(", ", (")
                        .replace("$0,", "$0x0,");
                }
                writeln!(dump, "{addr}:\t{op}\t{args}").unwrap();
            } else {
                writeln!(dump, "{line}").unwrap();
            }
        }
        return (arch, dump);
    }
    panic!("need objdump for {path}")
}

// Map byte and quad registers to the 32-bit alias used by Cranelift XORs.
fn x86_reg(reg: &str) -> String {
    let r = reg.trim_start_matches('%');
    if r.starts_with('r') && r.as_bytes()[1].is_ascii_digit() {
        return format!("%{}d", r.trim_end_matches(['b', 'd']));
    }
    let base = match r {
        "al" => "ax",
        "bl" => "bx",
        "cl" => "cx",
        "dl" => "dx",
        "sil" => "si",
        "dil" => "di",
        "bpl" => "bp",
        "spl" => "sp",
        _ => r.trim_start_matches(['r', 'e']),
    };
    format!("%e{base}")
}

fn audit_x86_outputs(ops: &[&str], local: usize, stream: bool, seal: bool) {
    let stores: Vec<_> = ops
        .iter()
        .enumerate()
        .filter(|(i, op)| op.starts_with("movb\t") && !ops[i + 1].starts_with("mfence"))
        .collect();
    assert_eq!(stores.len(), local + 1, "{stores:?}");
    for (_, op) in &stores[..local] {
        assert!(op.starts_with("movb\t$0x0,"));
    }
    let (last, store) = stores[local];
    let (src, dst) = store.split_once('\t').unwrap().1.split_once(", ").unwrap();
    let loads: Vec<_> = ops
        .iter()
        .copied()
        .filter(|op| op.starts_with("movzb") && op.contains('('))
        .collect();
    let loaded_reg = |op: &str| x86_reg(op.rsplit_once(", ").unwrap().1);
    if stream {
        assert_eq!(loads.len(), 2);
        assert_eq!(
            ops[last - 1],
            format!("xorl\t{}, {}", loaded_reg(loads[1]), loaded_reg(loads[0]))
        );
        assert_eq!(x86_reg(src), loaded_reg(loads[0]));
    } else if seal {
        assert_eq!(loads, [ops[last - 1]]);
        assert_eq!(x86_reg(src), loaded_reg(loads[0]));
    } else {
        assert_eq!(src, "%al");
        assert_eq!(loads.len(), 1);
        assert_eq!(
            loads[0]
                .split_once('\t')
                .unwrap()
                .1
                .rsplit_once(", ")
                .unwrap()
                .0,
            dst
        );
    }
}

fn audit_bounds(name: &str, ir: &str, names: &[&str]) {
    if !name.ends_with("_open_enclave") && !name.ends_with("_seal_enclave") {
        return;
    }
    let bounds = if name.starts_with("aes") {
        "aead_gcm_bounds_ok"
    } else {
        "aead_chacha_bounds_ok"
    };
    let call = |line: &str| {
        line.split_once("Call(")
            .map(|(_, args)| names[args.split_once(',').unwrap().0.parse::<usize>().unwrap()])
    };
    let blocks: Vec<_> = ir.split("\nbb").skip(1).collect();
    let checks: Vec<_> = ir
        .lines()
        .filter_map(call)
        .filter(|&f| f == bounds || f == "aead_block_len_ok")
        .collect();
    assert_eq!(checks.len(), 3, "{name}");
    assert_eq!(checks.iter().filter(|&&f| f == bounds).count(), 1, "{name}");

    // Block numbers are not execution order. Track the Boolean forwarded
    // on short-circuit edges, so a failed length check cannot reach crypto.
    let mut todo = vec![(0usize, None, 0, 0)];
    let mut seen = std::collections::HashSet::new();
    let mut reached = false;
    while let Some((id, known, mut limits, mut lengths)) = todo.pop() {
        if !seen.insert((id, known, limits, lengths)) {
            continue;
        }
        let block = blocks[id];
        assert!(block.starts_with(&format!("{id}(")));
        let param = symbol(block, "[", "]");
        for f in block.lines().filter_map(call) {
            match f {
                f if f == bounds => limits += 1,
                "aead_block_len_ok" => lengths += 1,
                "schedule"
                | "gtag"
                | "ctag"
                | "gcrypt_to_enclave"
                | "gcrypt_from_enclave"
                | "ccrypt_to_enclave"
                | "ccrypt_from_enclave" => {
                    assert_eq!((limits, lengths), (1, 2), "{name} before {f}");
                    reached = true;
                }
                _ => (),
            }
            assert!(limits <= 1 && lengths <= 2, "{name}");
        }
        let end = block.lines().last().unwrap().trim();
        if end.starts_with("Some(Jump(") {
            todo.push((
                symbol(end, "Jump((", ",").parse().unwrap(),
                None,
                limits,
                lengths,
            ));
        } else if end.starts_with("Some(Branch(") {
            let cond = symbol(end, "Branch(", ",");
            for (edge, arg) in end.split(", (").skip(1).enumerate() {
                let taken = edge == 0;
                if cond == param && known.is_some_and(|v| v != taken) {
                    continue;
                }
                let target = arg.split_once(',').unwrap().0.parse().unwrap();
                todo.push((
                    target,
                    (symbol(arg, "[", "]") == cond).then_some(taken),
                    limits,
                    lengths,
                ));
            }
        }
    }
    assert!(reached, "{name}");
}

// The compiler checks every defined function's .stack_sizes record and
// the full call chain. Decode the ELF64 records to report actual frame sizes
// separately from the conservative budget (which also includes IR estimates).
fn report_frames(dir: &wasi::Temp) {
    let out = ["llvm-objdump", "objdump"]
        .into_iter()
        .find_map(|tool| {
            Command::new(tool)
                .current_dir(&dir.0)
                .args(["-s", "-j", ".stack_sizes", "bare/m.o"])
                .output()
                .ok()
                .filter(|o| o.status.success() && !o.stdout.is_empty())
        })
        .expect("need ELF stack section");
    let dump = String::from_utf8(out.stdout).unwrap();
    let mut frames = Vec::new();
    for section in dump.split("Contents of section .stack_sizes:").skip(1) {
        let mut bytes = Vec::new();
        for line in section.lines().filter(|l| !l.trim().is_empty()) {
            let (_, row) = line.trim().split_once(' ').unwrap();
            let hex = row
                .trim_start()
                .split("  ")
                .next()
                .unwrap()
                .replace(' ', "");
            for i in (0..hex.len()).step_by(2) {
                bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
            }
        }
        let mut data = bytes.as_slice();
        while !data.is_empty() {
            data = &data[8..]; // relocated function address
            let mut size = 0usize;
            let mut shift = 0;
            loop {
                let byte = data[0];
                data = &data[1..];
                size |= usize::from(byte & 127) << shift;
                if byte < 128 {
                    break;
                }
                shift += 7;
            }
            assert!(size <= 8192);
            frames.push(size);
        }
    }
    assert!(frames.len() >= 2 && frames.iter().any(|&n| n > 0));
    eprintln!(
        "x86_64-unknown-none-elf: {} measured frames, largest {} bytes",
        frames.len(),
        frames.iter().max().unwrap()
    );
}

fn audit_release(dir: &wasi::Temp, out: &str, expected: Arch) {
    let (arch, dump) = disassemble(dir, &format!("{out}/m.o"));
    assert_eq!(arch, expected);
    assert!(arch.has_return(asm_body(&dump, "probe")));
    if out == "bare" {
        assert!(dump.contains("elf64-x86-64"));
        report_frames(dir);
    }
    let eq = asm_body(&dump, "__silex_ct_eq_bytes");
    assert!(arch.has_return(eq));
    assert!(!eq.contains("memcmp") && !eq.contains("bcmp"));
    let ops: Vec<_> = instructions(eq).collect();
    // Only pointer-width length/counter checks may branch in constant-time compare.
    let mut eq_branches = 0usize;
    for (i, &op) in ops.iter().enumerate() {
        let m = mnemonic(op);
        if arch.conditional(m) {
            eq_branches += 1;
            assert!(
                valid_length_branch(arch, &ops, i),
                "__silex_ct_eq_bytes unexpected branch at {op}"
            );
        }
    }
    assert!(
        (2..=4).contains(&eq_branches),
        "__silex_ct_eq_bytes unexpected branch count: {eq_branches}"
    );
    match arch {
        Arch::Arm64 => {
            assert!(eq.contains("\teor\t") && eq.contains("\torr\t"));
        }
        Arch::X86_64 => {
            assert!(eq.contains("\txorb\t(") && eq.contains("\torq\t"));
        }
    }

    // Each private stream has a single caller and can disappear through
    // inlining. Keep addressable copies at -O3 without changing any body
    // or disabling inlining in the actual caller.
    let mut ll = std::fs::read_to_string(dir.0.join(out).join("m.ll")).unwrap();
    let streams = [
        "gcrypt_to_enclave",
        "gcrypt_from_enclave",
        "ccrypt_to_enclave",
        "ccrypt_from_enclave",
    ];
    let ids = streams.map(|name| {
        symbol(
            &ll,
            &format!("!DISubprogram(name: \"{name}\", linkageName: \""),
            "\"",
        )
        .to_owned()
    });
    for (name, id) in streams.iter().zip(&ids) {
        if dump.contains(&format!("<{id}>:")) || dump.contains(&format!("<_{id}>:")) {
            audit_stream(arch, name, asm_body(&dump, id));
        }
    }
    let refs = ids.each_ref().map(|id| format!("ptr @{id}")).join(", ");
    writeln!(
        ll,
        "@llvm.compiler.used = appending global [4 x ptr] [{refs}], section \"llvm.metadata\""
    )
    .unwrap();
    std::fs::write(dir.0.join(out).join("streams.ll"), ll).unwrap();
    // On macOS with Apple clang, also test `-Xclang -fno-split-cold-code` so the
    // inline trap-block layout emitted by upstream Linux clang 18 is verified live.
    let apple_clang = cfg!(target_os = "macos")
        && Command::new("clang")
            .arg("--version")
            .output()
            .ok()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("Apple clang"));
    let variants: &[(&str, &[&str])] = if apple_clang {
        &[
            ("streams.o", &[]),
            ("streams_nocold.o", &["-Xclang", "-fno-split-cold-code"]),
        ]
    } else {
        &[("streams.o", &[])]
    };
    for (obj, extra_flags) in variants {
        let mut clang = Command::new("clang");
        clang
            .current_dir(dir.0.join(out))
            .env("TMPDIR", &dir.0)
            .args([
                "-O3",
                "-ffp-contract=off",
                "-c",
                "streams.ll",
                "-o",
                obj,
            ]);
        clang.args(*extra_flags);
        if out == "bare" {
            clang.args(["-target", "x86_64-unknown-none-elf", "-ffreestanding"]);
        } else {
            clang.arg("-fPIC");
        }
        let o = clang.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let (target, retained) = disassemble(dir, &format!("{out}/{obj}"));
        assert_eq!(target, arch);
        for (name, id) in streams.iter().zip(&ids) {
            audit_stream(arch, name, asm_body(&retained, id));
        }
    }
}

fn last_flag_setter<'a>(arch: Arch, ops: &[&'a str], branch_idx: usize) -> Option<&'a str> {
    for &op in ops[..branch_idx].iter().rev() {
        let m = mnemonic(op);
        if arch.conditional(m)
            || arch.jump(m)
            || matches!(m, "bl" | "call" | "callq" | "ret" | "retq" | "ud2" | "brk" | "udf")
        {
            return None;
        }
        let sets_flags = match arch {
            Arch::Arm64 => matches!(
                m,
                "cmp" | "cmn" | "tst" | "adds" | "subs" | "ands" | "bics" | "ccmp" | "ccmn"
            ),
            Arch::X86_64 => matches!(
                m,
                "cmpb"
                    | "cmpw"
                    | "cmpl"
                    | "cmpq"
                    | "testb"
                    | "testw"
                    | "testl"
                    | "testq"
                    | "addb"
                    | "addw"
                    | "addl"
                    | "addq"
                    | "subb"
                    | "subw"
                    | "subl"
                    | "subq"
                    | "incb"
                    | "incw"
                    | "incl"
                    | "incq"
                    | "decb"
                    | "decw"
                    | "decl"
                    | "decq"
                    | "andb"
                    | "andw"
                    | "andl"
                    | "andq"
                    | "orb"
                    | "orw"
                    | "orl"
                    | "orq"
                    | "xorb"
                    | "xorw"
                    | "xorl"
                    | "xorq"
                    | "negb"
                    | "negw"
                    | "negl"
                    | "negq"
            ),
        };
        if sets_flags {
            return Some(op);
        }
        // Fail closed (M5): only skip instructions provably known not to modify
        // CPU flags (loads/stores/moves/addressing/nops/vector-zero/arm64 non-S alu).
        let flag_preserving = match arch {
            Arch::Arm64 => matches!(
                m,
                "mov"
                    | "movz"
                    | "movk"
                    | "movn"
                    | "movi"
                    | "adr"
                    | "adrp"
                    | "add"
                    | "sub"
                    | "lsl"
                    | "lsr"
                    | "asr"
                    | "uxtb"
                    | "uxth"
                    | "uxtw"
                    | "sxtb"
                    | "sxth"
                    | "sxtw"
                    | "ldr"
                    | "ldrb"
                    | "ldrh"
                    | "ldur"
                    | "ldurb"
                    | "ldp"
                    | "str"
                    | "strb"
                    | "strh"
                    | "stur"
                    | "sturb"
                    | "stp"
                    | "nop"
            ),
            Arch::X86_64 => matches!(
                m,
                "movb"
                    | "movw"
                    | "movl"
                    | "movq"
                    | "movzbl"
                    | "movzbq"
                    | "movzwl"
                    | "movzwq"
                    | "movsbl"
                    | "movsbq"
                    | "movswl"
                    | "movswq"
                    | "movslq"
                    | "movaps"
                    | "movups"
                    | "movdqa"
                    | "movdqu"
                    | "leal"
                    | "leaq"
                    | "pxor"
                    | "xorps"
                    | "xorpd"
                    | "nop"
                    | "nopw"
                    | "nopl"
            ),
        };
        if !flag_preserving {
            return None;
        }
    }
    None
}

fn valid_length_branch(arch: Arch, ops: &[&str], branch_idx: usize) -> bool {
    let op = ops[branch_idx];
    let m = mnemonic(op);
    match arch {
        Arch::Arm64 => {
            if matches!(m, "cbz" | "cbnz") {
                return op
                    .split_once('\t')
                    .is_some_and(|(_, a)| a.trim_start().starts_with('x'));
            }
            if !matches!(m, "b.hs" | "b.lo" | "b.eq" | "b.ne" | "b.hi" | "b.ls") {
                return false;
            }
            last_flag_setter(arch, ops, branch_idx).is_some_and(|setter| {
                matches!(mnemonic(setter), "cmp" | "adds" | "subs") && setter.contains("\tx")
            })
        }
        Arch::X86_64 => {
            if !matches!(m, "jb" | "jae" | "je" | "jne" | "ja" | "jbe") {
                return false;
            }
            last_flag_setter(arch, ops, branch_idx).is_some_and(|setter| {
                matches!(
                    mnemonic(setter),
                    "cmpq" | "addq" | "subq" | "incq" | "decq" | "testq"
                )
            })
        }
    }
}

fn audit_stream(arch: Arch, name: &str, asm: &str) {
    assert!(arch.has_return(asm), "{name}");
    let ops: Vec<_> = instructions(asm).collect();
    let mut outputs = 0;
    let mut loads = 0;
    let mut zero_vector = None;
    let mut zeros = std::collections::HashMap::new();
    let mut past_entry = false;
    for (i, &op) in ops.iter().enumerate() {
        let m = mnemonic(op);
        if arch.conditional(m) {
            past_entry = true;
            // Require a pointer-width length/counter flag producer (scanning past
            // harmless non-flag-setting moves). Byte/secret XOR flags are invalid.
            assert!(
                valid_length_branch(arch, &ops, i),
                "{name} unexpected conditional branch: {op}"
            );
        }
        if matches!(m, "ldrb" | "ldurb") || (m.starts_with("movzb") && op.contains('(')) {
            loads += 1;
        }
        if matches!((arch, m), (Arch::Arm64, "eor") | (Arch::X86_64, "xorb")) {
            outputs += 1;
            let reg = match arch {
                Arch::Arm64 => op.split_whitespace().nth(1).unwrap().trim_end_matches(','),
                Arch::X86_64 => {
                    assert!(op.contains('('), "{name} {op}");
                    op.split_whitespace().last().unwrap()
                }
            };
            let stored = ops[i + 1..].iter().take(4).any(|&next| {
                let nm = mnemonic(next);
                let ok_op = match arch {
                    Arch::Arm64 => matches!(nm, "strb" | "sturb"),
                    Arch::X86_64 => nm == "movb",
                };
                ok_op
                    && next
                        .split_whitespace()
                        .nth(1)
                        .is_some_and(|r| r.trim_end_matches(',') == reg)
            });
            assert!(stored, "{name} unstored masked byte after {op}");
        }
        // Match zero stores to the same stack slots at loop cleanup and
        // function exit. Initializing the ChaCha buffer alone cannot pass.
        if matches!(m, "bl" | "call" | "callq") {
            zero_vector = None;
        }
        let args = op.split_once('\t').map_or("", |(_, a)| a);
        if let Some((src, dst)) = args.split_once(", ") {
            if matches!(m, "xorps" | "pxor") && src == dst {
                zero_vector = Some(src.to_owned());
            }
            if m.starts_with("movi") && dst.trim_start_matches(['#', '0', 'x']).is_empty() {
                zero_vector = Some(src.split('.').next().unwrap().replace('v', "q"));
            }
            let width = match m {
                "str" | "stur" if src == "xzr" => 8,
                "movq" if matches!(src, "$0" | "$0x0") => 8,
                "str" | "stur" | "movaps" | "movups" | "movdqa" | "movdqu"
                    if zero_vector.as_deref() == Some(src) =>
                {
                    16
                }
                _ => continue,
            };
            if past_entry && (dst.contains("[sp") || dst.contains("(%rsp)")) {
                let end = ops[i + 1..]
                    .iter()
                    .map(|op| mnemonic(op))
                    .find(|m| {
                        arch.conditional(m)
                            || arch.jump(m)
                            || matches!(*m, "ret" | "retq" | "ud2" | "brk" | "udf")
                    })
                    .unwrap_or_else(|| panic!("{name} no terminator after wipe {op}"));
                // Inline trap blocks (upstream clang default when cold splitting is off)
                // end in ud2/brk/udf; do not count them as loop or return wipes.
                if !matches!(end, "ud2" | "brk" | "udf") {
                    *zeros.entry((dst, width)).or_insert(0u8) |=
                        if matches!(end, "ret" | "retq") { 1 } else { 2 };
                }
            }
        }
    }
    let block = if name.starts_with('c') { 64 } else { 16 };
    let wiped: usize = zeros
        .iter()
        .filter(|(_, mask)| **mask == 3)
        .map(|((_, width), _)| width)
        .sum();
    assert!(wiped >= block, "{name} {zeros:?}");
    assert!(outputs > 0, "{name}");
    assert!(loads >= outputs, "{name}");
    assert!(arch.branches(asm) > 0, "{name}");
}
